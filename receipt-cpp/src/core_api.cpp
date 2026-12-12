// core_api.cpp - ReceiptCore.dll 导出接口实现
#include "core_api.h"
#include "common.h"
#include "ProcessManager.h"
#include "Injector.h"
#include "drv/Driver.h"
#include "evasion/Evasion.h"
#include "evasion/Cloak.h"
#include "evasion/Forensics.h"
#include "kernel/KernelRwChain.h"
#include "kernel/KernelMapper.h"
#include "kernel/DsePatch.h"
#include "injection/InjectMethodRegistry.h"
#include "SelfTest.h"
#include "HypervisorDetect.h"
#include <vector>
#include <string>
#include <mutex>

using namespace receipt;

// ============ 内部辅助 ============
static std::vector<ProcessInfo> g_cachedProcs;
static std::mutex g_mtx;
static std::mutex g_injectMtx;
static uint32_t g_lastInjectPid = 0;
static uint64_t g_lastInjectBase = 0;

// UTF-8/ANSI → 宽字符
static std::wstring toWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], len);
    while (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

// 把消息写入 outMessage（最多 outMessageLen 字符）
static void WriteMsg(wchar_t* outMessage, int outMessageLen, const std::wstring& msg) {
    if (!outMessage || outMessageLen <= 0) return;
    wcsncpy_s(outMessage, outMessageLen, msg.c_str(), _TRUNCATE);
}

// 把 InjectResult 转成返回码 + 消息
static int ResultToCode(const InjectResult& r, wchar_t* outMessage, int outMessageLen) {
    WriteMsg(outMessage, outMessageLen, r.message);
    return r.ok ? 0 : 1;
}

// ============ 注入 ============
RECEIPT_API int CoreInject(uint32_t pid, const wchar_t* dllPath, int methodId,
    int randomize, int unlinkPeb, int eraseHeader, wchar_t* outMessage, int outMessageLen) {
    auto& methods = InjectMethodRegistry::All();
    if (methodId < 0 || methodId >= (int)methods.size()) {
        WriteMsg(outMessage, outMessageLen, L"无效的注入方法 ID");
        return 2;
    }
    IInjectMethod* method = methods[methodId].get();
    InjectResult r = Injector::Inject(pid, dllPath ? dllPath : L"", method,
        randomize != 0, unlinkPeb != 0, eraseHeader != 0);
    if (r.ok) {
        std::lock_guard<std::mutex> lk(g_injectMtx);
        g_lastInjectPid = pid;
        g_lastInjectBase = r.moduleBase;
    }
    return ResultToCode(r, outMessage, outMessageLen);
}

// 回传最近一次注入成功的 PID + 模块基址（供 C# 做 W→X 翻转 / 手动隐藏）
RECEIPT_API int CoreGetLastInjectInfo(uint32_t* pid, uint64_t* moduleBase) {
    std::lock_guard<std::mutex> lk(g_injectMtx);
    if (pid) *pid = g_lastInjectPid;
    if (moduleBase) *moduleBase = g_lastInjectBase;
    return 0;
}

RECEIPT_API int CoreUnloadDll(uint32_t pid, const wchar_t* dllName, wchar_t* outMessage, int outMessageLen) {
    InjectResult r = Injector::UnloadDll(pid, dllName ? dllName : L"");
    return ResultToCode(r, outMessage, outMessageLen);
}

RECEIPT_API int CoreGetMethodCount(void) {
    return (int)InjectMethodRegistry::All().size();
}

RECEIPT_API int CoreGetMethodName(int index, wchar_t* outName, int outNameLen) {
    auto& methods = InjectMethodRegistry::All();
    if (index < 0 || index >= (int)methods.size()) return 1;
    WriteMsg(outName, outNameLen, methods[index]->name());
    return 0;
}

RECEIPT_API int CoreGetMethodDesc(int index, wchar_t* outDesc, int outDescLen) {
    auto& methods = InjectMethodRegistry::All();
    if (index < 0 || index >= (int)methods.size()) return 1;
    WriteMsg(outDesc, outDescLen, methods[index]->description());
    return 0;
}

RECEIPT_API int CoreGetMethodRequiresDriver(int index) {
    auto& methods = InjectMethodRegistry::All();
    if (index < 0 || index >= (int)methods.size()) return 0;
    return methods[index]->requiresDriver() ? 1 : 0;
}

RECEIPT_API int CoreGetMethodWow64Only(int index) {
    auto& methods = InjectMethodRegistry::All();
    if (index < 0 || index >= (int)methods.size()) return 0;
    return methods[index]->wow64Only() ? 1 : 0;
}

// ============ 进程枚举 ============
RECEIPT_API int CoreListProcesses(void) {
    std::lock_guard<std::mutex> lk(g_mtx);
    g_cachedProcs = ProcessManager::ListProcesses();
    return (int)g_cachedProcs.size();
}

RECEIPT_API int CoreGetProcess(int index, uint32_t* pid, wchar_t* name, int nameLen,
    wchar_t* arch, int archLen, wchar_t* path, int pathLen) {
    std::lock_guard<std::mutex> lk(g_mtx);
    if (index < 0 || index >= (int)g_cachedProcs.size()) return 1;
    auto& p = g_cachedProcs[index];
    if (pid) *pid = p.pid;
    if (name) wcsncpy_s(name, nameLen, p.name.c_str(), _TRUNCATE);
    if (arch) {
        std::wstring a = toWide(p.arch);
        wcsncpy_s(arch, archLen, a.c_str(), _TRUNCATE);
    }
    if (path) wcsncpy_s(path, pathLen, p.path.c_str(), _TRUNCATE);
    return 0;
}

// ============ 驱动 ============
RECEIPT_API int CoreDriverLoad(const wchar_t* driverPath, wchar_t* outMessage, int outMessageLen) {
    std::wstring err = Driver::Load(driverPath ? driverPath : L"");
    if (err.empty()) {
        WriteMsg(outMessage, outMessageLen, L"驱动加载成功");
        return 0;
    }
    WriteMsg(outMessage, outMessageLen, err);
    return 1;
}

RECEIPT_API int CoreDriverUnload(wchar_t* outMessage, int outMessageLen) {
    bool ok = Driver::Unload();
    WriteMsg(outMessage, outMessageLen, ok ? L"驱动已卸载" : L"驱动卸载失败或未加载");
    return ok ? 0 : 1;
}

RECEIPT_API int CoreDriverIsLoaded(void) {
    return Driver::IsLoaded() ? 1 : 0;
}

// ============ 隐藏/混淆 ============
RECEIPT_API int CoreUnlinkPeb(uint32_t pid, uint64_t moduleBase) {
    return Cloak::UnlinkFromPeb(pid, moduleBase) ? 0 : 1;
}

RECEIPT_API int CoreErasePeHeader(uint32_t pid, uint64_t moduleBase) {
    return Cloak::ErasePeHeader(pid, moduleBase) ? 0 : 1;
}

RECEIPT_API int CorePatchAmsi(void) {
    return Evasion::PatchAmsi() ? 0 : 1;
}

RECEIPT_API int CorePatchEtw(void) {
    return Evasion::PatchEtw() ? 0 : 1;
}

RECEIPT_API int CorePatchTelemetryAll(void) {
    return Evasion::PatchTelemetryAll() ? 0 : 1;
}

RECEIPT_API int CoreUnhookNtdll(void) {
    return Evasion::UnhookNtdll() ? 0 : 1;
}

RECEIPT_API int CoreCheckDebug(uint32_t pid) {
    return Cloak::IsDebugged(pid) ? 1 : 0;
}

RECEIPT_API int CoreSetCriticalProcess(int enable) {
    return Evasion::SetCriticalProcess(enable != 0) ? 0 : 1;
}

// ============ 抹除 ============
RECEIPT_API int CoreClearEventLogs(void) {
    return Forensics::ClearEventLogs();
}

RECEIPT_API int CoreDeletePrefetch(void) {
    return Forensics::DeletePrefetch();
}

RECEIPT_API int CoreClearRegistryTraces(void) {
    return Forensics::ClearRegistryTraces() ? 0 : 1;
}

RECEIPT_API int CoreDeleteUsnJournal(const wchar_t* drive) {
    return Forensics::DeleteUsnJournal(drive ? drive : L"C:") ? 0 : 1;
}

// ============ BYOVD 内核 RW ============
RECEIPT_API int CoreProbeProviders(void) {
    auto probes = KernelRwChain::ProbeAll();
    return (int)probes.size();
}

RECEIPT_API int CoreBydvLoad(wchar_t* outMessage, int outMessageLen) {
    std::wstring log;
    IKernelRw* rw = KernelRwChain::Load(log);
    WriteMsg(outMessage, outMessageLen, log);
    return rw ? 0 : 1;
}

RECEIPT_API int CoreBydvMapDriver(const wchar_t* driverPath, wchar_t* outMessage, int outMessageLen) {
    if (!driverPath) { WriteMsg(outMessage, outMessageLen, L"未指定驱动文件"); return 2; }

    // 读驱动文件
    HANDLE h = CreateFileW(driverPath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { WriteMsg(outMessage, outMessageLen, L"无法打开驱动文件"); return 1; }
    DWORD size = GetFileSize(h, nullptr);
    if (size == 0 || size == INVALID_FILE_SIZE || size > 0x4000000) {
        CloseHandle(h);
        WriteMsg(outMessage, outMessageLen, L"驱动文件大小异常");
        return 1;
    }
    std::vector<uint8_t> data(size);
    DWORD read = 0;
    ReadFile(h, data.data(), size, &read, nullptr);
    CloseHandle(h);
    if (read != size) { WriteMsg(outMessage, outMessageLen, L"驱动文件读取不完整"); return 1; }

    // 确保后端
    if (!KernelRwChain::Current()) {
        std::wstring log;
        if (!KernelRwChain::Load(log)) {
            WriteMsg(outMessage, outMessageLen, L"BYOVD 后端加载失败：\n" + log);
            return 1;
        }
    }

    // 治本：映射前先探测并清理上一次残留的驱动实例。
    // 根因：第一次映射后，驱动映像（含 Ob 回调/inline hook/EarlyBird 回调）仍在内核中，
    // 第二次映射会在旧回调仍活跃时重复注册 → 悬空回调 → 第二次必蓝屏。
    // 这里打开固定符号链接 \\\\.\\ReceiptDriver，若旧实例仍在，先发 CLEANUP_ALL
    // 注销旧回调、恢复旧 hook，再映射新实例，确保每次都是干净初始状态。
    {
        HANDLE oldDev = CreateFileW(L"\\\\.\\ReceiptDriver", GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (oldDev != INVALID_HANDLE_VALUE) {
            DWORD ret = 0;
            DeviceIoControl(oldDev, IOCTL_CLEANUP_ALL, nullptr, 0, nullptr, 0, &ret, nullptr);
            CloseHandle(oldDev);
        }
    }

    std::wstring log;
    uint64_t base = KernelMapper::Map(KernelRwChain::Current(), data, log);
    if (base != 0) {
        wchar_t buf[256];
        swprintf_s(buf, L"驱动映射成功，内核基址 0x%llX\n%ls", base, log.c_str());
        WriteMsg(outMessage, outMessageLen, buf);
        return 0;
    }
    WriteMsg(outMessage, outMessageLen, L"驱动映射失败：\n" + log);
    return 1;
}

RECEIPT_API int CoreBydvUnload(void) {
    KernelRwChain::Unload();
    return 0;
}

// ============ DSE 补丁（PatchGuard 窗口控制） ============
// disable: 0=禁用 DSE（写 g_CiOptions=0），非 0=恢复默认（写 g_CiOptions=6）。
// 返回 0=成功；outAddress 可选回传 g_CiOptions 内核地址（供日志）。
RECEIPT_API int CoreDsePatch(int disable, uint64_t* outAddress, wchar_t* outMessage, int outMessageLen) {
    IKernelRw* rw = KernelRwChain::Current();
    if (!rw) {
        std::wstring log;
        if (!KernelRwChain::Load(log)) {
            WriteMsg(outMessage, outMessageLen, L"BYOVD 后端加载失败：\n" + log);
            return 1;
        }
        rw = KernelRwChain::Current();
        if (!rw) { WriteMsg(outMessage, outMessageLen, L"BYOVD 后端加载失败"); return 1; }
    }

    uint64_t addr = 0;
    uint32_t value = disable ? 6u : 0u;
    int rc = DsePatch::SetDse(rw, value, &addr);
    if (rc != 0) {
        const wchar_t* reasons[] = {
            L"成功",
            L"BYOVD 后端未就绪",
            L"定位 ci.dll 失败",
            L"定位 g_CiOptions 失败",
            L"g_CiOptions 地址越界（模式匹配误命中，已熔断）",
            L"写入/校验失败",
            L"Win11 起 ci.dll 写保护，拒绝写 g_CiOptions（防蓝屏）",
        };
        const wchar_t* reason = (rc >= 1 && rc <= 6) ? reasons[rc] : L"未知错误";
        wchar_t buf[256];
        swprintf_s(buf, L"DSE 补丁失败（错误码 %d）：%s", rc, reason);
        WriteMsg(outMessage, outMessageLen, buf);
        return rc;
    }
    if (outAddress) *outAddress = addr;

    wchar_t buf[256];
    swprintf_s(buf, L"DSE %ls，g_CiOptions @ 0x%llX 已写入 0x%X",
        disable ? L"已恢复(6)" : L"已禁用(0)", addr, value);
    WriteMsg(outMessage, outMessageLen, buf);
    return 0;
}

// ============ 自检 ============
RECEIPT_API int CoreSelfTest(wchar_t* outMessage, int outMessageLen) {
    int r = SelfTest::Run(0, nullptr);
    // 自检结果已写入日志，这里返回退出码
    WriteMsg(outMessage, outMessageLen, r == 0 ? L"自检全部通过" : L"自检存在失败项");
    return r;
}

// ============ 进程环境检测 ============
RECEIPT_API int CoreIsElevated(void) { return ProcessManager::IsElevated() ? 1 : 0; }
RECEIPT_API int CoreIsHvciEnabled(void) { return ProcessManager::IsHvciEnabled() ? 1 : 0; }
RECEIPT_API int CoreIsVulnerableDriverBlocklistEnabled(void) { return ProcessManager::IsVulnerableDriverBlocklistEnabled() ? 1 : 0; }
RECEIPT_API int CoreIsTestSigningEnabled(void) { return ProcessManager::IsTestSigningEnabled() ? 1 : 0; }

RECEIPT_API int CoreGetArch(uint32_t pid, char* outArch, int outArchLen) {
    std::string a = ProcessManager::GetArch(pid);
    if (!outArch || outArchLen <= 0) return 1;
    strncpy_s(outArch, outArchLen, a.c_str(), _TRUNCATE);
    return 0;
}

// ============ 模块枚举 ============
static std::vector<ModuleInfo> g_cachedModules;
static std::mutex g_modulesMtx;

RECEIPT_API int CoreListModules(uint32_t pid) {
    std::lock_guard<std::mutex> lk(g_modulesMtx);
    g_cachedModules = ProcessManager::ListModules(pid);
    return (int)g_cachedModules.size();
}

RECEIPT_API int CoreGetModule(int index, wchar_t* outName, int nameLen, wchar_t* outPath, int pathLen,
    wchar_t* outBase, int baseLen, wchar_t* outSize, int sizeLen) {
    std::lock_guard<std::mutex> lk(g_modulesMtx);
    if (index < 0 || index >= (int)g_cachedModules.size()) return 1;
    auto& m = g_cachedModules[index];
    if (outName) wcsncpy_s(outName, nameLen, m.name.c_str(), _TRUNCATE);
    if (outPath) wcsncpy_s(outPath, pathLen, m.path.c_str(), _TRUNCATE);
    if (outBase) wcsncpy_s(outBase, baseLen, m.baseAddr.c_str(), _TRUNCATE);
    if (outSize) wcsncpy_s(outSize, sizeLen, m.size.c_str(), _TRUNCATE);
    return 0;
}

// ============ 地址解析 ============
RECEIPT_API int CoreResolveApi(const wchar_t* module, const wchar_t* procName, uint64_t* outAddr) {
    if (!outAddr) return 1;
    // Resolve 内部用 GetProcAddress 需要 ANSI 函数名，这里把宽字符转 ANSI。
    std::string procA;
    if (procName) {
        int len = WideCharToMultiByte(CP_ACP, 0, procName, -1, nullptr, 0, nullptr, nullptr);
        if (len > 0) {
            procA.resize(len);
            WideCharToMultiByte(CP_ACP, 0, procName, -1, &procA[0], len, nullptr, nullptr);
        }
    }
    void* p = Resolve(module ? module : L"", procA.empty() ? "" : procA.c_str());
    *outAddr = reinterpret_cast<uint64_t>(p);
    return p ? 0 : 1;
}

RECEIPT_API int CoreResolveLdrLoadDll(uint64_t* outAddr) {
    if (!outAddr) return 1;
    void* p = ResolveLdrLoadDll();
    *outAddr = reinterpret_cast<uint64_t>(p);
    return p ? 0 : 1;
}

RECEIPT_API int CoreResolveLoadLibraryW(uint64_t* outAddr) {
    if (!outAddr) return 1;
    void* p = ResolveLoadLibraryW();
    *outAddr = reinterpret_cast<uint64_t>(p);
    return p ? 0 : 1;
}

RECEIPT_API int CoreResolveThreadInitAnchor(uint64_t* outAddr) {
    if (!outAddr) return 1;
    uint64_t a = Evasion::ResolveThreadInitAnchor();
    *outAddr = a;
    return a ? 0 : 1;
}

// ============ 隐藏 / 混淆（Cloak 全量） ============
RECEIPT_API int CoreHideWindow(uint32_t pid) { return Cloak::HideWindow(pid) ? 0 : 1; }
RECEIPT_API int CoreHideFile(const wchar_t* path) { return Cloak::HideFile(path ? path : L"") ? 0 : 1; }
RECEIPT_API int CoreRandomizeTimestamp(const wchar_t* path) { return Cloak::RandomizeTimestamp(path ? path : L"") ? 0 : 1; }
RECEIPT_API int CoreFlipToExecuteRead(uint32_t pid, uint64_t addr, uint32_t size) { return Cloak::FlipToExecuteRead(pid, addr, size) ? 0 : 1; }

// ============ 抹除（Forensics 全量） ============
RECEIPT_API int CoreDisableLastAccess(void) { return Forensics::DisableLastAccess() ? 0 : 1; }
RECEIPT_API int CoreClearShellbags(void) { return Forensics::ClearShellbags() ? 0 : 1; }
RECEIPT_API int CoreClearSrum(void) { return Forensics::ClearSrum() ? 0 : 1; }
RECEIPT_API int CoreClearAmcache(void) { return Forensics::ClearAmcache() ? 0 : 1; }
RECEIPT_API int CoreClearShimCache(void) { return Forensics::ClearShimCache() ? 0 : 1; }
RECEIPT_API int CoreDelayedDelete(const wchar_t* path) { return Forensics::DelayedDelete(path ? path : L"") ? 0 : 1; }

// ============ 驱动高级操作（Driver 全量） ============
RECEIPT_API int CoreDriverOpen(wchar_t* outMessage, int outMessageLen) {
    std::wstring err = Driver::Open();
    WriteMsg(outMessage, outMessageLen, err.empty() ? L"驱动设备已打开" : err);
    return err.empty() ? 0 : 1;
}

RECEIPT_API int CoreDriverClose(void) {
    Driver::CloseDevice();
    return 0;
}

RECEIPT_API int CoreDriverCleanupAll(void) { return Driver::CleanupAll() ? 0 : 1; }
RECEIPT_API int CoreDriverProtectProcess(uint32_t pid) { return Driver::ProtectProcess(pid) ? 0 : 1; }
RECEIPT_API int CoreDriverUnprotectProcess(uint32_t pid) { return Driver::UnprotectProcess(pid) ? 0 : 1; }
RECEIPT_API int CoreDriverHideProcess(uint32_t pid) { return Driver::HideProcess(pid) ? 0 : 1; }
RECEIPT_API int CoreDriverHideDll(uint32_t pid, uint64_t moduleBase) { return Driver::HideDll(pid, moduleBase) ? 0 : 1; }

RECEIPT_API int CoreDriverEarlyBirdSet(uint64_t ldrLoadDll, const wchar_t* targetExe, const wchar_t* dllPath) {
    return Driver::EarlyBirdSet(ldrLoadDll, targetExe ? targetExe : L"", dllPath ? dllPath : L"") ? 0 : 1;
}

RECEIPT_API int CoreDriverKnownDllPatch(uint64_t createThread, uint64_t loadLibraryW, const wchar_t* dllPath, uint32_t pid) {
    return Driver::KnownDllPatch(createThread, loadLibraryW, dllPath ? dllPath : L"", pid) ? 0 : 1;
}

RECEIPT_API int CoreDriverHookZwMapView(uint64_t targetPid, uint64_t hookAddr, uint64_t replacement, uint32_t mode) {
    return Driver::HookZwMapView(targetPid, hookAddr, replacement, mode) ? 0 : 1;
}

RECEIPT_API int CoreDriverCmCallbackHide(int enable) { return Driver::CmCallbackHide(enable != 0) ? 0 : 1; }
RECEIPT_API int CoreDriverEraseTraces(void) { return Driver::EraseTraces() ? 0 : 1; }

// ============ BYOVD 链（KernelRwChain 全量） ============
static std::vector<ProviderProbe> g_cachedProbes;
static std::mutex g_probesMtx;

RECEIPT_API int CoreBydvGetProviderCount(void) {
    std::lock_guard<std::mutex> lk(g_probesMtx);
    g_cachedProbes = KernelRwChain::ProbeAll();
    return (int)g_cachedProbes.size();
}

RECEIPT_API int CoreBydvGetProvider(int index, wchar_t* outName, int nameLen, wchar_t* outStatus, int statusLen) {
    std::lock_guard<std::mutex> lk(g_probesMtx);
    if (index < 0 || index >= (int)g_cachedProbes.size()) return 1;
    auto& p = g_cachedProbes[index];
    if (outName) wcsncpy_s(outName, nameLen, p.name.c_str(), _TRUNCATE);
    if (outStatus) wcsncpy_s(outStatus, statusLen, p.status.c_str(), _TRUNCATE);
    return 0;
}

RECEIPT_API int CoreBydvGetProviderFull(int index, wchar_t* outName, int nameLen, wchar_t* outStatus, int statusLen,
    wchar_t* outDetail, int detailLen, wchar_t* outBlacklist, int blacklistLen) {
    std::lock_guard<std::mutex> lk(g_probesMtx);
    if (index < 0 || index >= (int)g_cachedProbes.size()) return 1;
    auto& p = g_cachedProbes[index];
    if (outName) wcsncpy_s(outName, nameLen, p.name.c_str(), _TRUNCATE);
    if (outStatus) wcsncpy_s(outStatus, statusLen, p.status.c_str(), _TRUNCATE);
    if (outDetail) wcsncpy_s(outDetail, detailLen, p.detail.c_str(), _TRUNCATE);
    if (outBlacklist) wcsncpy_s(outBlacklist, blacklistLen, p.blacklist.c_str(), _TRUNCATE);
    return 0;
}

RECEIPT_API int CoreBydvMapDriverEx(const wchar_t* driverPath, uint64_t* outBase, wchar_t* outMessage, int outMessageLen) {
    if (outBase) *outBase = 0;
    if (!driverPath) { WriteMsg(outMessage, outMessageLen, L"未指定驱动文件"); return 2; }

    HANDLE h = CreateFileW(driverPath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { WriteMsg(outMessage, outMessageLen, L"无法打开驱动文件"); return 1; }
    DWORD size = GetFileSize(h, nullptr);
    if (size == 0 || size == INVALID_FILE_SIZE || size > 0x4000000) { // 拒绝空文件/异常大小/超过 64MB
        CloseHandle(h);
        WriteMsg(outMessage, outMessageLen, L"驱动文件大小异常");
        return 1;
    }
    std::vector<uint8_t> data(size);
    DWORD read = 0;
    ReadFile(h, data.data(), size, &read, nullptr);
    CloseHandle(h);
    if (read != size) { WriteMsg(outMessage, outMessageLen, L"驱动文件读取不完整"); return 1; }

    if (!KernelRwChain::Current()) {
        std::wstring log;
        if (!KernelRwChain::Load(log)) {
            WriteMsg(outMessage, outMessageLen, L"BYOVD 后端加载失败：\n" + log);
            return 1;
        }
    }

    // 治本：映射前清理上一次残留驱动实例
    HANDLE oldDev = CreateFileW(L"\\\\.\\ReceiptDriver", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (oldDev != INVALID_HANDLE_VALUE) {
        DWORD ret = 0;
        DeviceIoControl(oldDev, IOCTL_CLEANUP_ALL, nullptr, 0, nullptr, 0, &ret, nullptr);
        CloseHandle(oldDev);
    }

    std::wstring log;
    uint64_t base = KernelMapper::Map(KernelRwChain::Current(), data, log);
    if (outBase) *outBase = base;
    if (base != 0) {
        wchar_t buf[512];
        swprintf_s(buf, L"驱动映射成功，内核基址 0x%llX\n%ls", base, log.c_str());
        WriteMsg(outMessage, outMessageLen, buf);
        return 0;
    }
    WriteMsg(outMessage, outMessageLen, L"驱动映射失败：\n" + log);
    return 1;
}

RECEIPT_API int CoreBydvGetCurrentName(wchar_t* outName, int nameLen) {
    IKernelRw* rw = KernelRwChain::Current();
    if (!rw) {
        if (outName && nameLen > 0) outName[0] = L'\0';
        return 1;
    }
    WriteMsg(outName, nameLen, rw->name());
    return 0;
}

// ============ 虚拟化 / Hypervisor 检测（vT） ============
static HypervisorDetect::Report g_hvReport;
static bool g_hvDetected = false;
static std::mutex g_hvMtx;

RECEIPT_API int CoreHypervisorDetect(int* outIsVirtual, int* outScore, int* outVendorId,
    wchar_t* outVendorName, int vendorNameLen) {
    std::lock_guard<std::mutex> lk(g_hvMtx);
    // WMI 查询需要 COM 初始化（多线程 STA 下需每线程 CoInitialize）
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    g_hvReport = HypervisorDetect::Detect();
    g_hvDetected = true;

    if (outIsVirtual) *outIsVirtual = g_hvReport.isVirtual ? 1 : 0;
    if (outScore) *outScore = g_hvReport.score;
    if (outVendorId) *outVendorId = static_cast<int>(g_hvReport.vendor);
    if (outVendorName) wcsncpy_s(outVendorName, vendorNameLen, g_hvReport.friendlyName.c_str(), _TRUNCATE);
    CoUninitialize();
    return 0;
}

RECEIPT_API int CoreHypervisorGetCheckCount(void) {
    std::lock_guard<std::mutex> lk(g_hvMtx);
    if (!g_hvDetected) return 0;
    return (int)g_hvReport.checks.size();
}

RECEIPT_API int CoreHypervisorGetCheck(int index, wchar_t* outName, int nameLen,
    int* outDetected, wchar_t* outDetail, int detailLen) {
    std::lock_guard<std::mutex> lk(g_hvMtx);
    if (!g_hvDetected || index < 0 || index >= (int)g_hvReport.checks.size()) return 1;
    auto& c = g_hvReport.checks[index];
    if (outName) wcsncpy_s(outName, nameLen, c.name.c_str(), _TRUNCATE);
    if (outDetected) *outDetected = c.detected ? 1 : 0;
    if (outDetail) wcsncpy_s(outDetail, detailLen, c.detail.c_str(), _TRUNCATE);
    return 0;
}

// ============ VT-x / Hypervisor（驱动层） ============
RECEIPT_API int CoreVtProbe(uint64_t* outVmxSupported, uint64_t* outVmxEnabled,
    uint64_t* outEptSupported, uint64_t* outHypervisorPresent, char* outVendor, int vendorLen) {
    VT_PROBE_RESULT res{};
    if (!Driver::VtProbe(res)) return 1;
    if (outVmxSupported) *outVmxSupported = res.vmxSupported;
    if (outVmxEnabled) *outVmxEnabled = res.vmxEnabled;
    if (outEptSupported) *outEptSupported = res.eptSupported;
    if (outHypervisorPresent) *outHypervisorPresent = res.hypervisorPresent;
    if (outVendor && vendorLen > 0) {
        strncpy_s(outVendor, vendorLen, res.vendorName, _TRUNCATE);
    }
    return 0;
}

RECEIPT_API int CoreVtStart(void) { return Driver::VtStart() ? 0 : 1; }
RECEIPT_API int CoreVtStop(void) { return Driver::VtStop() ? 0 : 1; }

RECEIPT_API int CoreVtStatus(uint64_t* outRunning, uint64_t* outActiveCores, uint64_t* outTotalCores) {
    bool running = false;
    uint64_t active = 0, total = 0;
    if (!Driver::VtStatus(running, active, total)) return 1;
    if (outRunning) *outRunning = running ? 1 : 0;
    if (outActiveCores) *outActiveCores = active;
    if (outTotalCores) *outTotalCores = total;
    return 0;
}

RECEIPT_API int CoreVtHidePage(uint64_t guestPhysical) { return Driver::VtHidePage(guestPhysical) ? 0 : 1; }
RECEIPT_API int CoreVtUnhidePage(uint64_t guestPhysical) { return Driver::VtUnhidePage(guestPhysical) ? 0 : 1; }

RECEIPT_API int CoreVtCpuidIntercept(int enable, uint64_t leaf, uint64_t eax, uint64_t ebx, uint64_t ecx, uint64_t edx) {
    return Driver::VtCpuidIntercept(enable != 0, leaf, eax, ebx, ecx, edx) ? 0 : 1;
}

// 带 subleaf 精确匹配的版本
RECEIPT_API int CoreVtCpuidInterceptEx(int enable, uint64_t leaf, uint64_t subleaf, int matchSubleaf,
                                       uint64_t eax, uint64_t ebx, uint64_t ecx, uint64_t edx) {
    return Driver::VtCpuidIntercept(enable != 0, leaf, eax, ebx, ecx, edx, subleaf, matchSubleaf != 0) ? 0 : 1;
}
