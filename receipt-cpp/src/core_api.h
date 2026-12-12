// core_api.h - ReceiptCore.dll 的 C 导出接口（供 C# P/Invoke 调用）
// 设计原则：全部用 C ABI 兼容类型（int/uint64_t/wchar_t*/char*），避免 C++ 类型跨边界。
#pragma once

#include <cstdint>

#ifdef RECEIPT_CORE_EXPORTS
#define RECEIPT_API __declspec(dllexport)
#else
#define RECEIPT_API __declspec(dllimport)
#endif

extern "C" {

// ============ 注入 ============
// 执行注入。methodId 对应注册表索引；返回 0=成功，非 0=失败码。
// *outMessage 由调用者提供缓冲区，写入结果描述（无需释放）。
// 参数：pid、dllPath、methodId、randomize、unlinkPeb、eraseHeader
RECEIPT_API int CoreInject(
    uint32_t pid,
    const wchar_t* dllPath,
    int methodId,
    int randomize,
    int unlinkPeb,
    int eraseHeader,
    wchar_t* outMessage,
    int outMessageLen);

// 卸载 DLL。返回 0=成功。
RECEIPT_API int CoreUnloadDll(uint32_t pid, const wchar_t* dllName, wchar_t* outMessage, int outMessageLen);

// 回传最近一次注入成功的 PID + 模块基址（供 C# 做 W→X 翻转 / 手动隐藏）。返回 0=成功。
RECEIPT_API int CoreGetLastInjectInfo(uint32_t* pid, uint64_t* moduleBase);

// 获取注入方法数量
RECEIPT_API int CoreGetMethodCount(void);

// 获取第 index 个注入方法的名称（写入 outName，最多 outNameLen 字符）
RECEIPT_API int CoreGetMethodName(int index, wchar_t* outName, int outNameLen);

// 获取第 index 个注入方法的描述
RECEIPT_API int CoreGetMethodDesc(int index, wchar_t* outDesc, int outDescLen);

// 获取第 index 个注入方法是否依赖驱动（1=依赖，0=不依赖）
RECEIPT_API int CoreGetMethodRequiresDriver(int index);

// 获取第 index 个注入方法是否仅 Wow64（1=是，0=否）
RECEIPT_API int CoreGetMethodWow64Only(int index);

// ============ 进程枚举 ============
// 枚举进程：返回进程数。callback 每进程调用一次（pid, name, arch, path）。
RECEIPT_API int CoreListProcesses(void);

// 获取第 index 个进程信息（pid 由 CoreListProcesses 缓存）
RECEIPT_API int CoreGetProcess(int index, uint32_t* pid, wchar_t* name, int nameLen, wchar_t* arch, int archLen, wchar_t* path, int pathLen);

// ============ 驱动 ============
RECEIPT_API int CoreDriverLoad(const wchar_t* driverPath, wchar_t* outMessage, int outMessageLen);
RECEIPT_API int CoreDriverUnload(wchar_t* outMessage, int outMessageLen);
RECEIPT_API int CoreDriverIsLoaded(void);

// ============ 隐藏/混淆 ============
// PEB 摘链
RECEIPT_API int CoreUnlinkPeb(uint32_t pid, uint64_t moduleBase);
// PE 头抹除
RECEIPT_API int CoreErasePeHeader(uint32_t pid, uint64_t moduleBase);
// Patch AMSI
RECEIPT_API int CorePatchAmsi(void);
// Patch ETW
RECEIPT_API int CorePatchEtw(void);
// 遥测静默（EtwEventWrite/NtTraceEvent/EtwEventWriteFull 全链路）
RECEIPT_API int CorePatchTelemetryAll(void);
// NTDLL Unhook
RECEIPT_API int CoreUnhookNtdll(void);
// 检查调试器（pid 目标进程，0=当前）
RECEIPT_API int CoreCheckDebug(uint32_t pid);
// 关键进程保护
RECEIPT_API int CoreSetCriticalProcess(int enable);

// ============ 抹除 ============
// 清除事件日志，返回清除条数
RECEIPT_API int CoreClearEventLogs(void);
// 删除 Prefetch，返回删除数
RECEIPT_API int CoreDeletePrefetch(void);
// 清理注册表痕迹
RECEIPT_API int CoreClearRegistryTraces(void);
// 删除 USN Journal
RECEIPT_API int CoreDeleteUsnJournal(const wchar_t* drive);

// ============ BYOVD 内核 RW ============
// 探测 provider（返回 provider 数）
RECEIPT_API int CoreProbeProviders(void);
// 加载 BYOVD 后端（返回 0=成功）
RECEIPT_API int CoreBydvLoad(wchar_t* outMessage, int outMessageLen);
// 手动映射驱动（kdmapper）
RECEIPT_API int CoreBydvMapDriver(const wchar_t* driverPath, wchar_t* outMessage, int outMessageLen);
// 卸载 BYOVD
RECEIPT_API int CoreBydvUnload(void);
// DSE 补丁：disable=0 禁用（g_CiOptions=0），非 0 恢复（g_CiOptions=6）。
// 返回 0=成功；outAddress 可选回传 g_CiOptions 内核地址。
RECEIPT_API int CoreDsePatch(int disable, uint64_t* outAddress, wchar_t* outMessage, int outMessageLen);

// ============ 自检 ============
RECEIPT_API int CoreSelfTest(wchar_t* outMessage, int outMessageLen);

// ============ 补充导出（迁移：C# 瘦身为纯 UI，全部业务逻辑迁回 C++） ============

// 进程环境检测
RECEIPT_API int CoreIsElevated(void);
RECEIPT_API int CoreIsHvciEnabled(void);
RECEIPT_API int CoreIsVulnerableDriverBlocklistEnabled(void);
RECEIPT_API int CoreIsTestSigningEnabled(void);
RECEIPT_API int CoreGetArch(uint32_t pid, char* outArch, int outArchLen);

// 模块枚举
RECEIPT_API int CoreListModules(uint32_t pid);
RECEIPT_API int CoreGetModule(int index, wchar_t* outName, int nameLen, wchar_t* outPath, int pathLen,
    wchar_t* outBase, int baseLen, wchar_t* outSize, int sizeLen);

// 地址解析（kernel32/ntdll 导出函数）
RECEIPT_API int CoreResolveApi(const wchar_t* module, const wchar_t* procName, uint64_t* outAddr);
RECEIPT_API int CoreResolveLdrLoadDll(uint64_t* outAddr);
RECEIPT_API int CoreResolveLoadLibraryW(uint64_t* outAddr);
RECEIPT_API int CoreResolveThreadInitAnchor(uint64_t* outAddr);

// 隐藏 / 混淆（Cloak 全量）
RECEIPT_API int CoreHideWindow(uint32_t pid);
RECEIPT_API int CoreHideFile(const wchar_t* path);
RECEIPT_API int CoreRandomizeTimestamp(const wchar_t* path);
RECEIPT_API int CoreFlipToExecuteRead(uint32_t pid, uint64_t addr, uint32_t size);

// 抹除（Forensics 全量）
RECEIPT_API int CoreDisableLastAccess(void);
RECEIPT_API int CoreClearShellbags(void);
RECEIPT_API int CoreClearSrum(void);
RECEIPT_API int CoreClearAmcache(void);
RECEIPT_API int CoreClearShimCache(void);
RECEIPT_API int CoreDelayedDelete(const wchar_t* path);

// 驱动高级操作（Driver 全量）
RECEIPT_API int CoreDriverOpen(wchar_t* outMessage, int outMessageLen);
RECEIPT_API int CoreDriverClose(void);
RECEIPT_API int CoreDriverCleanupAll(void);
RECEIPT_API int CoreDriverProtectProcess(uint32_t pid);
RECEIPT_API int CoreDriverUnprotectProcess(uint32_t pid);
RECEIPT_API int CoreDriverHideProcess(uint32_t pid);
RECEIPT_API int CoreDriverHideDll(uint32_t pid, uint64_t moduleBase);
RECEIPT_API int CoreDriverEarlyBirdSet(uint64_t ldrLoadDll, const wchar_t* targetExe, const wchar_t* dllPath);
RECEIPT_API int CoreDriverKnownDllPatch(uint64_t createThread, uint64_t loadLibraryW, const wchar_t* dllPath, uint32_t pid);
RECEIPT_API int CoreDriverHookZwMapView(uint64_t targetPid, uint64_t hookAddr, uint64_t replacement, uint32_t mode);
RECEIPT_API int CoreDriverCmCallbackHide(int enable);
RECEIPT_API int CoreDriverEraseTraces(void);

// BYOVD 链（KernelRwChain 全量）
RECEIPT_API int CoreBydvGetProviderCount(void);
RECEIPT_API int CoreBydvGetProvider(int index, wchar_t* outName, int nameLen, wchar_t* outStatus, int statusLen);
RECEIPT_API int CoreBydvGetProviderFull(int index, wchar_t* outName, int nameLen, wchar_t* outStatus, int statusLen,
    wchar_t* outDetail, int detailLen, wchar_t* outBlacklist, int blacklistLen);
RECEIPT_API int CoreBydvMapDriverEx(const wchar_t* driverPath, uint64_t* outBase, wchar_t* outMessage, int outMessageLen);
RECEIPT_API int CoreBydvGetCurrentName(wchar_t* outName, int nameLen);

// ============ 虚拟化 / Hypervisor 检测（vT） ============
// 执行完整检测，返回综合结果：outIsVirtual（1=虚拟化环境）、outScore（评分）、
// outVendorId（厂商枚举，见下）、outVendorName（友好名）。返回 0=成功。
RECEIPT_API int CoreHypervisorDetect(int* outIsVirtual, int* outScore, int* outVendorId,
    wchar_t* outVendorName, int vendorNameLen);
// 获取各检测维度数量
RECEIPT_API int CoreHypervisorGetCheckCount(void);
// 获取第 index 个检测维度：outName（名称）、outDetected（1=命中）、outDetail（细节）
RECEIPT_API int CoreHypervisorGetCheck(int index, wchar_t* outName, int nameLen,
    int* outDetected, wchar_t* outDetail, int detailLen);

// ============ VT-x / Hypervisor（驱动层，需驱动已加载） ============
// VT 能力探测：返回 0=成功。结果通过 out 参数回传。
RECEIPT_API int CoreVtProbe(uint64_t* outVmxSupported, uint64_t* outVmxEnabled,
    uint64_t* outEptSupported, uint64_t* outHypervisorPresent, char* outVendor, int vendorLen);
RECEIPT_API int CoreVtStart(void);
RECEIPT_API int CoreVtStop(void);
RECEIPT_API int CoreVtStatus(uint64_t* outRunning, uint64_t* outActiveCores, uint64_t* outTotalCores);
RECEIPT_API int CoreVtHidePage(uint64_t guestPhysical);
RECEIPT_API int CoreVtUnhidePage(uint64_t guestPhysical);
RECEIPT_API int CoreVtCpuidIntercept(int enable, uint64_t leaf, uint64_t eax, uint64_t ebx, uint64_t ecx, uint64_t edx);
RECEIPT_API int CoreVtCpuidInterceptEx(int enable, uint64_t leaf, uint64_t subleaf, int matchSubleaf,
                                       uint64_t eax, uint64_t ebx, uint64_t ecx, uint64_t edx);

} // extern "C"
