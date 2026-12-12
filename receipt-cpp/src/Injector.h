// Injector.h - 注入编排门面（C++ 版）
#pragma once

#include "common.h"
#include "injection/InjectMethodRegistry.h"
#include "injection/ManualMapper.h"
#include "evasion/Cloak.h"

namespace receipt {

// 注入编排门面：负责注入前公共流程，再委托给具体 IInjectMethod 实现
class Injector {
public:
    static InjectResult Inject(uint32_t pid, const std::wstring& dllPath, IInjectMethod* method,
            bool randomize, bool unlinkPeb, bool eraseHeader) {
        if (!method)
            return InjectResult::failure(L"未知注入方法");

        if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES)
            return InjectResult::failure(L"DLL 文件不存在：" + dllPath);

        std::wstring actualPath = randomize ? Cloak::RandomizePayload(dllPath) : fullPath(dllPath);

        // 架构匹配校验
        std::string dllArch = CheckArchitecture(actualPath);
        std::string procArch = GetProcArch(pid);

        if (method->wow64Only() && procArch != "x86")
            return InjectResult::failure(L"该注入方法仅对 32 位（Wow64）目标进程有效，当前目标进程为 " + toWide(procArch));

        if (dllArch == "unknown")
            return InjectResult::failure(L"无法识别 DLL 架构（非有效 PE 文件）");

        if (dllArch != procArch)
            return InjectResult::failure(L"架构不匹配：DLL 为 " + toWide(dllArch) + L"，目标进程为 " + toWide(procArch) + L"，无法注入");

        // 内核 APC / Thunkless 由驱动负责目标内存分配，无需用户态进程句柄
        bool needsHandle = !method->requiresDriver();
        HANDLE hProc = nullptr;
        if (needsHandle) {
            hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
            if (!hProc)
                return InjectResult::failure(L"无法打开进程 PID " + std::to_wstring(pid) +
                    L"（错误码 " + std::to_wstring(GetLastError()) + L"），请以管理员身份运行");
        }

        InjectResult r;
        {
            InjectContext ctx;
            ctx.pid = pid;
            ctx.processHandle = hProc;
            ctx.dllPath = actualPath;
            ctx.randomize = randomize;
            ctx.unlinkPeb = unlinkPeb;
            ctx.eraseHeader = eraseHeader;

            r = method->execute(ctx);

            // 注入成功后，可选 PEB 摘链 + PE 头抹除（手动映射排除）
            if (r.ok && (unlinkPeb || eraseHeader) && dynamic_cast<ManualMapMethod*>(method) == nullptr) {
                uint64_t moduleBase = r.moduleBase;
                if (moduleBase == 0)
                    moduleBase = ExtractModuleBase(r.message);
                if (moduleBase != 0) {
                    if (unlinkPeb) Cloak::UnlinkFromPeb(pid, moduleBase);
                    if (eraseHeader) Cloak::ErasePeHeader(pid, moduleBase);
                }
            }
        }

        if (hProc) CloseHandle(hProc);

        // 随机化载荷注入后删除
        if (randomize && actualPath != fullPath(dllPath)) {
            Sleep(1500);
            DeleteFileW(actualPath.c_str());
        }

        return r;
    }

    // 卸载 DLL
    static InjectResult UnloadDll(uint32_t pid, const std::wstring& dllName) {
        HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
            PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) return InjectResult::failure(L"无法打开进程");

        HMODULE modules[1024] = {0};
        DWORD needed = 0;
        if (!EnumProcessModules(hProc, modules, sizeof(modules), &needed)) {
            CloseHandle(hProc);
            return InjectResult::failure(L"EnumProcessModules 失败");
        }

        int count = needed / sizeof(HMODULE);
        HMODULE target = nullptr;
        for (int i = 0; i < count && i < 1024; i++) {
            wchar_t name[MAX_PATH] = {0};
            GetModuleFileNameExW(hProc, modules[i], name, MAX_PATH);
            if (wcsstr(name, dllName.c_str()) != nullptr) {
                target = modules[i];
                break;
            }
        }
        if (!target) {
            CloseHandle(hProc);
            return InjectResult::failure(L"目标进程未加载该 DLL");
        }

        void* freeLib = Resolve(L"kernel32.dll", "FreeLibrary");
        HANDLE thread = CreateRemoteThread(hProc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(freeLib), target, 0, nullptr);
        if (!thread) {
            CloseHandle(hProc);
            return InjectResult::failure(L"CreateRemoteThread 失败");
        }

        WaitForSingleObject(thread, 5000);
        CloseHandle(thread);
        CloseHandle(hProc);

        return InjectResult::success(L"已卸载 " + dllName + L"（PID " + std::to_wstring(pid) + L"）");
    }

private:
    static std::wstring fullPath(const std::wstring& p) {
        wchar_t buf[MAX_PATH] = {0};
        GetFullPathNameW(p.c_str(), MAX_PATH, buf, nullptr);
        return buf;
    }

    static std::string GetProcArch(uint32_t pid) {
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!h) return "unknown";
        std::string arch = "x64";
        BOOL wow64 = FALSE;
        if (IsWow64Process(h, &wow64) && wow64) arch = "x86";
        CloseHandle(h);
        return arch;
    }

    static std::wstring toWide(const std::string& s) {
        if (s.empty()) return {};
        int len = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
        std::wstring w(len, L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], len);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        return w;
    }
};

} // namespace receipt
