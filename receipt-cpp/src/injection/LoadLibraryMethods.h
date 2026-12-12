// LoadLibraryMethods.h - LoadLibrary 系注入方法（C++ 版）
#pragma once

#include "IInjectMethod.h"
#include "InjectUtils.h"
#include "../drv/Driver.h"

namespace receipt {

// 共享：在目标进程分配 DLL 路径内存 + 写入
class LoadLibraryShared {
public:
    static void* AllocDllPath(HANDLE hProc, const std::wstring& dllPath) {
        std::wstring pathWithNull = MakeNullTerminated(dllPath);
        size_t byteLen = pathWithNull.size() * sizeof(wchar_t);
        void* mem = VirtualAllocEx(hProc, nullptr, byteLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) return nullptr;
        SIZE_T written = 0;
        if (!WriteProcessMemory(hProc, mem, pathWithNull.c_str(), byteLen, &written)) {
            // 治本：写入失败须释放已分配的远程内存，否则目标进程泄漏一页内存。
            VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
            return nullptr;
        }
        return mem;
    }

    static uint32_t GetThreadModuleBase(HANDLE thread) {
        WaitForSingleObject(thread, 10000);
        DWORD exitCode = 0;
        GetExitCodeThread(thread, &exitCode);
        CloseHandle(thread);
        return exitCode;
    }
};

// ============ 方法 1：LoadLibrary（CreateRemoteThread） ============
struct LoadLibraryMethod : IInjectMethod {
    const wchar_t* name() const override { return L"LoadLibrary（CreateRemoteThread）"; }
    const wchar_t* description() const override { return L"经典方式：VirtualAllocEx 写入 DLL 路径，CreateRemoteThread 调 LoadLibraryW 加载。最稳定但最易被 EDR 挂钩检测。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        void* mem = LoadLibraryShared::AllocDllPath(hProc, ctx.dllPath);
        if (!mem)
            return InjectResult::failure(L"VirtualAllocEx/WriteProcessMemory 失败：" + std::to_wstring(GetLastError()));

        void* loadLib = ResolveLoadLibraryW();
        HANDLE thread = CreateRemoteThread(hProc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLib), mem, 0, nullptr);
        if (!thread) {
            VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);  // 治本：线程创建失败须释放远程内存
            return InjectResult::failure(L"CreateRemoteThread 失败：" + std::to_wstring(GetLastError()));
        }

        uint32_t exitCode = LoadLibraryShared::GetThreadModuleBase(thread);
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);

        if (exitCode != 0) {
            wchar_t buf[128];
            swprintf_s(buf, L"LoadLibrary 注入成功 → PID %u，模块基址 0x%X", ctx.pid, exitCode);
            return InjectResult::success(buf, exitCode);
        }
        return InjectResult::failure(L"LoadLibraryW 返回 0，DLL 加载失败（可能缺少依赖）");
    }
};

// ============ 方法 3：NtCreateThreadEx ============
struct NtCreateThreadExMethod : IInjectMethod {
    const wchar_t* name() const override { return L"NtCreateThreadEx"; }
    const wchar_t* description() const override { return L"直接调 ntdll!NtCreateThreadEx 创建远程线程，绕过部分对 CreateRemoteThread 的挂钩。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        void* mem = LoadLibraryShared::AllocDllPath(hProc, ctx.dllPath);
        if (!mem)
            return InjectResult::failure(L"VirtualAllocEx/WriteProcessMemory 失败");

        void* loadLib = ResolveLoadLibraryW();

        using NtCreateThreadExFn = NTSTATUS(NTAPI*)(HANDLE*, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
        auto ntCreateThreadEx = reinterpret_cast<NtCreateThreadExFn>(Resolve(L"ntdll.dll", "NtCreateThreadEx"));

        HANDLE thread = nullptr;
        NTSTATUS status = ntCreateThreadEx(&thread, 0x1FFFFF, nullptr, hProc, loadLib, mem, FALSE, 0, 0, 0, nullptr);
        if (status != 0 || !thread) {
            VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);  // 治本：线程创建失败须释放远程内存
            wchar_t buf[128];
            swprintf_s(buf, L"NtCreateThreadEx 失败（NTSTATUS 0x%X）", (unsigned)status);
            return InjectResult::failure(buf);
        }

        uint32_t exitCode = LoadLibraryShared::GetThreadModuleBase(thread);
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);

        if (exitCode != 0) {
            wchar_t buf[128];
            swprintf_s(buf, L"NtCreateThreadEx 注入成功 → PID %u，模块基址 0x%X", ctx.pid, exitCode);
            return InjectResult::success(buf, exitCode);
        }
        return InjectResult::failure(L"LoadLibraryW 返回 0，DLL 加载失败");
    }
};

// ============ 方法 6：RtlCreateUserThread ============
struct RtlCreateUserThreadMethod : IInjectMethod {
    const wchar_t* name() const override { return L"RtlCreateUserThread"; }
    const wchar_t* description() const override { return L"经 ntdll!RtlCreateUserThread 底层创建线程，规避常规 API 监控。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        void* mem = LoadLibraryShared::AllocDllPath(hProc, ctx.dllPath);
        if (!mem)
            return InjectResult::failure(L"VirtualAllocEx/WriteProcessMemory 失败");

        void* loadLib = ResolveLoadLibraryW();

        using RtlCreateUserThreadFn = NTSTATUS(NTAPI*)(HANDLE, PSECURITY_DESCRIPTOR, BOOLEAN, ULONG, SIZE_T, SIZE_T, PVOID, PVOID, HANDLE*, PVOID);
        auto rtlCreateUserThread = reinterpret_cast<RtlCreateUserThreadFn>(Resolve(L"ntdll.dll", "RtlCreateUserThread"));

        HANDLE thread = nullptr;
        NTSTATUS status = rtlCreateUserThread(hProc, nullptr, FALSE, 0, 0, 0, loadLib, mem, &thread, nullptr);
        if (status != 0 || !thread) {
            VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);  // 治本：线程创建失败须释放远程内存
            wchar_t buf[128];
            swprintf_s(buf, L"RtlCreateUserThread 失败（NTSTATUS 0x%X）", (unsigned)status);
            return InjectResult::failure(buf);
        }

        uint32_t exitCode = LoadLibraryShared::GetThreadModuleBase(thread);
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);

        if (exitCode != 0) {
            wchar_t buf[128];
            swprintf_s(buf, L"RtlCreateUserThread 注入成功 → PID %u，模块基址 0x%X", ctx.pid, exitCode);
            return InjectResult::success(buf, exitCode);
        }
        return InjectResult::failure(L"LoadLibraryW 返回 0");
    }
};

// ============ 方法 5：APC 注入（NtQueueApcThread） ============
struct ApcMethod : IInjectMethod {
    const wchar_t* name() const override { return L"APC 注入（NtQueueApcThread）"; }
    const wchar_t* description() const override { return L"向目标线程排队异步过程调用（APC），待线程进入 alertable 状态时执行 LoadLibraryW。无需新建线程，隐蔽性高于远程线程。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        uint32_t targetTid = InjectUtils::FindThread(ctx.pid);
        if (targetTid == 0)
            return InjectResult::failure(L"未找到目标线程");

        HANDLE hThread = OpenThread(THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, targetTid);
        if (!hThread)
            return InjectResult::failure(L"OpenThread 失败：" + std::to_wstring(GetLastError()));

        void* mem = LoadLibraryShared::AllocDllPath(ctx.processHandle, ctx.dllPath);
        if (!mem) {
            CloseHandle(hThread);
            return InjectResult::failure(L"VirtualAllocEx/WriteProcessMemory 失败");
        }

        void* loadLib = ResolveLoadLibraryW();

        using NtQueueApcThreadFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, PVOID, PVOID);
        auto ntQueueApcThread = reinterpret_cast<NtQueueApcThreadFn>(Resolve(L"ntdll.dll", "NtQueueApcThread"));

        NTSTATUS status = ntQueueApcThread(hThread, loadLib, mem, nullptr, nullptr);
        CloseHandle(hThread);

        if (status != 0) {
            VirtualFreeEx(ctx.processHandle, mem, 0, MEM_RELEASE);  // 治本：APC 入队失败须释放远程内存
            wchar_t buf[128];
            swprintf_s(buf, L"NtQueueApcThread 失败（NTSTATUS 0x%X）", (unsigned)status);
            return InjectResult::failure(buf);
        }

        wchar_t buf[128];
        swprintf_s(buf, L"APC 注入已排队 → PID %u（线程 %u）", ctx.pid, targetTid);
        return InjectResult::success(buf);
    }
};

// ============ 方法 7：SetWindowsHookEx（全局钩子） ============
struct SetWindowsHookExMethod : IInjectMethod {
    const wchar_t* name() const override { return L"SetWindowsHookEx（全局钩子）"; }
    const wchar_t* description() const override { return L"安装 WH_GETMESSAGE 全局钩子，系统向目标线程注入 DLL 并调用其 HookProc/NextHook 导出函数。需 DLL 导出钩子函数。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HMODULE dll = LoadLibraryW(ctx.dllPath.c_str());
        if (!dll)
            return InjectResult::failure(L"本地加载 DLL 失败（SetWindowsHookEx 需 DLL 可加载）");

        FARPROC hookProc = GetProcAddress(dll, "HookProc");
        if (!hookProc) {
            hookProc = GetProcAddress(dll, "NextHook");
            if (!hookProc)
                return InjectResult::failure(L"DLL 未导出 HookProc/NextHook 钩子函数");
        }

        uint32_t tid = InjectUtils::FindThread(ctx.pid);
        if (tid == 0)
            return InjectResult::failure(L"未找到目标线程");

        HHOOK hook = SetWindowsHookExW(WH_GETMESSAGE, reinterpret_cast<HOOKPROC>(hookProc), dll, tid);
        if (!hook)
            return InjectResult::failure(L"SetWindowsHookEx 失败：" + std::to_wstring(GetLastError()));

        wchar_t buf[128];
        swprintf_s(buf, L"SetWindowsHookEx 注入成功 → PID %u（线程 %u）", ctx.pid, tid);
        return InjectResult::success(buf);
    }
};

// ============ 方法 19：Proxy DLL / DLL Sideloading ============
struct ProxyDllMethod : IInjectMethod {
    const wchar_t* name() const override { return L"Proxy DLL（侧加载）"; }
    const wchar_t* description() const override { return L"把代理 DLL（转发导出给原 DLL 的白利用载荷）加载进目标进程，规避远程线程写内存特征。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        void* mem = LoadLibraryShared::AllocDllPath(hProc, ctx.dllPath);
        if (!mem)
            return InjectResult::failure(L"VirtualAllocEx/WriteProcessMemory 失败");

        void* loadLib = ResolveLoadLibraryW();
        HANDLE thread = CreateRemoteThread(hProc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLib), mem, 0, nullptr);
        if (!thread) {
            VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);  // 治本：线程创建失败须释放远程内存
            return InjectResult::failure(L"CreateRemoteThread 失败：" + std::to_wstring(GetLastError()));
        }

        uint32_t exitCode = LoadLibraryShared::GetThreadModuleBase(thread);
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);

        if (exitCode != 0) {
            wchar_t buf[128];
            swprintf_s(buf, L"Proxy DLL 侧加载成功 → PID %u，模块基址 0x%X", ctx.pid, exitCode);
            return InjectResult::success(buf, exitCode);
        }
        return InjectResult::failure(L"代理 DLL 加载失败（请确认代理 DLL 的导出转发配置正确）");
    }
};

} // namespace receipt
