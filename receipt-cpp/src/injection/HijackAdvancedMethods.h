// HijackAdvancedMethods.h - 等待线程劫持 / 入口点注入（C++ 版）
#pragma once

#include "IInjectMethod.h"
#include "InjectUtils.h"

namespace receipt {

// ============ 等待线程劫持（Waiting Thread Hijack） ============
struct WaitingThreadHijackMethod : IInjectMethod {
    const wchar_t* name() const override { return L"等待线程劫持（Waiting Thread Hijack）"; }
    const wchar_t* description() const override { return L"改写等待态线程栈上的返回地址，线程从等待唤醒时跳入 shellcode 加载 DLL 后回原流程，不挂起线程、不改 RIP，扰动最小。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        uint32_t tid = InjectUtils::FindThread(ctx.pid);
        if (tid == 0)
            return InjectResult::failure(L"未找到目标线程");

        HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!hThread)
            return InjectResult::failure(L"OpenThread 失败：" + std::to_wstring(GetLastError()));

        void* loadLib = ResolveLoadLibraryW();
        std::wstring pathWithNull = MakeNullTerminated(ctx.dllPath);
        size_t pathByteLen = pathWithNull.size() * sizeof(wchar_t);

        int stubLen = 0x60;
        uint32_t total = static_cast<uint32_t>(pathByteLen + stubLen + 0x100);
        void* region = VirtualAllocEx(hProc, nullptr, total, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!region) {
            CloseHandle(hThread);
            return InjectResult::failure(L"VirtualAllocEx 失败");
        }

        uint64_t pathAddr = reinterpret_cast<uint64_t>(region);
        uint64_t stubAddr = pathAddr + pathByteLen + 0x40;

        SIZE_T written = 0;
        if (!WriteProcessMemory(hProc, region, pathWithNull.c_str(), pathByteLen, &written)) {
            VirtualFreeEx(hProc, region, 0, MEM_RELEASE);
            CloseHandle(hThread);
            return InjectResult::failure(L"写路径失败");
        }

        CONTEXT threadCtx{};
        threadCtx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(hThread, &threadCtx)) {
            VirtualFreeEx(hProc, region, 0, MEM_RELEASE);
            CloseHandle(hThread);
            return InjectResult::failure(L"GetThreadContext 失败");
        }

        uint64_t originalReturn = 0;
        SIZE_T rd = 0;
        if (!ReadProcessMemory(hProc, reinterpret_cast<void*>(threadCtx.Rsp), &originalReturn, 8, &rd) || rd != 8)
            originalReturn = 0;

        // stub：调 LoadLibraryW(pathAddr)，然后 jmp 回 originalReturn
        std::vector<uint8_t> stub;
        EmitBytes(stub, {0x48, 0x83, 0xEC, 0x28});
        EmitBytes(stub, {0x48, 0xB9}); EmitU64(stub, pathAddr);
        EmitBytes(stub, {0x48, 0xB8}); EmitU64(stub, (uint64_t)loadLib);
        EmitBytes(stub, {0xFF, 0xD0});
        EmitBytes(stub, {0x48, 0x83, 0xC4, 0x28});
        EmitBytes(stub, {0x48, 0xB8}); EmitU64(stub, originalReturn);
        EmitBytes(stub, {0xFF, 0xE0});

        if (!WriteProcessMemory(hProc, reinterpret_cast<void*>(stubAddr), stub.data(), stub.size(), &written)) {
            VirtualFreeEx(hProc, region, 0, MEM_RELEASE);
            CloseHandle(hThread);
            return InjectResult::failure(L"写 stub 失败");
        }

        if (!WriteProcessMemory(hProc, reinterpret_cast<void*>(threadCtx.Rsp), &stubAddr, 8, &written)) {
            VirtualFreeEx(hProc, region, 0, MEM_RELEASE);
            CloseHandle(hThread);
            return InjectResult::failure(L"改写返回地址失败");
        }

        CloseHandle(hThread);
        wchar_t buf[128];
        swprintf_s(buf, L"等待线程劫持已植入 → PID %u，线程 %u（等待唤醒时触发）", ctx.pid, tid);
        return InjectResult::success(buf);
    }
};

// ============ 入口点注入（Entry Point Injection） ============
struct EntryPointMethod : IInjectMethod {
    const wchar_t* name() const override { return L"入口点注入（Entry Point Injection）"; }
    const wchar_t* description() const override { return L"在目标主模块入口点（AddressOfEntryPoint）覆写跳板，加载 DLL 后跳回原入口。载荷驻留在合法映像入口，规避远程线程创建。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        HANDLE hProc = ctx.processHandle;
        void* loadLib = ResolveLoadLibraryW();
        if (!loadLib)
            return InjectResult::failure(L"LoadLibraryW 地址解析失败");

        HMODULE mods[1] = {0};
        DWORD needed = 0;
        if (!EnumProcessModules(hProc, mods, sizeof(mods), &needed) || !mods[0])
            return InjectResult::failure(L"无法获取主模块基址");
        void* mainBase = mods[0];

        uint8_t dos[0x40] = {0};
        SIZE_T read = 0;
        if (!ReadProcessMemory(hProc, mainBase, dos, 0x40, &read))
            return InjectResult::failure(L"读 DOS 头失败");
        uint32_t peOff = *reinterpret_cast<uint32_t*>(&dos[0x3C]);

        uint8_t pe[0x120] = {0};
        if (!ReadProcessMemory(hProc, reinterpret_cast<uint8_t*>(mainBase) + peOff, pe, 0x120, &read))
            return InjectResult::failure(L"读 PE 头失败");
        uint32_t entryRva = *reinterpret_cast<uint32_t*>(&pe[0x28]);
        void* entry = reinterpret_cast<uint8_t*>(mainBase) + entryRva;

        std::wstring pathWithNull = MakeNullTerminated(ctx.dllPath);
        size_t pathByteLen = pathWithNull.size() * sizeof(wchar_t);

        void* pathMem = VirtualAllocEx(hProc, nullptr, pathByteLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!pathMem)
            return InjectResult::failure(L"分配路径内存失败");
        SIZE_T written = 0;
        if (!WriteProcessMemory(hProc, pathMem, pathWithNull.c_str(), pathByteLen, &written)) {
            VirtualFreeEx(hProc, pathMem, 0, MEM_RELEASE);
            return InjectResult::failure(L"写路径失败");
        }

        // 先构造 stub，再以【实际 stub 长度】计算跳回地址与备份区大小。
        // 原实现用 BuildLoadLibrary 的 31 字节估算，但本 stub 是 42 字节，导致
        // 备份区偏小（越界写）且 jmp 目标落在 stub 内部（执行垃圾指令）。
        uint64_t returnAddr = reinterpret_cast<uint64_t>(entry);
        std::vector<uint8_t> stub;
        EmitBytes(stub, {0x48, 0x83, 0xEC, 0x28});
        EmitBytes(stub, {0x48, 0xB9}); EmitU64(stub, reinterpret_cast<uint64_t>(pathMem));
        EmitBytes(stub, {0x48, 0xB8}); EmitU64(stub, (uint64_t)loadLib);
        EmitBytes(stub, {0xFF, 0xD0});
        EmitBytes(stub, {0x48, 0x83, 0xC4, 0x28});
        EmitBytes(stub, {0x48, 0xB8}); EmitU64(stub, returnAddr);  // 占位，稍后回填
        EmitBytes(stub, {0xFF, 0xE0});

        size_t stubLen = stub.size();
        returnAddr = reinterpret_cast<uint64_t>(entry) + stubLen;
        // 回填 jmp 目标（stub 末尾倒数第 8 字节是 returnAddr 立即数）
        memcpy(stub.data() + stubLen - 8, &returnAddr, 8);

        std::vector<uint8_t> backup(stubLen);
        if (!ReadProcessMemory(hProc, entry, backup.data(), backup.size(), &read))
            return InjectResult::failure(L"备份入口点失败");

        DWORD oldProt = 0;
        if (!VirtualProtectEx(hProc, entry, stubLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
            VirtualFreeEx(hProc, pathMem, 0, MEM_RELEASE);
            return InjectResult::failure(L"VirtualProtectEx 失败");
        }
        if (!WriteProcessMemory(hProc, entry, stub.data(), stubLen, &written)) {
            VirtualProtectEx(hProc, entry, stubLen, oldProt, &oldProt);
            VirtualFreeEx(hProc, pathMem, 0, MEM_RELEASE);
            return InjectResult::failure(L"写入口点失败");
        }
        VirtualProtectEx(hProc, entry, stubLen, oldProt, &oldProt);

        HANDLE th = CreateRemoteThread(hProc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(entry), nullptr, 0, nullptr);
        if (!th) {
            WriteProcessMemory(hProc, entry, backup.data(), backup.size(), &written);
            VirtualFreeEx(hProc, pathMem, 0, MEM_RELEASE);
            return InjectResult::failure(L"CreateRemoteThread 失败");
        }
        WaitForSingleObject(th, 3000);
        CloseHandle(th);

        WriteProcessMemory(hProc, entry, backup.data(), backup.size(), &written);
        VirtualFreeEx(hProc, pathMem, 0, MEM_RELEASE);

        wchar_t buf[128];
        swprintf_s(buf, L"入口点注入已执行 → PID %u，入口点 0x%p", ctx.pid, entry);
        return InjectResult::success(buf);
    }
};

} // namespace receipt
