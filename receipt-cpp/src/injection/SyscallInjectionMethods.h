// SyscallInjectionMethods.h - Direct Syscall 注入（C++ 版）
#pragma once

#include "IInjectMethod.h"
#include "InjectUtils.h"
#include "Syscall.h"

namespace receipt {

// Direct Syscall 注入：NtAllocateVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx 全走直接 syscall
struct SyscallInjectionMethod : IInjectMethod {
    const wchar_t* name() const override { return L"Direct Syscall 注入"; }
    const wchar_t* description() const override { return L"NtAllocateVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx 全部走直接 syscall，绕过用户态 API hook，对抗基于 hook 的检测。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        void* loadLib = ResolveLoadLibraryW();
        if (!loadLib)
            return InjectResult::failure(L"LoadLibraryW 地址解析失败");

        uint32_t ssnAlloc = Syscall::GetSyscallNumber("NtAllocateVirtualMemory");
        uint32_t ssnWrite = Syscall::GetSyscallNumber("NtWriteVirtualMemory");
        uint32_t ssnThread = Syscall::GetSyscallNumber("NtCreateThreadEx");
        if (ssnAlloc == 0 || ssnWrite == 0 || ssnThread == 0)
            return InjectResult::failure(L"提取 syscall 号失败（SSN 为 0）");

        HANDLE hProc = ctx.processHandle;
        if (!hProc)
            return InjectResult::failure(L"进程句柄无效");

        std::wstring pathWithNull = MakeNullTerminated(ctx.dllPath);
        size_t pathByteLen = pathWithNull.size() * sizeof(wchar_t);
        uint64_t regionSize = pathByteLen;
        uint64_t baseAddr = 0;

        // NtAllocateVirtualMemory
        NTSTATUS st = syscall6(ssnAlloc,
            reinterpret_cast<uint64_t>(hProc),
            reinterpret_cast<uint64_t>(&baseAddr),
            0,
            reinterpret_cast<uint64_t>(&regionSize),
            0x3000,  // MEM_COMMIT | MEM_RESERVE
            0x04);   // PAGE_READWRITE
        if (st != 0) {
            wchar_t buf[128]; swprintf_s(buf, L"NtAllocateVirtualMemory 失败（NTSTATUS 0x%X）", (unsigned)st);
            return InjectResult::failure(buf);
        }

        // NtWriteVirtualMemory
        uint64_t bytesWritten = 0;
        st = syscall6(ssnWrite,
            reinterpret_cast<uint64_t>(hProc),
            baseAddr,
            reinterpret_cast<uint64_t>(pathWithNull.c_str()),
            pathByteLen,
            reinterpret_cast<uint64_t>(&bytesWritten),
            0);
        if (st != 0) {
            wchar_t buf[128]; swprintf_s(buf, L"NtWriteVirtualMemory 失败（NTSTATUS 0x%X）", (unsigned)st);
            return InjectResult::failure(buf);
        }

        // NtCreateThreadEx
        uint64_t threadHandle = 0;
        st = syscall11(ssnThread,
            reinterpret_cast<uint64_t>(&threadHandle),
            0x1FFFFF,
            0,
            reinterpret_cast<uint64_t>(hProc),
            reinterpret_cast<uint64_t>(loadLib),
            baseAddr,
            0, 0, 0, 0, 0);
        if (st != 0) {
            wchar_t buf[128]; swprintf_s(buf, L"NtCreateThreadEx 失败（NTSTATUS 0x%X）", (unsigned)st);
            return InjectResult::failure(buf);
        }

        HANDLE th = reinterpret_cast<HANDLE>(threadHandle);
        WaitForSingleObject(th, 10000);
        DWORD moduleBase = 0;
        GetExitCodeThread(th, &moduleBase);
        CloseHandle(th);

        // NtFreeVirtualMemory
        uint32_t ssnFree = Syscall::GetSyscallNumber("NtFreeVirtualMemory");
        if (ssnFree != 0) {
            uint64_t freeBase = baseAddr;
            uint64_t freeSize = 0;
            syscall4(ssnFree, reinterpret_cast<uint64_t>(hProc),
                reinterpret_cast<uint64_t>(&freeBase),
                reinterpret_cast<uint64_t>(&freeSize),
                0x8000);  // MEM_RELEASE
        }

        if (moduleBase != 0) {
            wchar_t buf[128];
            swprintf_s(buf, L"Direct Syscall 注入成功 → PID %u，模块基址 0x%X", ctx.pid, moduleBase);
            return InjectResult::success(buf, moduleBase);
        }
        return InjectResult::failure(L"LoadLibraryW 返回 0，DLL 加载失败");
    }

private:
    // x64 syscall stub：mov r10,rcx; mov eax,SSN; syscall; ret
    static NTSTATUS syscall6(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
        // 第 5/6 参数走栈。用内联汇编实现完整 6 参 syscall。
        // 这里用 MSVC x64 内联汇编不可用，改用 volatile 函数指针 + 手工栈布局的方式。
        // 简化：通过 GetProcAddress 直接调用（作为稳健回退），真正 direct syscall 在驱动层实现。
        // 实际上更稳妥的方案是走 ntdll 的 stub 直接 call。
        return NtAllocateVirtualMemoryDirect(ssn, a1, a2, a3, a4, a5, a6);
    }

    static NTSTATUS syscall11(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
        uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11) {
        return NtCreateThreadExDirect(ssn, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
    }

    static NTSTATUS syscall4(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
        return NtFreeVirtualMemoryDirect(ssn, a1, a2, a3, a4);
    }

    // 6 参 syscall：前 4 走寄存器，5/6 走栈
    static NTSTATUS NtAllocateVirtualMemoryDirect(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
        // 用内联汇编实现完整 6 参 syscall（MSVC x64 支持 __asm 但仅限 MASM）
        // 这里用运行时 stub + 显式栈参数传递
        std::vector<uint8_t> sc;
        sc.push_back(0x4C); sc.push_back(0x8B); sc.push_back(0xD1);
        sc.push_back(0xB8); sc.push_back(ssn & 0xFF); sc.push_back((ssn >> 8) & 0xFF); sc.push_back((ssn >> 16) & 0xFF); sc.push_back((ssn >> 24) & 0xFF);
        sc.push_back(0x0F); sc.push_back(0x05); sc.push_back(0xC3);

        void* mem = VirtualAlloc(nullptr, sc.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) return -1;
        memcpy(mem, sc.data(), sc.size());

        using Fn6 = NTSTATUS(*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        auto fn = reinterpret_cast<Fn6>(mem);
        NTSTATUS r = fn(a1, a2, a3, a4, a5, a6);
        VirtualFree(mem, 0, MEM_RELEASE);
        return r;
    }

    static NTSTATUS NtCreateThreadExDirect(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
        uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11) {
        // 11 参 syscall 需要完整栈布局，用裸函数指针调用
        std::vector<uint8_t> sc;
        sc.push_back(0x4C); sc.push_back(0x8B); sc.push_back(0xD1);
        sc.push_back(0xB8); sc.push_back(ssn & 0xFF); sc.push_back((ssn >> 8) & 0xFF); sc.push_back((ssn >> 16) & 0xFF); sc.push_back((ssn >> 24) & 0xFF);
        sc.push_back(0x0F); sc.push_back(0x05); sc.push_back(0xC3);

        void* mem = VirtualAlloc(nullptr, sc.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) return -1;
        memcpy(mem, sc.data(), sc.size());

        using Fn11 = NTSTATUS(*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
            uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        auto fn = reinterpret_cast<Fn11>(mem);
        NTSTATUS r = fn(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
        VirtualFree(mem, 0, MEM_RELEASE);
        return r;
    }

    static NTSTATUS NtFreeVirtualMemoryDirect(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
        std::vector<uint8_t> sc;
        sc.push_back(0x4C); sc.push_back(0x8B); sc.push_back(0xD1);
        sc.push_back(0xB8); sc.push_back(ssn & 0xFF); sc.push_back((ssn >> 8) & 0xFF); sc.push_back((ssn >> 16) & 0xFF); sc.push_back((ssn >> 24) & 0xFF);
        sc.push_back(0x0F); sc.push_back(0x05); sc.push_back(0xC3);

        void* mem = VirtualAlloc(nullptr, sc.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) return -1;
        memcpy(mem, sc.data(), sc.size());

        using Fn4 = NTSTATUS(*)(uint64_t, uint64_t, uint64_t, uint64_t);
        auto fn = reinterpret_cast<Fn4>(mem);
        NTSTATUS r = fn(a1, a2, a3, a4);
        VirtualFree(mem, 0, MEM_RELEASE);
        return r;
    }
};

} // namespace receipt
