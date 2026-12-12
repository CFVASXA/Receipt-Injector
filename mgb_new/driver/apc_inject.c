// apc_inject.c - 内核 APC 注入（UserMode APC → LoadLibraryW / LdrLoadDll）+ shellcode 生成
#include "common.h"

// APC 类型 / KeInitializeApc / KeInsertQueueApc 声明已移至 common.h（跨模块复用）

// ============ shellcode 生成（Thunk/Thunkless/EarlyBird 共用） ============
// 生成 Thunk shellcode：在 rcx=路径 的前提下调用 [ldrLoadDll]。
// pathLenBytes = DLL 路径字节长度（不含结尾 '\0'），动态构造 UNICODE_STRING.Length。
SIZE_T BuildThunkShellcode(ULONG64 ldrLoadDll, ULONG64 pathAddr, USHORT pathLenBytes, PUCHAR outBuf)
{
    PUCHAR p = outBuf;
    // sub rsp,0x28
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xEC; *p++ = 0x28;
    // UNICODE_STRING { Length:u16, MaximumLength:u16, Buffer:ptr } 于栈上，用真实路径长度
    *p++ = 0x66; *p++ = 0xC7; *p++ = 0x44; *p++ = 0x24; *p++ = 0x30;   // mov word [rsp+0x30], pathLenBytes
    *(USHORT*)p = pathLenBytes; p += 2;
    *p++ = 0x66; *p++ = 0xC7; *p++ = 0x44; *p++ = 0x24; *p++ = 0x32;   // mov word [rsp+0x32], pathLenBytes+2
    *(USHORT*)p = (USHORT)(pathLenBytes + sizeof(WCHAR)); p += 2;
    *p++ = 0x48; *p++ = 0xB8;                                           // mov rax, pathAddr
    *(ULONG64*)p = pathAddr; p += 8;
    *p++ = 0x48; *p++ = 0x89; *p++ = 0x44; *p++ = 0x24; *p++ = 0x38;   // mov [rsp+0x38], rax  (UNICODE_STRING.Buffer 在 offset 0x08)
    // LdrLoadDll(NULL, 0, &us, &module)
    *p++ = 0x48; *p++ = 0x33; *p++ = 0xC9;                             // xor rcx, rcx
    *p++ = 0x48; *p++ = 0x33; *p++ = 0xD2;                             // xor rdx, rdx
    *p++ = 0x48; *p++ = 0x8D; *p++ = 0x4C; *p++ = 0x24; *p++ = 0x30;   // lea r8, [rsp+0x30]
    *p++ = 0x4C; *p++ = 0x8D; *p++ = 0x4C; *p++ = 0x24; *p++ = 0x40;   // lea r9, [rsp+0x40]
    *p++ = 0x48; *p++ = 0xB8;                                           // mov rax, ldrLoadDll
    *(ULONG64*)p = ldrLoadDll; p += 8;
    *p++ = 0xFF; *p++ = 0xD0;                                           // call rax
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xC4; *p++ = 0x28;                 // add rsp,0x28
    *p++ = 0xC3;                                                        // ret
    return (SIZE_T)(p - outBuf);
}

// ============ 内核 APC 注入（UserMode APC → LoadLibraryW） ============
// KernelApcInject 专用内核例程：只回收 KAPC。
// 治本（关键时序修复）：Windows APC 的 KernelRoutine 严格【先于】 NormalRoutine 执行，
// 而 NormalRoutine（LoadLibraryW）需要 *NormalContext（userPath）作为参数。
// 原实现在此释放 userPath，导致 LoadLibraryW 执行时读到已释放内存 → 目标进程崩溃。
// 正确做法：KernelRoutine 只回收内核池 KAPC，绝不释放 NormalRoutine 将要使用的用户态内存。
// userPath 随目标进程退出自然回收（牺牲少量残留换绝对稳定，与 khijack.c 治本思路一致）。
// 跨模块复用（ksection.c 也用），故非 static。
VOID ApcKernelRoutineFreePath(
    _In_ PKAPC Apc,
    _Inout_ RECEIPT_PKNORMAL_ROUTINE* NormalRoutine,
    _Inout_ PVOID* NormalContext,
    _Inout_ PVOID* SystemArgument1,
    _Inout_ PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    ExFreePoolWithTag(Apc, 'cpaR');
}

NTSTATUS KernelApcInject(PKERNEL_APC_INJECT_REQ req)
{
    if (req->loadLibraryW >= 0xFFFF800000000000ULL)
        return STATUS_INVALID_PARAMETER;

    SIZE_T pathLen = 0;
    while (pathLen < 260 && req->path[pathLen] != L'\0') pathLen++;
    if (pathLen == 0 || pathLen >= 260) return STATUS_INVALID_PARAMETER;
    SIZE_T pathBytes = (pathLen + 1) * sizeof(WCHAR);

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    PETHREAD thread = NULL;
    st = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)req->tid, &thread);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(proc); return st; }

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'cpaR');
    if (!apc) { ObDereferenceObject(thread); ObDereferenceObject(proc); return STATUS_INSUFFICIENT_RESOURCES; }

    KAPC_STATE apcState;
    KeStackAttachProcess(proc, &apcState);

    PVOID userPath = NULL;
    SIZE_T regionSize = pathBytes;
    st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &userPath, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(st))
    {
        KeUnstackDetachProcess(&apcState);
        ExFreePoolWithTag(apc, 'cpaR');
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return st;
    }

    __try { RtlCopyMemory(userPath, req->path, pathBytes); }
    __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; }

    KeUnstackDetachProcess(&apcState);

    if (!NT_SUCCESS(st))
    {
        // 治本：释放目标进程内已分配的 userPath，防内存泄漏（需重新 attach）
        KAPC_STATE asFree; KeStackAttachProcess(proc, &asFree);
        PVOID fb = userPath; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&asFree);
        ExFreePoolWithTag(apc, 'cpaR');
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return st;
    }

    KeInitializeApc(apc, thread, OriginalApcEnvironment, ApcKernelRoutineFreePath, NULL,
                    (RECEIPT_PKNORMAL_ROUTINE)(ULONG_PTR)req->loadLibraryW, UserMode, userPath);

    if (!KeInsertQueueApc(apc, NULL, NULL, IO_NO_INCREMENT))
    {
        // 治本：APC 未入队时 ApcKernelRoutineFreePath 不会执行，须手动释放 userPath
        KAPC_STATE asFree; KeStackAttachProcess(proc, &asFree);
        PVOID fb = userPath; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&asFree);
        ExFreePoolWithTag(apc, 'cpaR');
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_UNSUCCESSFUL;
    }

    ObDereferenceObject(thread);
    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] 内核 APC 注入 PID=%llu TID=%llu\n", req->pid, req->tid);
    return STATUS_SUCCESS;
}

// ============ 内核 APC Thunkless（LdrLoadDll 直调，UserMode APC + shellcode 中转） ============
VOID LdrKernelRoutine(
    _In_ PKAPC Apc,
    _Inout_ RECEIPT_PKNORMAL_ROUTINE* NormalRoutine,
    _Inout_ PVOID* NormalContext,
    _Inout_ PVOID* SystemArgument1,
    _Inout_ PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    // 治本（关键时序修复）：不再释放 *SystemArgument1（scBase）。
    // NormalRoutine = scBase（Thunkless/EarlyBird 的用户态 shellcode），KernelRoutine
    // 先于 NormalRoutine 执行，若在此释放 scBase，shellcode 执行时读到已释放页 → 崩溃。
    // 只回收内核池 KAPC；scBase 随目标进程退出自然回收。
    ExFreePoolWithTag(Apc, 'cpaR');
}

NTSTATUS KernelApcLdrInject(PKERNEL_APC_INJECT_REQ req)
{
    if (req->loadLibraryW >= 0xFFFF800000000000ULL)
        return STATUS_INVALID_PARAMETER;

    SIZE_T pathLen = 0;
    while (pathLen < 260 && req->path[pathLen] != L'\0') pathLen++;
    if (pathLen == 0 || pathLen >= 260) return STATUS_INVALID_PARAMETER;
    SIZE_T pathBytes = (pathLen + 1) * sizeof(WCHAR);

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    PETHREAD thread = NULL;
    st = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)req->tid, &thread);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(proc); return st; }

    KAPC_STATE apcState;
    KeStackAttachProcess(proc, &apcState);

    SIZE_T regionSize = THUNK_SHELLCODE_MAX + pathBytes + 0x100;
    PVOID scBase = NULL;
    st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &scBase, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(st)) { KeUnstackDetachProcess(&apcState); ObDereferenceObject(thread); ObDereferenceObject(proc); return st; }

    ULONG64 pathAddr = (ULONG64)(ULONG_PTR)scBase + THUNK_SHELLCODE_MAX;
    UCHAR sc[THUNK_SHELLCODE_MAX];
    SIZE_T scLen = BuildThunkShellcode(req->loadLibraryW, pathAddr, (USHORT)(pathBytes - sizeof(WCHAR)), sc);
    __try
    {
        RtlCopyMemory(scBase, sc, scLen);
        RtlCopyMemory((PUCHAR)scBase + THUNK_SHELLCODE_MAX, req->path, pathBytes);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_ACCESS_VIOLATION;
    }

    // W→X：RW → RX
    {
        PVOID base = scBase;
        SIZE_T region = regionSize;
        ULONG oldProt = 0;
        st = ZwProtectVirtualMemory(ZwCurrentProcess(), &base, &region, PAGE_EXECUTE_READ, &oldProt);
    }
    if (!NT_SUCCESS(st))
    {
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return st;
    }

    KeUnstackDetachProcess(&apcState);

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'cpaR');
    if (!apc)
    {
        KAPC_STATE as2; KeStackAttachProcess(proc, &as2);
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&as2);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeApc(apc, thread, OriginalApcEnvironment, LdrKernelRoutine, NULL,
                    (RECEIPT_PKNORMAL_ROUTINE)(ULONG_PTR)scBase, UserMode, NULL);

    if (!KeInsertQueueApc(apc, scBase, NULL, IO_NO_INCREMENT))
    {
        ExFreePoolWithTag(apc, 'cpaR');
        KAPC_STATE as2; KeStackAttachProcess(proc, &as2);
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&as2);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_UNSUCCESSFUL;
    }

    ObDereferenceObject(thread);
    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] Thunkless LdrLoadDll 注入 PID=%llu TID=%llu shellcode=0x%p\n", req->pid, req->tid, scBase);
    return STATUS_SUCCESS;
}
