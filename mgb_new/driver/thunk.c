// thunk.c - injdrv Thunk 注入（Section 映射 W→X + 内核 APC 执行 shellcode）
#include "common.h"

typedef struct _THUNK_INJECT_REQ {
    ULONG64 pid;
    ULONG64 tid;
    ULONG64 ldrLoadDll;
    WCHAR   path[260];
} THUNK_INJECT_REQ, *PTHUNK_INJECT_REQ;

// Thunk 注入的 APC 上下文：APC 执行完 shellcode 后由 KernelRoutine 统一回收
typedef struct _THUNK_APC_CTX {
    PVOID   localBase;
    HANDLE  sectionHandle;
} THUNK_APC_CTX;

static VOID ThunkKernelRoutine(
    _In_ PKAPC Apc,
    _Inout_ RECEIPT_PKNORMAL_ROUTINE* NormalRoutine,
    _Inout_ PVOID* NormalContext,
    _Inout_ PVOID* SystemArgument1,
    _Inout_ PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument2);

    // 治本（关键时序修复）：Windows APC 的 KernelRoutine 严格先于 NormalRoutine 执行。
    // NormalRoutine = targetBase（shellcode，位于 localBase section 视图内）。
    // 原实现在此 ZwUnmapViewOfSection(localBase)，导致 shellcode 执行时视图已被卸载 → 崩溃。
    // 正确做法：KernelRoutine 只回收内核池 ctx + KAPC，且 ZwClose(sectionHandle) 只减引用计数、
    // 不影响已映射视图（视图随目标进程退出自然回收），绝不 Unmap localBase。
    if (SystemArgument1 && *SystemArgument1)
    {
        THUNK_APC_CTX* ctx = (THUNK_APC_CTX*)*SystemArgument1;
        if (ctx->sectionHandle)
            ZwClose(ctx->sectionHandle);
        ExFreePoolWithTag(ctx, 'khtC');
    }
    ExFreePoolWithTag(Apc, 'khtR');
}

NTSTATUS ThunkInject(PVOID rawReq)
{
    PTHUNK_INJECT_REQ req = (PTHUNK_INJECT_REQ)rawReq;
    if (req->ldrLoadDll >= 0xFFFF800000000000ULL)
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

    HANDLE sectionHandle = NULL;
    LARGE_INTEGER secSize;
    secSize.QuadPart = THUNK_SHELLCODE_MAX + pathBytes + 0x100;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &oa, &secSize, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st)) goto done;

    PVOID localBase = NULL, targetBase = NULL;
    SIZE_T viewSize = 0;
    st = ZwMapViewOfSection(sectionHandle, ZwCurrentProcess(), &localBase, 0, 0, NULL, &viewSize, ViewUnmap, 0, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(st)) { ZwClose(sectionHandle); goto done; }
    targetBase = localBase;

    UCHAR sc[THUNK_SHELLCODE_MAX];
    ULONG64 pathAddr = (ULONG64)(ULONG_PTR)targetBase + THUNK_SHELLCODE_MAX;
    SIZE_T scLen = BuildThunkShellcode(req->ldrLoadDll, pathAddr, (USHORT)(pathBytes - sizeof(WCHAR)), sc);
    __try
    {
        RtlCopyMemory(targetBase, sc, scLen);
        RtlCopyMemory((PUCHAR)targetBase + THUNK_SHELLCODE_MAX, req->path, pathBytes);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; }

    // W→X：RWX → RX
    if (NT_SUCCESS(st))
    {
        ULONG oldProt = 0;
        PVOID base = targetBase;
        SIZE_T region = viewSize;
        st = ZwProtectVirtualMemory(ZwCurrentProcess(), &base, &region, PAGE_EXECUTE_READ, &oldProt);
    }

    if (!NT_SUCCESS(st)) { ZwUnmapViewOfSection(ZwCurrentProcess(), localBase); ZwClose(sectionHandle); goto done; }

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'khtR');
    if (!apc) { ZwUnmapViewOfSection(ZwCurrentProcess(), localBase); ZwClose(sectionHandle); st = STATUS_INSUFFICIENT_RESOURCES; goto done; }

    THUNK_APC_CTX* tctx = (THUNK_APC_CTX*)ExAllocatePoolWithTag(NonPagedPool, sizeof(THUNK_APC_CTX), 'khtC');
    if (!tctx) { ExFreePoolWithTag(apc, 'khtR'); ZwUnmapViewOfSection(ZwCurrentProcess(), localBase); ZwClose(sectionHandle); st = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    tctx->localBase = localBase;
    tctx->sectionHandle = sectionHandle;

    KeInitializeApc(apc, thread, OriginalApcEnvironment, ThunkKernelRoutine, NULL, (RECEIPT_PKNORMAL_ROUTINE)targetBase, UserMode, NULL);
    if (!KeInsertQueueApc(apc, tctx, NULL, IO_NO_INCREMENT))
    {
        ExFreePoolWithTag(tctx, 'khtC');
        ExFreePoolWithTag(apc, 'khtR');
        ZwUnmapViewOfSection(ZwCurrentProcess(), localBase);
        ZwClose(sectionHandle);
        st = STATUS_UNSUCCESSFUL;
        goto done;
    }

    DBG_PRINT("[ReceiptDriver] Thunk 注入 PID=%llu TID=%llu shellcode=0x%p\n", req->pid, req->tid, targetBase);
    st = STATUS_SUCCESS;

done:
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(thread);
    ObDereferenceObject(proc);
    return st;
}
