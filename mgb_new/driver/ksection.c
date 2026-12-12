// ksection.c - 内核 Section 映射注入 DLL（创建 section 映射完整 DLL 进目标进程 + APC 执行 DllMain）
#include "common.h"

// Section 映射视图的 APC 释放例程：只回收 KAPC。
// 治本（关键时序修复）：Windows APC 的 KernelRoutine 严格先于 NormalRoutine 执行。
// NormalRoutine = dllMain（位于 localBase section 视图内），*NormalContext = localBase（hModule）。
// 原实现在此 ZwUnmapViewOfSection(*NormalContext)，导致 DllMain 执行时视图已被卸载 → 崩溃。
// 正确做法：只回收内核池 KAPC，绝不 Unmap 视图（视图随目标进程退出自然回收）。
static VOID SectionViewKernelRoutine(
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
    ExFreePoolWithTag(Apc, 'kscR');
}

NTSTATUS KernelSectionInject(PVOID rawReq)
{
    PKERNEL_SECTION_INJ_REQ req = (PKERNEL_SECTION_INJ_REQ)rawReq;
    if (!req || req->dllSize < 0x200 || req->dllSize > 64 * 1024 * 1024)
        return STATUS_INVALID_PARAMETER;

    PUCHAR dllBytes = (PUCHAR)(req + 1);
    if (dllBytes[0] != 'M' || dllBytes[1] != 'Z')
        return STATUS_INVALID_PARAMETER;

    ULONG64 size = req->dllSize;
    ULONG32 peOff = *(ULONG32*)(dllBytes + 0x3C);
    if (peOff < 0x40 || peOff + 0x100 > size) return STATUS_INVALID_PARAMETER;

    // 目标进程 + 线程
    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    PETHREAD thread = NULL;
    if (req->tid != 0)
    {
        st = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)req->tid, &thread);
        if (!NT_SUCCESS(st)) { ObDereferenceObject(proc); return st; }
    }
    else
    {
        // tid==0：未指定线程，此实现需具体线程，返回错误
        ObDereferenceObject(proc);
        return STATUS_INVALID_PARAMETER;
    }

    KAPC_STATE apcState;
    KeStackAttachProcess(proc, &apcState);

    // 1. 创建 section，把 DLL 文件映射进来（PAGE_EXECUTE_READWRITE 便于写，之后翻转）
    HANDLE sectionHandle = NULL;
    LARGE_INTEGER secSize;
    secSize.QuadPart = (LONGLONG)size;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &oa, &secSize, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st)) { KeUnstackDetachProcess(&apcState); ObDereferenceObject(thread); ObDereferenceObject(proc); return st; }

    // 2. 映射 section 到目标进程
    PVOID localBase = NULL;
    SIZE_T viewSize = 0;
    st = ZwMapViewOfSection(sectionHandle, ZwCurrentProcess(), &localBase, 0, 0, NULL, &viewSize, ViewUnmap, 0, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(st)) { ZwClose(sectionHandle); KeUnstackDetachProcess(&apcState); ObDereferenceObject(thread); ObDereferenceObject(proc); return st; }

    // 3. 拷贝 DLL 字节到映射视图
    __try { RtlCopyMemory(localBase, dllBytes, (SIZE_T)size); }
    __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; }

    // 4. W→X：RWX → RX
    if (NT_SUCCESS(st))
    {
        ULONG oldProt = 0;
        PVOID base = localBase;
        SIZE_T region = viewSize;
        st = ZwProtectVirtualMemory(ZwCurrentProcess(), &base, &region, PAGE_EXECUTE_READ, &oldProt);
    }

    if (!NT_SUCCESS(st)) { ZwUnmapViewOfSection(ZwCurrentProcess(), localBase); ZwClose(sectionHandle); KeUnstackDetachProcess(&apcState); ObDereferenceObject(thread); ObDereferenceObject(proc); return st; }

    // 5. 内核 APC 执行 DllMain（entryPoint = DllMain RVA + 映射基址）
    ULONG32 entryPoint = *(ULONG32*)(dllBytes + peOff + 0x28);
    if (entryPoint == 0 || (ULONG64)entryPoint >= viewSize)
    {
        ZwUnmapViewOfSection(ZwCurrentProcess(), localBase);
        ZwClose(sectionHandle);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PVOID dllMain = (PUCHAR)localBase + entryPoint;
    if (!MmIsAddressValid(dllMain))
    {
        ZwUnmapViewOfSection(ZwCurrentProcess(), localBase);
        ZwClose(sectionHandle);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'kscR');
    if (!apc) { ZwUnmapViewOfSection(ZwCurrentProcess(), localBase); ZwClose(sectionHandle); KeUnstackDetachProcess(&apcState); ObDereferenceObject(thread); ObDereferenceObject(proc); return STATUS_INSUFFICIENT_RESOURCES; }

    // DllMain 是 __stdcall(hModule, reason, reserved)，x64 下 UserMode APC 的
    // NormalRoutine(NormalContext, SystemArgument1, SystemArgument2) 映射为
    // rcx=hModule, rdx=reason, r8=reserved。因此：
    //   NormalContext = localBase（hModule）
    //   SystemArgument1 = (PVOID)1（DLL_PROCESS_ATTACH）
    //   SystemArgument2 = NULL（reserved）
    KeInitializeApc(apc, thread, OriginalApcEnvironment, SectionViewKernelRoutine, NULL,
                    (RECEIPT_PKNORMAL_ROUTINE)dllMain, UserMode, localBase);

    if (!KeInsertQueueApc(apc, (PVOID)1, NULL, IO_NO_INCREMENT))
    {
        ExFreePoolWithTag(apc, 'kscR');
        ZwUnmapViewOfSection(ZwCurrentProcess(), localBase);
        ZwClose(sectionHandle);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(thread);
        ObDereferenceObject(proc);
        return STATUS_UNSUCCESSFUL;
    }

    // 注意：SectionViewKernelRoutine 只回收 KAPC（不 Unmap localBase，因 DllMain 执行依赖该视图）；
    // 视图随目标进程退出自然回收。此处 ZwClose(sectionHandle) 只减引用计数，不影响已映射视图。
    ZwClose(sectionHandle);
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(thread);
    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] 内核 Section 映射注入 DLL PID=%llu base=0x%p\n", req->pid, localBase);
    return STATUS_SUCCESS;
}
