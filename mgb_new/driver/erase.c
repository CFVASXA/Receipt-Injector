// erase.c - 反射式内存擦除 + 驱动隐藏探测 + SSDT 只读探测
#include "common.h"

// ============ 反射式内存擦除 ============
NTSTATUS EraseTraces(VOID)
{
    ULONG_PTR imageBase = (ULONG_PTR)&EraseTraces;
    imageBase &= ~(ULONG_PTR)0xFFF;
    ULONG_PTR probe = imageBase;
    BOOLEAN found = FALSE;
    for (INT i = 0; i < 0x100000 / 0x1000; i++)
    {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)probe;
        if (MmIsAddressValid(dos) && dos->e_magic == IMAGE_DOS_SIGNATURE)
        {
            PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(probe + dos->e_lfanew);
            if (MmIsAddressValid(nt) && nt->Signature == IMAGE_NT_SIGNATURE)
            {
                imageBase = probe;
                found = TRUE;
                break;
            }
        }
        probe -= 0x1000;
    }

    // 治本：扫描失败（映像头不在 1MB 范围内）时不得擦除，否则会误擦 EraseTraces 函数代码页。
    if (!found)
    {
        DBG_PRINT("[ReceiptDriver] 擦除中止：未定位到映像头\n");
        return STATUS_NOT_FOUND;
    }

    PMDL mdl = IoAllocateMdl((PVOID)imageBase, 0x400, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    __try
    {
        MmProbeAndLockPages(mdl, KernelMode, IoModifyAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        IoFreeMdl(mdl);
        return STATUS_ACCESS_VIOLATION;
    }

    PVOID mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
    if (mapped)
    {
        RtlZeroMemory(mapped, 0x400);
        MmUnmapLockedPages(mapped, mdl);
    }
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);

    DBG_PRINT("[ReceiptDriver] 已擦除映像头 @ 0x%llX\n", (ULONG64)imageBase);
    return STATUS_SUCCESS;
}

// ============ 驱动隐藏（只读 PsLoadedModuleList 可见性探测） ============
typedef struct _DRIVER_HIDE_REQ {
    ULONG64 probeBase;
    ULONG64 visible;
} DRIVER_HIDE_REQ, *PDRIVER_HIDE_REQ;

NTSTATUS HideDriverProbe(PVOID rawReq)
{
    PDRIVER_HIDE_REQ req = (PDRIVER_HIDE_REQ)rawReq;
    if (!req) return STATUS_INVALID_PARAMETER;

    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, L"PsLoadedModuleList");
    PVOID listHead = MmGetSystemRoutineAddress(&sym);
    if (!listHead)
    {
        req->visible = 0;
        return STATUS_SUCCESS;
    }

    ULONG_PTR target = req->probeBase;
    if (target == 0)
    {
        target = (ULONG_PTR)&HideDriverProbe & ~(ULONG_PTR)0xFFF;
        for (INT i = 0; i < 0x100000 / 0x1000; i++)
        {
            PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)target;
            if (MmIsAddressValid(dos) && dos->e_magic == IMAGE_DOS_SIGNATURE)
            {
                PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(target + dos->e_lfanew);
                if (MmIsAddressValid(nt) && nt->Signature == IMAGE_NT_SIGNATURE) break;
            }
            target -= 0x1000;
        }
    }

    req->visible = 0;
    __try
    {
        PLIST_ENTRY head = (PLIST_ENTRY)listHead;
        PLIST_ENTRY cur = head->Flink;
        ULONG guard = 0;
        while (cur && cur != head && guard < 0x10000)
        {
            if (!MmIsAddressValid(cur)) break;
            ULONG64 dllBase = *(ULONG64*)((PUCHAR)cur + 0x30);
            if (dllBase == target)
            {
                req->visible = 1;
                break;
            }
            cur = cur->Flink;
            guard++;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        req->visible = 0;
    }
    return STATUS_SUCCESS;
}

// ============ SSDT 只读探测 ============
typedef struct _SSDT_PROBE_REQ {
    ULONG64 tableBase;
    ULONG   serviceCount;
    ULONG64 shadowBase;
    ULONG   shadowCount;
} SSDT_PROBE_REQ, *PSSDT_PROBE_REQ;

NTSTATUS SsdtProbe(PVOID rawReq)
{
    PSSDT_PROBE_REQ req = (PSSDT_PROBE_REQ)rawReq;
    if (!req) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(req, sizeof(*req));

    UNICODE_STRING ksdSym, shadowSym;
    RtlInitUnicodeString(&ksdSym, L"KeServiceDescriptorTable");
    RtlInitUnicodeString(&shadowSym, L"KeServiceDescriptorTableShadow");

    PVOID ksd = MmGetSystemRoutineAddress(&ksdSym);
    if (ksd && MmIsAddressValid(ksd))
    {
        __try
        {
            req->tableBase = *(ULONG64*)ksd;
            req->serviceCount = *(ULONG*)((PUCHAR)ksd + 16);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { req->tableBase = 0; req->serviceCount = 0; }
    }

    PVOID shadow = MmGetSystemRoutineAddress(&shadowSym);
    if (shadow && MmIsAddressValid(shadow))
    {
        __try
        {
            req->shadowBase = *(ULONG64*)shadow;
            req->shadowCount = *(ULONG*)((PUCHAR)shadow + 16);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { req->shadowBase = 0; req->shadowCount = 0; }
    }

    return (req->tableBase || req->shadowBase) ? STATUS_SUCCESS : STATUS_PROCEDURE_NOT_FOUND;
}
