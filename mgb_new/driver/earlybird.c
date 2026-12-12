// earlybird.c - 驱动侧 Early Bird（镜像加载回调，进程初始化早期注入）
#include "common.h"

// ============ Early Bird 全局状态 ============
WCHAR   g_ebPath[260];
WCHAR   g_ebTarget[260];
CHAR    g_ebTargetA[260];
ULONG64 g_ebLdrLoadDll = 0;
BOOLEAN g_ebEnabled = FALSE;
BOOLEAN g_ebRegistered = FALSE;

NTSYSAPI PCHAR NTAPI PsGetProcessImageFileName(PEPROCESS Process);

typedef struct _EARLY_BIRD_REQ {
    ULONG64 ldrLoadDll;
    WCHAR   target[260];
    WCHAR   dllPath[260];
} EARLY_BIRD_REQ, *PEARLY_BIRD_REQ;

static BOOLEAN BaseNameIsW(PWCHAR full, PWCHAR name)
{
    ULONG fl = 0, nl = 0;
    while (full[fl]) fl++;
    while (name[nl]) nl++;
    if (nl == 0 || fl < nl) return FALSE;
    ULONG i = fl;
    while (i > 0 && full[i - 1] != L'\\' && full[i - 1] != L'/') i--;
    if (fl - i != nl) return FALSE;
    for (ULONG k = 0; k < nl; k++)
    {
        WCHAR a = full[i + k], b = name[k];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
        if (a != b) return FALSE;
    }
    return TRUE;
}

static BOOLEAN AnsiEqualsA(PCSTR a, PCSTR b)
{
    while (*a && *b)
    {
        CHAR ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (CHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (CHAR)(cb + 32);
        if (ca != cb) return FALSE;
        a++; b++;
    }
    return *a == *b;
}

static NTSTATUS EbQueueInject(void)
{
    SIZE_T pathLen = 0;
    while (pathLen < 260 && g_ebPath[pathLen] != L'\0') pathLen++;
    if (pathLen == 0 || pathLen >= 260) return STATUS_INVALID_PARAMETER;
    SIZE_T pathBytes = (pathLen + 1) * sizeof(WCHAR);

    SIZE_T regionSize = THUNK_SHELLCODE_MAX + pathBytes + 0x100;
    PVOID scBase = NULL;
    NTSTATUS st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &scBase, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(st)) return st;

    ULONG64 pathAddr = (ULONG64)(ULONG_PTR)scBase + THUNK_SHELLCODE_MAX;
    UCHAR sc[THUNK_SHELLCODE_MAX];
    SIZE_T scLen = BuildThunkShellcode(g_ebLdrLoadDll, pathAddr, (USHORT)(pathBytes - sizeof(WCHAR)), sc);
    __try
    {
        RtlCopyMemory(scBase, sc, scLen);
        RtlCopyMemory((PUCHAR)scBase + THUNK_SHELLCODE_MAX, g_ebPath, pathBytes);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        return STATUS_ACCESS_VIOLATION;
    }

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
        return st;
    }

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'cpaR');
    if (!apc)
    {
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeApc(apc, KeGetCurrentThread(), OriginalApcEnvironment, LdrKernelRoutine, NULL,
                    (RECEIPT_PKNORMAL_ROUTINE)(ULONG_PTR)scBase, UserMode, NULL);
    if (!KeInsertQueueApc(apc, scBase, NULL, IO_NO_INCREMENT))
    {
        ExFreePoolWithTag(apc, 'cpaR');
        PVOID fb = scBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

VOID EbLoadImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    UNREFERENCED_PARAMETER(ProcessId);
    UNREFERENCED_PARAMETER(ImageInfo);
    if (!g_ebEnabled) return;

    // 治本：PsSetLoadImageNotifyRoutine 回调的 FullImageName 参数【可能为 NULL】
    // （系统在进程创建早期无法取得镜像完整名时），必须判空，否则 FullImageName->Buffer
    // 空指针解引用 → 蓝屏（SYSTEM_THREAD_EXCEPTION_NOT_HANDLED）。
    if (!FullImageName || !FullImageName->Buffer)
        return;

    if (!BaseNameIsW(FullImageName->Buffer, L"ntdll.dll")) return;

    if (g_ebTargetA[0] != '\0')
    {
        PCHAR exeName = PsGetProcessImageFileName(PsGetCurrentProcess());
        if (!exeName || !AnsiEqualsA(exeName, g_ebTargetA)) return;
    }

    DBG_PRINT("[ReceiptDriver] Early Bird 触发，注入 PID=%llu\n", (ULONG64)(ULONG_PTR)PsGetCurrentProcessId());
    EbQueueInject();
}

NTSTATUS EarlyBirdSet(PVOID rawReq)
{
    PEARLY_BIRD_REQ req = (PEARLY_BIRD_REQ)rawReq;
    if (req->ldrLoadDll >= 0xFFFF800000000000ULL)
        return STATUS_INVALID_PARAMETER;

    SIZE_T pl = 0, tl = 0;
    while (pl < 260 && req->dllPath[pl] != L'\0') pl++;
    while (tl < 260 && req->target[tl] != L'\0') tl++;
    if (pl == 0 || pl >= 260) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(g_ebPath, sizeof(g_ebPath));
    RtlZeroMemory(g_ebTarget, sizeof(g_ebTarget));
    RtlZeroMemory(g_ebTargetA, sizeof(g_ebTargetA));
    RtlCopyMemory(g_ebPath, req->dllPath, pl * sizeof(WCHAR));
    RtlCopyMemory(g_ebTarget, req->target, tl * sizeof(WCHAR));
    for (SIZE_T k = 0; k < tl; k++) g_ebTargetA[k] = (CHAR)req->target[k];
    g_ebLdrLoadDll = req->ldrLoadDll;

    if (!g_ebRegistered)
    {
        if (NT_SUCCESS(PsSetLoadImageNotifyRoutine(EbLoadImageNotify)))
            g_ebRegistered = TRUE;
    }
    g_ebEnabled = TRUE;

    DBG_PRINT("[ReceiptDriver] Early Bird 已武装，目标=%S DLL=%ws\n", g_ebTargetA, g_ebPath);
    return STATUS_SUCCESS;
}
