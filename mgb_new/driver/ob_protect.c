// ob_protect.c - Ob 回调进程保护 + 隐藏 DLL（PEB 摘链）
#include "common.h"

// ============ Ob 回调：进程句柄保护 ============
static BOOLEAN IsProtected(ULONG pid)
{
    // 无锁读：读单个 ULONG 在 x64 原子。最坏读到"旧值"（误判为未保护），
    // 不会蓝屏。写入侧用"先写元素再 InterlockedIncrement count"保证可见性顺序。
    for (INT i = 0; i < g_protectedCount; i++)
        if (g_protected[i] == pid)
            return TRUE;
    return FALSE;
}

static OB_PREOP_CALLBACK_STATUS PreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (Info->ObjectType != *PsProcessType)
        return OB_PREOP_SUCCESS;

    PEPROCESS proc = (PEPROCESS)Info->Object;
    ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);

    if (IsProtected(pid))
    {
        const ACCESS_MASK deny =
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
            PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION;

        // 区分 Operation 类型，避免访问错误的结构体字段导致蓝屏。
        switch (Info->Operation)
        {
        case OB_OPERATION_HANDLE_CREATE:
            Info->Parameters->CreateHandleInformation.DesiredAccess &= ~deny;
            break;
        case OB_OPERATION_HANDLE_DUPLICATE:
            Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~deny;
            break;
        default:
            break;
        }
    }
    return OB_PREOP_SUCCESS;
}

// 注册 Ob 回调。
//
// 【关键修复：altitude 冲突自愈】
// 背景：BYOVD 手动映射的驱动实例没有正规 DriverUnload，其映像驻留内核、
// Ob 回调无法注销，会永久占用一个 altitude。此前用单一固定 altitude
// "7657.124"，导致：只要历史上做过一次 BYOVD 映射（哪怕之后改用 SCM 正规
// 加载），新实例注册 Ob 回调必然 STATUS_FLT_INSTANCE_ALTITUDE_COLLISION，
// 「隐藏自身」永久失效，只能重启系统才能恢复。
//
// 现改为：优先使用 "7657.124"（与历史一致），若冲突则序号递增重试，
// 直到找到一个空闲 altitude（7657.124 → 7657.125 → … → 7657.200）。
//
// 安全性：残留旧回调指向的旧映像通常仍驻留内核（BYOVD 映射的 NonPagedPool
// 内存不会自动释放），其 PreOperation 仍指向同一段有效代码；且多个回调只是
// 各自独立执行同一进程保护逻辑，多一个无害，不会悬空崩溃。相比「注册直接
// 失败导致功能全废」，递增重试是正确取舍。
static NTSTATUS RegisterObCallbacks(void)
{
    if (g_obHandle != NULL)
        return STATUS_SUCCESS;

    NTSTATUS last = STATUS_UNSUCCESSFUL;

    for (ULONG seq = 124; seq <= 200; seq++)
    {
        WCHAR altBuf[32];
        // 不用 RtlStringCchPrintfW：当前 native driver link 配置未链接 UCRT，
        // 该调用会引入 __stdio_common_vswprintf 并导致 LNK2019。
        // 7657. + 3 位十进制序号（124..200）手工构造，缓冲区固定且有界。
        altBuf[0] = L'7'; altBuf[1] = L'6'; altBuf[2] = L'5'; altBuf[3] = L'7'; altBuf[4] = L'.';
        altBuf[5] = (WCHAR)(L'0' + (seq / 100));
        altBuf[6] = (WCHAR)(L'0' + ((seq / 10) % 10));
        altBuf[7] = (WCHAR)(L'0' + (seq % 10));
        altBuf[8] = 0;

        UNICODE_STRING altitude;
        RtlInitUnicodeString(&altitude, altBuf);

        OB_OPERATION_REGISTRATION op;
        OB_CALLBACK_REGISTRATION reg;
        RtlZeroMemory(&op, sizeof(op));
        RtlZeroMemory(&reg, sizeof(reg));

        op.ObjectType = PsProcessType;
        op.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
        op.PreOperation = PreOperation;
        op.PostOperation = NULL;

        reg.Version = OB_FLT_REGISTRATION_VERSION;
        reg.OperationRegistrationCount = 1;
        reg.OperationRegistration = &op;
        reg.RegistrationContext = NULL;
        reg.Altitude = altitude;

        NTSTATUS st = ObRegisterCallbacks(&reg, &g_obHandle);
        if (NT_SUCCESS(st))
        {
            DBG_PRINT("[ReceiptDriver] Ob 回调注册成功 altitude=%ws\n", altBuf);
            return STATUS_SUCCESS;
        }

        last = st;
        DBG_PRINT("[ReceiptDriver] Ob 回调 altitude=%ws 注册失败 (0x%X)\n", altBuf, st);

        // 仅 altitude 冲突才继续递增重试；其他错误（参数非法/内存不足）直接返回。
        if (st != STATUS_FLT_INSTANCE_ALTITUDE_COLLISION)
            return st;
    }

    DBG_PRINT("[ReceiptDriver] Ob 回调注册失败：7657.124~7657.200 全部冲突（历史残留过多，建议重启）\n");
    return last;
}

NTSTATUS ProtectProcess(ULONG pid)
{
    NTSTATUS st = RegisterObCallbacks();
    if (!NT_SUCCESS(st))
        return st;

    // 治本：先写元素，再用 InterlockedIncrement 递增 count，
    // 保证 Ob 回调侧无锁读时不会看到"count 已增但元素未写"的中间态。
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    if (g_protectedCount >= MAX_PROTECTED)
    {
        KeReleaseSpinLock(&g_lock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!IsProtected(pid))
    {
        g_protected[g_protectedCount] = pid;   // 先写元素
        InterlockedIncrement((volatile LONG*)&g_protectedCount);  // 再增 count
    }
    KeReleaseSpinLock(&g_lock, irql);

    DBG_PRINT("[ReceiptDriver] 保护进程(Ob) PID=%lu\n", pid);
    return STATUS_SUCCESS;
}

NTSTATUS UnprotectProcess(ULONG pid)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    for (INT i = 0; i < g_protectedCount; i++)
    {
        if (g_protected[i] == pid)
        {
            g_protected[i] = g_protected[g_protectedCount - 1];
            InterlockedDecrement((volatile LONG*)&g_protectedCount);
            KeReleaseSpinLock(&g_lock, irql);
            DBG_PRINT("[ReceiptDriver] 取消保护 PID=%lu\n", pid);
            return STATUS_SUCCESS;
        }
    }
    KeReleaseSpinLock(&g_lock, irql);
    return STATUS_NOT_FOUND;
}

// ============ 隐藏 DLL（PEB 摘链，用户态结构，SEH 保护） ============
NTSTATUS HideDll(HANDLE pid, ULONG64 moduleBase)
{
    PEPROCESS proc = NULL;
    if (PsLookupProcessByProcessId(pid, &proc) != STATUS_SUCCESS)
        return STATUS_NOT_FOUND;

    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);

    NTSTATUS status = STATUS_NOT_FOUND;

    __try
    {
        ULONG64 peb = (ULONG64)PsGetProcessPeb(proc);
        if (peb && MmIsAddressValid((PVOID)peb))
        {
            ULONG64 ldr = *(ULONG64*)(peb + 0x18);
            if (ldr && MmIsAddressValid((PVOID)ldr))
            {
                ULONG64 head = ldr + 0x10;
                ULONG64 cur  = *(ULONG64*)head;
                ULONG guard = 0;
                while (cur && cur != head && MmIsAddressValid((PVOID)cur) && guard++ < 4096)
                {
                    ULONG64 dllBase = *(ULONG64*)(cur + 0x30);
                    if (dllBase == moduleBase)
                    {
                        ULONG64 f = *(ULONG64*)cur;
                        ULONG64 b = *(ULONG64*)(cur + 8);
                        *(ULONG64*)(b + 0) = f;
                        *(ULONG64*)(f + 8) = b;
                        *(ULONG64*)cur      = cur;
                        *(ULONG64*)(cur + 8) = cur;
                        status = STATUS_SUCCESS;
                        break;
                    }
                    cur = *(ULONG64*)cur;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = STATUS_ACCESS_VIOLATION;
    }

    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] 隐藏 DLL 基址=0x%llX 状态=0x%X\n", moduleBase, status);
    return status;
}
