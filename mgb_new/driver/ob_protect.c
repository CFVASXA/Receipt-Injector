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

static NTSTATUS RegisterObCallbacks(void)
{
    if (g_obHandle != NULL)
        return STATUS_SUCCESS;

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

    // 固定 altitude：治本而非随机化。
    // 随机 altitude 会让"第 1 次未注销干净 + 第 2 次再注册"两个悬空回调共存，
    // 旧回调 PreOperation 指向已释放映像 → 蓝屏。固定 altitude 下，第 2 次注册若
    // 旧回调残留会因 altitude 冲突明确失败（STATUS_FLT_INSTANCE_ALTITUDE_COLLISION），
    // 驱动能检测到残留并拒绝加载，而非静默共存导致蓝屏。
    RtlInitUnicodeString(&reg.Altitude, L"7657.124");

    return ObRegisterCallbacks(&reg, &g_obHandle);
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
