// wow64log.c - wow64log.dll 重解析（IoReplaceFileObjectName）
#include "common.h"

typedef struct _WOW64LOG_REQ {
    ULONG64 pid;
    WCHAR   path[260];
} WOW64LOG_REQ, *PWOW64LOG_REQ;

// 用 ZwQuerySystemInformation 的 SystemExtendedHandleInformation（类 64）枚举句柄
typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_MANUAL {
    PVOID   Object;
    ULONG64 UniqueProcessId;
    ULONG64 HandleValue;
    ULONG   GrantedAccess;
    USHORT  CreatorBackTraceIndex;
    USHORT  ObjectTypeIndex;
    ULONG   HandleAttributes;
    ULONG   Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_MANUAL;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX_MANUAL {
    ULONG64 NumberOfHandles;
    ULONG64 Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_MANUAL Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX_MANUAL;

#define SystemExtendedHandleInformation 64

typedef NTSTATUS (NTAPI* PFN_ZW_QUERY_SYSTEM_INFORMATION)(
    ULONG SystemInformationClass, PVOID SystemInformation, ULONG Length, PULONG ReturnLength);

static BOOLEAN IsWow64logName(PUNICODE_STRING name)
{
    if (!name || !name->Buffer || name->Length < sizeof(L"wow64log.dll") - sizeof(WCHAR))
        return FALSE;
    PWCHAR base = name->Buffer;
    PWCHAR end = base + (name->Length / sizeof(WCHAR));
    PWCHAR cur = end;
    while (cur > base && cur[-1] != L'\\' && cur[-1] != L'/') cur--;
    ULONG len = (ULONG)(end - cur);
    static const WCHAR target[] = L"wow64log.dll";
    if (len != (sizeof(target) / sizeof(WCHAR) - 1)) return FALSE;
    for (ULONG i = 0; i < len; i++)
    {
        WCHAR a = cur[i], b = target[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
        if (a != b) return FALSE;
    }
    return TRUE;
}

NTSTATUS Wow64logInject(PVOID rawReq)
{
    PWOW64LOG_REQ req = (PWOW64LOG_REQ)rawReq;
    SIZE_T pathLen = 0;
    while (pathLen < 260 && req->path[pathLen] != L'\0') pathLen++;
    if (pathLen == 0 || pathLen >= 260) return STATUS_INVALID_PARAMETER;

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    if (PsGetProcessWow64Process(proc) == 0)
    {
        ObDereferenceObject(proc);
        return STATUS_NOT_SUPPORTED;
    }

    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, L"ZwQuerySystemInformation");
    PFN_ZW_QUERY_SYSTEM_INFORMATION pZwQuery = (PFN_ZW_QUERY_SYSTEM_INFORMATION)MmGetSystemRoutineAddress(&funcName);
    if (!pZwQuery)
    {
        ObDereferenceObject(proc);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    ULONG bufLen = 0x400000;
    PVOID buf = NULL;
    ULONG need = 0;
    NTSTATUS qst;
    for (int attempt = 0; attempt < 4; attempt++)
    {
        buf = ExAllocatePoolWithTag(NonPagedPool, bufLen, 'whlB');
        if (!buf) { ObDereferenceObject(proc); return STATUS_INSUFFICIENT_RESOURCES; }
        qst = pZwQuery(SystemExtendedHandleInformation, buf, bufLen, &need);
        if (qst == STATUS_INFO_LENGTH_MISMATCH)
        {
            ExFreePoolWithTag(buf, 'whlB');
            bufLen = need + 0x100000;
            continue;
        }
        break;
    }
    if (!NT_SUCCESS(qst) || !buf)
    {
        if (buf) ExFreePoolWithTag(buf, 'whlB');
        ObDereferenceObject(proc);
        return qst;
    }

    SYSTEM_HANDLE_INFORMATION_EX_MANUAL* info = (SYSTEM_HANDLE_INFORMATION_EX_MANUAL*)buf;
    PFILE_OBJECT found = NULL;
    BOOLEAN replaced = FALSE;

    for (ULONG64 i = 0; i < info->NumberOfHandles; i++)
    {
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_MANUAL* h = &info->Handles[i];
        if (h->UniqueProcessId != req->pid) continue;
        // 治本：FILE_OBJECT 是内核对象，地址一定在 0xFFFF8... 内核态区间。
        // 原 `h->Object >= 0xFFFF800000000000ULL` 过滤是把"校验用户输入非内核地址"的模板
        // 误用到内核对象地址上，导致所有合法 FILE_OBJECT 被过滤、wow64log 注入永远失效。
        // ObReferenceObjectByPointer 会校验指针有效性（失败返回并 continue），无需额外地址过滤。
        if (h->Object == NULL) continue;

        PVOID obj = NULL;
        NTSTATUS refSt = ObReferenceObjectByPointer(h->Object, 0, NULL, KernelMode);
        if (!NT_SUCCESS(refSt)) continue;

        UCHAR nameBuf[512];
        POBJECT_NAME_INFORMATION nameInfo = (POBJECT_NAME_INFORMATION)nameBuf;
        ULONG retLen = 0;
        NTSTATUS nameSt = ObQueryNameString(obj, nameInfo, sizeof(nameBuf), &retLen);
        if (NT_SUCCESS(nameSt) && nameInfo->Name.Length > 0 && IsWow64logName(&nameInfo->Name))
        {
            found = (PFILE_OBJECT)obj;
            break;
        }

        ObDereferenceObject(obj);
    }

    ExFreePoolWithTag(buf, 'whlB');

    if (found)
    {
        UNICODE_STRING newName;
        newName.Buffer = req->path;
        newName.Length = (USHORT)(pathLen * sizeof(WCHAR));
        newName.MaximumLength = 260 * sizeof(WCHAR);

        __try
        {
            st = IoReplaceFileObjectName(found, newName.Buffer, newName.Length);
            replaced = NT_SUCCESS(st);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            st = STATUS_ACCESS_VIOLATION;
        }

        ObDereferenceObject(found);
        DBG_PRINT("[ReceiptDriver] wow64log 重解析 PID=%llu %s (0x%X)\n",
                 req->pid, replaced ? "成功" : "失败", st);
        ObDereferenceObject(proc);
        return replaced ? STATUS_SUCCESS : st;
    }

    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] wow64log 未找到目标文件对象 PID=%llu\n", req->pid);
    return STATUS_NOT_FOUND;
}
