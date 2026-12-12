// common.h - ReceiptDriver 公共头文件（多文件模块共享）
// 编译：Windows Driver Kit (WDK)，需 /GS-（禁用 SecurityCookie，适配手动映射）
//
// ============ 设计原则 ============
// 本驱动彻底移除所有会触发 PatchGuard 蓝屏的 DKOM 操作：
//   - 不修改 EPROCESS.ActiveProcessLinks（DKOM 摘链，PatchGuard 必检结构）
//   - 不修改任何 PG 保护的全局结构
// 仅使用 Windows 正规 API + 只读探测 + SEH 保护。
//
// ============ 与手动映射（kdmapper）的约定 ============
//   - DriverEntry 收到 NULL DriverObject（kdmapper 约定），检测后 IoCreateDriver 自举
//   - 编译需 /GS-（build_driver.bat 已含）

#pragma once

#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include <intrin.h>

// ============ 调试输出静默化 ============
// 发布版默认关闭 DbgPrint。需要调试时在 build_driver.bat 加 /DDBG。
#ifdef DBG
#define DBG_PRINT(...) DbgPrint(__VA_ARGS__)
#else
#define DBG_PRINT(...) ((void)0)
#endif

// ============ 字符串混淆（运行时解密） ============
#define STR_XOR_KEY 0x55

// 运行时解密：把每个 WCHAR 已 XOR 0x55 的缓冲就地还原为明文。
static VOID DeobfuscateW(PWCHAR buf, SIZE_T len)
{
    for (SIZE_T i = 0; i < len; i++)
        buf[i] = (WCHAR)(buf[i] ^ STR_XOR_KEY);
}

// 导出的内核函数（本 WDK 头残缺，统一在此提前声明，避免隐式 int() 声明冲突）
NTSYSAPI NTSTATUS NTAPI ObQueryNameString(PVOID Object, POBJECT_NAME_INFORMATION ObjectNameInfo, ULONG Length, PULONG ReturnLength);
NTSYSAPI PVOID    NTAPI PsGetProcessPeb(PEPROCESS Process);
NTSYSAPI ULONG64  NTAPI PsGetProcessWow64Process(PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI IoCreateDriver(PUNICODE_STRING DriverName, PDRIVER_INITIALIZE InitializationFunction);
NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);
// 线程上下文获取/设置（khijack.c 用）
NTSYSAPI NTSTATUS NTAPI PsGetContextThread(PETHREAD Thread, PCONTEXT Context, KPROCESSOR_MODE Mode);
NTSYSAPI NTSTATUS NTAPI PsSetContextThread(PETHREAD Thread, PCONTEXT Context, KPROCESSOR_MODE Mode);
// 全核 DPC 调用（VT-x hypervisor 每核 VMXON 用）
NTSYSAPI VOID NTAPI KeGenericCallDpc(PKDEFERRED_ROUTINE Routine, PVOID Context);
NTSYSAPI ULONG NTAPI KeQueryActiveProcessorCount(PKAFFINITY ActiveProcessors);

// 物理内存范围查询（VT-x EPT identity map 用）
// PHYSICAL_MEMORY_RANGE 结构体已在 ntddk.h 中定义，这里只声明函数。
NTSYSAPI PPHYSICAL_MEMORY_RANGE NTAPI MmGetPhysicalMemoryRanges(VOID);

#define DEVICE_NAME     L"\\Device\\ReceiptDriver"
#define LINK_NAME       L"\\DosDevices\\ReceiptDriver"

// ============ IOCTL 定义 ============
// 关键修复：旧版用裸整数（0x800 起连续递增），导致低 2 位 METHOD 位随机落在
// 0/1/2/3，而驱动 Dispatch 统一按 METHOD_BUFFERED（SystemBuffer）处理。
// METHOD≠0 的 IOCTL（如 0x801/0x802/0x805/0x815...）SystemBuffer 无效，
// 输入/输出缓冲无法正确传递 → IOCTL 静默失败（如 VT 探测返回全 0）。
// 现统一用 CTL_CODE 显式 METHOD_BUFFERED，Function 保持 0x800 起递增便于识别。
#define FILE_DEVICE_RECEIPT 0x8000

#define IOCTL_HIDE_PROCESS       CTL_CODE(FILE_DEVICE_RECEIPT, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 进程保护（Ob 回调）
#define IOCTL_HIDE_DLL           CTL_CODE(FILE_DEVICE_RECEIPT, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 隐藏 DLL（PEB 摘链）
#define IOCTL_PROTECT_PROCESS    CTL_CODE(FILE_DEVICE_RECEIPT, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 进程保护（Ob 回调）
#define IOCTL_UNPROTECT_PROCESS  CTL_CODE(FILE_DEVICE_RECEIPT, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 取消进程保护
#define IOCTL_KERNEL_APC_INJECT  CTL_CODE(FILE_DEVICE_RECEIPT, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 内核 APC 注入
#define IOCTL_KERNEL_APC_LDR     CTL_CODE(FILE_DEVICE_RECEIPT, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 内核 APC Thunkless
#define IOCTL_EARLY_BIRD_SET     CTL_CODE(FILE_DEVICE_RECEIPT, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 驱动侧 Early Bird
#define IOCTL_THUNK_INJECT       CTL_CODE(FILE_DEVICE_RECEIPT, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)  // Thunk 注入
#define IOCTL_WOW64LOG_INJECT    CTL_CODE(FILE_DEVICE_RECEIPT, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)  // wow64log 重解析
#define IOCTL_KNOWN_DLL_PATCH    CTL_CODE(FILE_DEVICE_RECEIPT, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)  // KnownDlls Patch
#define IOCTL_HOOK_ZWMAPVIEW     CTL_CODE(FILE_DEVICE_RECEIPT, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)  // Hook ZwMapViewOfSection
#define IOCTL_CM_CALLBACK_HIDE   CTL_CODE(FILE_DEVICE_RECEIPT, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS)  // Cm 回调隐身
#define IOCTL_ERASE_TRACES       CTL_CODE(FILE_DEVICE_RECEIPT, 0x80D, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 反射式擦除
#define IOCTL_CLEANUP_ALL        CTL_CODE(FILE_DEVICE_RECEIPT, 0x80E, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 显式清理
#define IOCTL_HIDE_DRIVER        CTL_CODE(FILE_DEVICE_RECEIPT, 0x80F, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 驱动隐藏探测
#define IOCTL_SSDT_PROBE         CTL_CODE(FILE_DEVICE_RECEIPT, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)  // SSDT 探测
#define IOCTL_KERNEL_MANUAL_MAP  CTL_CODE(FILE_DEVICE_RECEIPT, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 内核手动映射
#define IOCTL_KERNEL_SECTION_INJ CTL_CODE(FILE_DEVICE_RECEIPT, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)  // Section 映射注入
#define IOCTL_KERNEL_MODULE_STOMP CTL_CODE(FILE_DEVICE_RECEIPT, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS) // 模块践踏
#define IOCTL_KERNEL_THREAD_HIJACK CTL_CODE(FILE_DEVICE_RECEIPT, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS) // 线程劫持

// ============ VT-x / Hypervisor ============
#define IOCTL_VT_PROBE           CTL_CODE(FILE_DEVICE_RECEIPT, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)  // VT-x 能力探测
#define IOCTL_VT_START           CTL_CODE(FILE_DEVICE_RECEIPT, 0x816, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 启动 Hypervisor
#define IOCTL_VT_STOP            CTL_CODE(FILE_DEVICE_RECEIPT, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 停止 Hypervisor
#define IOCTL_VT_STATUS          CTL_CODE(FILE_DEVICE_RECEIPT, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS)  // 查询状态
#define IOCTL_VT_HIDE_PAGE       CTL_CODE(FILE_DEVICE_RECEIPT, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS)  // EPT 隐藏页
#define IOCTL_VT_UNHIDE_PAGE     CTL_CODE(FILE_DEVICE_RECEIPT, 0x81A, METHOD_BUFFERED, FILE_ANY_ACCESS)  // EPT 取消隐藏
#define IOCTL_VT_CPUID_INTERCEPT CTL_CODE(FILE_DEVICE_RECEIPT, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS)  // CPUID 拦截
#define MAX_PROTECTED 64

// ============ 请求结构体（DO_BUFFERED_IO，SystemBuffer 即此结构） ============
// 注意：所有 IOCTL 请求结构体均为【默认 8 字节对齐】（非 pack(1)），
// 与用户态 C++/C# 端保持一致，否则 IOCTL 的 inlen 校验失败。

typedef struct _KERNEL_APC_INJECT_REQ {
    ULONG64 pid;
    ULONG64 tid;
    ULONG64 loadLibraryW;
    WCHAR   path[520];      // 实际只用前 260
} KERNEL_APC_INJECT_REQ, *PKERNEL_APC_INJECT_REQ;

// 内核手动映射 DLL 请求（DLL 字节紧跟头部，DO_BUFFERED_IO SystemBuffer）
typedef struct _KERNEL_MANUAL_MAP_REQ {
    ULONG64 pid;            // 目标进程 PID
    ULONG64 dllSize;        // DLL 文件字节数
    // 紧跟其后：dllSize 字节的 DLL 文件内容
} KERNEL_MANUAL_MAP_REQ, *PKERNEL_MANUAL_MAP_REQ;

// 内核 Section 映射注入请求（DLL 字节紧跟头部）
typedef struct _KERNEL_SECTION_INJ_REQ {
    ULONG64 pid;            // 目标进程 PID
    ULONG64 tid;            // 目标线程 TID（0 = 自动找主线程）
    ULONG64 dllSize;        // DLL 文件字节数
    // 紧跟其后：dllSize 字节的 DLL 文件内容
} KERNEL_SECTION_INJ_REQ, *PKERNEL_SECTION_INJ_REQ;

// 内核线程劫持请求
typedef struct _KERNEL_THREAD_HIJACK_REQ {
    ULONG64 pid;            // 目标进程 PID
    ULONG64 tid;            // 目标线程 TID
    ULONG64 ldrLoadDll;     // LdrLoadDll 地址
    WCHAR   path[260];      // DLL 完整路径
} KERNEL_THREAD_HIJACK_REQ, *PKERNEL_THREAD_HIJACK_REQ;

// 内核模块践踏请求（覆写目标进程内合法 DLL 入口点，APC 触发，执行完恢复）
typedef struct _KERNEL_MODULE_STOMP_REQ {
    ULONG64 pid;            // 目标进程 PID
    ULONG64 tid;            // 目标线程 TID
    ULONG64 loadLibraryW;   // LoadLibraryW 地址（用户态解析，KnownDLL 全进程同址）
    WCHAR   path[260];      // DLL 完整路径
} KERNEL_MODULE_STOMP_REQ, *PKERNEL_MODULE_STOMP_REQ;

// 进程访问权限位（内核态 ntifs.h 不含 winnt.h 宏，按标准值定义）
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE          0x0001
#define PROCESS_VM_OPERATION       0x0008
#define PROCESS_VM_READ            0x0010
#define PROCESS_VM_WRITE           0x0020
#define PROCESS_SET_INFORMATION    0x0200
#define PROCESS_QUERY_INFORMATION  0x0400
#define PROCESS_SUSPEND_RESUME     0x0800
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

// ============ 全局状态（跨模块共享，用 extern 声明） ============
extern PDEVICE_OBJECT g_dev;
extern KSPIN_LOCK     g_lock;
extern ULONG          g_protected[MAX_PROTECTED];
extern volatile INT   g_protectedCount;
extern PVOID          g_obHandle;

extern WCHAR          g_devNameBuf[64];
extern WCHAR          g_linkNameBuf[64];
extern UNICODE_STRING g_devName;
extern UNICODE_STRING g_linkName;

// ============ Inline Hook 结构 ============
#pragma pack(push, 1)
typedef struct _INLINE_HOOK {
    PVOID  address;
    UCHAR  original[16];
    UCHAR  patch[16];
    ULONG  patchLen;
    BOOLEAN installed;
} INLINE_HOOK, *PINLINE_HOOK;
#pragma pack(pop)

extern INLINE_HOOK    g_knownHook;
extern INLINE_HOOK    g_zwmapHook;
extern LARGE_INTEGER  g_cmCookie;
extern UNICODE_STRING g_selfServicePath;
extern WCHAR          g_selfServiceBuf[128];
extern BOOLEAN        g_cmRegistered;

// ============ 公共函数声明（跨模块调用） ============
// inline hook 基础设施（hook.c）
VOID RemoveInlineHook(PINLINE_HOOK hook);
BOOLEAN InstallInlineHook(PINLINE_HOOK hook, PVOID target, PVOID address, ULONG len);

// shellcode 生成（apc_inject.c）
SIZE_T BuildThunkShellcode(ULONG64 ldrLoadDll, ULONG64 pathAddr, USHORT pathLenBytes, PUCHAR outBuf);
#define THUNK_SHELLCODE_MAX 0x200

// APC 类型（apc_inject.c 定义，earlybird.c/thunk.c 复用）
typedef enum _KAPC_ENVIRONMENT {
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT;

typedef VOID (NTAPI *RECEIPT_PKNORMAL_ROUTINE)(PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2);
typedef VOID (NTAPI *RECEIPT_PKKERNEL_ROUTINE)(PRKAPC Apc, RECEIPT_PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2);
typedef VOID (NTAPI *RECEIPT_PKRUNDOWN_ROUTINE)(PRKAPC Apc);

NTSYSAPI VOID NTAPI KeInitializeApc(PRKAPC Apc, PRKTHREAD Thread, KAPC_ENVIRONMENT Environment, RECEIPT_PKKERNEL_ROUTINE KernelRoutine, RECEIPT_PKRUNDOWN_ROUTINE RundownRoutine, RECEIPT_PKNORMAL_ROUTINE NormalRoutine, KPROCESSOR_MODE ProcessorMode, PVOID NormalContext);
NTSYSAPI BOOLEAN NTAPI KeInsertQueueApc(PRKAPC Apc, PVOID SystemArgument1, PVOID SystemArgument2, KPRIORITY PriorityBoost);

// Thunkless APC 释放例程（apc_inject.c 定义，earlybird.c/ksection.c 复用）
VOID LdrKernelRoutine(PKAPC Apc, RECEIPT_PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2);
VOID ApcKernelRoutineFreePath(PKAPC Apc, RECEIPT_PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2);

// Early Bird 全局状态（earlybird.c）
extern WCHAR   g_ebPath[260];
extern WCHAR   g_ebTarget[260];
extern CHAR    g_ebTargetA[260];
extern ULONG64 g_ebLdrLoadDll;
extern BOOLEAN g_ebEnabled;
extern BOOLEAN g_ebRegistered;
VOID EbLoadImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo);

// 运行时构造 Cm 回调 altitude（dispatch.c 定义，ReceiptDriverInit 调用）
VOID InitSelfServiceBuf(VOID);

// 各 IOCTL 处理函数（各自模块实现）
NTSTATUS ProtectProcess(ULONG pid);
NTSTATUS UnprotectProcess(ULONG pid);
NTSTATUS HideDll(HANDLE pid, ULONG64 moduleBase);
NTSTATUS KernelApcInject(PKERNEL_APC_INJECT_REQ req);
NTSTATUS KernelApcLdrInject(PKERNEL_APC_INJECT_REQ req);
NTSTATUS EarlyBirdSet(PVOID req);
NTSTATUS ThunkInject(PVOID req);
NTSTATUS Wow64logInject(PVOID req);
NTSTATUS KnownDllPatch(PVOID req);
NTSTATUS HookZwMapView(PVOID req);
NTSTATUS CmCallbackHide(ULONG enable);
NTSTATUS EraseTraces(VOID);
NTSTATUS HideDriverProbe(PVOID req);
NTSTATUS SsdtProbe(PVOID req);
NTSTATUS KernelManualMap(PVOID req);
NTSTATUS KernelSectionInject(PVOID req);
NTSTATUS KernelModuleStomp(PVOID req);
NTSTATUS KernelThreadHijack(PVOID req);
VOID CleanupAll(VOID);

// ============ VT-x / Hypervisor 请求结构体 ============
// VT 能力探测结果
typedef struct _VT_PROBE_RESULT {
    ULONG64 vmxSupported;       // 1=CPU 支持 VT-x
    ULONG64 vmxEnabled;         // 1=VMX 已在 BIOS 启用（MSR IA32_FEATURE_CONTROL lock bit）
    ULONG64 vmxonActive;        // 1=已处于 VMX root（已在 VM 中，可能是嵌套）
    ULONG64 smxSupported;       // 1=支持 SMX
    ULONG64 eptSupported;       // 1=支持 EPT（页表虚拟化，内存隐藏必需）
    ULONG64 vpidSupported;      // 1=支持 VPID
    ULONG64 unrestrictedGuest;  // 1=支持 unrestricted guest（免实模式）
    ULONG64 msrBitmapSupported; // 1=支持 MSR bitmap
    ULONG64 hypervisorPresent;  // 1=检测到已有 hypervisor（CPUID.1:ECX[31]）
    CHAR    vendorName[16];     // CPUID.0x40000000 hypervisor vendor 字符串
    ULONG64 vmcsRevisionId;     // MSR IA32_VMX_BASIC 的 revision id
    ULONG64 vmcsRegionSize;     // VMCS 区域大小（字节）
    ULONG64 eptCapabilities;    // MSR IA32_VMX_EPT_VPID_CAP
    ULONG64 vmcsPinCtls;        // MSR IA32_VMX_TRUE_PINBASED_CTLS（或 PINBASED）
    ULONG64 vmcsProcCtls;       // MSR IA32_VMX_TRUE_PROCBASED_CTLS
    ULONG64 vmcsProcCtls2;      // MSR IA32_VMX_PROCBASED_CTLS2
} VT_PROBE_RESULT, *PVT_PROBE_RESULT;

// EPT 隐藏页请求（隐藏指定 guest 物理地址对应的一页）
typedef struct _VT_HIDE_PAGE_REQ {
    ULONG64 guestPhysical;      // 要隐藏的 guest 物理页地址
    ULONG64 flags;              // 保留
} VT_HIDE_PAGE_REQ, *PVT_HIDE_PAGE_REQ;

// CPUID 拦截开关请求
typedef struct _VT_CPUID_INTERCEPT_REQ {
    ULONG64 enable;             // 1=开启拦截 0=关闭
    ULONG64 leaf;               // 要拦截的 CPUID leaf（0=拦截所有 leaf）
    ULONG64 subleaf;            // 要拦截的 subleaf（配合 matchSubleaf）
    ULONG64 matchSubleaf;       // 1=精确匹配 subleaf，0=匹配该 leaf 的所有 subleaf
    ULONG64 eax;                // 伪造的 EAX
    ULONG64 ebx;                // 伪造的 EBX
    ULONG64 ecx;                // 伪造的 ECX
    ULONG64 edx;                // 伪造的 EDX
} VT_CPUID_INTERCEPT_REQ, *PVT_CPUID_INTERCEPT_REQ;

// VT 状态
typedef struct _VT_STATUS_RESULT {
    ULONG64 running;            // 1=hypervisor 已启动
    ULONG64 activeCores;        // 已进入 VMX root 的逻辑核数
    ULONG64 totalCores;         // 总逻辑核数
} VT_STATUS_RESULT, *PVT_STATUS_RESULT;

// VT-x 处理函数
NTSTATUS VtProbe(PVOID buf, ULONG inlen);
NTSTATUS VtStart(PVOID req);
NTSTATUS VtStop(VOID);
NTSTATUS VtStatus(PVOID buf, ULONG inlen);
NTSTATUS VtHidePage(PVOID req);
NTSTATUS VtUnhidePage(PVOID req);
NTSTATUS VtCpuidIntercept(PVOID req);
// hypervisor 清理（卸载前由 CleanupAll 调用）
VOID VtCleanup(VOID);
