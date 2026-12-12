// vtx.c - VT-x 完整 Hypervisor（指令封装 + 每核 VMXON/VMCS + vmexit handler + EPT + CPUID 拦截）
//
// 单一自包含文件，实现三层能力：
//   1. VT-x 能力探测（CPUID + MSR 只读）
//   2. VT-x 指令封装（VMXON/VMXOFF/VMPTRLD/VMREAD/VMWRITE/VMLAUNCH/VMRESUME）
//   3. 完整 Hypervisor（每核 VMXON + VMCS init + VMLAUNCH + vmexit handler +
//      EPT 内存隐藏 + CPUID 拦截）
//
// 架构参考 HyperPlatform（tandasat）/ hvpp：每核独立 VMXON 区域 + VMCS + 自旋栈。
//
// 注意：vmexit 的汇编入口在 vmexit.asm（保存/恢复 GPR），C 侧只处理逻辑。
#include "common.h"

// ============ MSR 定义 ============
#define MSR_IA32_FEATURE_CONTROL         0x03A
#define MSR_IA32_VMX_BASIC               0x480
#define MSR_IA32_VMX_PINBASED_CTLS       0x481
#define MSR_IA32_VMX_PROCBASED_CTLS      0x482
#define MSR_IA32_VMX_EXIT_CTLS           0x483
#define MSR_IA32_VMX_ENTRY_CTLS          0x484
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS  0x48D
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x48E
#define MSR_IA32_VMX_TRUE_EXIT_CTLS      0x48F
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS     0x490
#define MSR_IA32_VMX_PROCBASED_CTLS2     0x48B
#define MSR_IA32_VMX_EPT_VPID_CAP        0x48C
#define MSR_IA32_VMX_CR0_FIXED0          0x486
#define MSR_IA32_VMX_CR0_FIXED1          0x487
#define MSR_IA32_VMX_CR4_FIXED0          0x488
#define MSR_IA32_VMX_CR4_FIXED1          0x489
#define MSR_IA32_SYSENTER_CS             0x174
#define MSR_IA32_SYSENTER_ESP            0x175
#define MSR_IA32_SYSENTER_EIP            0x176
#define MSR_IA32_DEBUGCTL                0x1D9
#define MSR_IA32_EFER                    0xC0000080
#define MSR_FS_BASE                      0xC0000100
#define MSR_GS_BASE                      0xC0000101
#define MSR_KERNEL_GS_BASE               0xC0000102

// ============ VMCS 字段编码 ============
#define VMCS_VPID                         0x00000000ULL
#define VMCS_CTRL_PIN_BASED_EXEC          0x00004000ULL
#define VMCS_CTRL_PROC_BASED_EXEC         0x00004002ULL
#define VMCS_CTRL_PROC_BASED_EXEC2        0x0000401EULL
#define VMCS_CTRL_VMEXIT_CONTROLS         0x0000400CULL
#define VMCS_CTRL_VMENTRY_CONTROLS        0x00004012ULL
#define VMCS_CTRL_MSR_BITMAP              0x00002004ULL
#define VMCS_CTRL_EPT_POINTER             0x0000201AULL

#define VMCS_RO_VMEXIT_REASON             0x00004402ULL
#define VMCS_RO_VMEXIT_INSTR_LEN          0x0000440CULL
#define VMCS_GUEST_RIP                    0x0000681EULL
#define VMCS_RO_VMEXIT_INTR_INFO          0x00004404ULL
#define VMCS_RO_VMEXIT_INTR_ERROR         0x00004406ULL
#define VMCS_RO_IDT_VECTORING_INFO        0x00004408ULL
#define VMCS_RO_EXIT_QUALIFICATION        0x00006400ULL
#define VMCS_RO_GUEST_PHYSICAL_ADDR       0x00002400ULL
#define VMCS_CTRL_VMENTRY_INTR_INFO       0x00004016ULL
#define VMCS_CTRL_VMENTRY_INTR_ERROR      0x00004018ULL
#define VMCS_CTRL_VMENTRY_INSTR_LEN       0x0000401AULL

#define VMCS_GUEST_ES_SELECTOR            0x00000800ULL
#define VMCS_GUEST_CS_SELECTOR            0x00000802ULL
#define VMCS_GUEST_SS_SELECTOR            0x00000804ULL
#define VMCS_GUEST_DS_SELECTOR            0x00000806ULL
#define VMCS_GUEST_FS_SELECTOR            0x00000808ULL
#define VMCS_GUEST_GS_SELECTOR            0x0000080AULL
#define VMCS_GUEST_LDTR_SELECTOR          0x0000080CULL
#define VMCS_GUEST_TR_SELECTOR            0x0000080EULL
#define VMCS_GUEST_ES_BASE                0x00006806ULL
#define VMCS_GUEST_CS_BASE                0x00006808ULL
#define VMCS_GUEST_SS_BASE                0x0000680AULL
#define VMCS_GUEST_DS_BASE                0x0000680CULL
#define VMCS_GUEST_FS_BASE                0x0000680EULL
#define VMCS_GUEST_GS_BASE                0x00006810ULL
#define VMCS_GUEST_LDTR_BASE              0x00006812ULL
#define VMCS_GUEST_TR_BASE                0x00006814ULL
#define VMCS_GUEST_GDTR_BASE              0x00006816ULL
#define VMCS_GUEST_IDTR_BASE              0x00006818ULL
#define VMCS_GUEST_ES_LIMIT               0x00004800ULL
#define VMCS_GUEST_CS_LIMIT               0x00004802ULL
#define VMCS_GUEST_SS_LIMIT               0x00004804ULL
#define VMCS_GUEST_DS_LIMIT               0x00004806ULL
#define VMCS_GUEST_FS_LIMIT               0x00004808ULL
#define VMCS_GUEST_GS_LIMIT               0x0000480AULL
#define VMCS_GUEST_LDTR_LIMIT             0x0000480CULL
#define VMCS_GUEST_TR_LIMIT               0x0000480EULL
#define VMCS_GUEST_GDTR_LIMIT             0x00004810ULL
#define VMCS_GUEST_IDTR_LIMIT             0x00004812ULL
#define VMCS_GUEST_ES_AR                  0x00004814ULL
#define VMCS_GUEST_CS_AR                  0x00004816ULL
#define VMCS_GUEST_SS_AR                  0x00004818ULL
#define VMCS_GUEST_DS_AR                  0x0000481AULL
#define VMCS_GUEST_FS_AR                  0x0000481CULL
#define VMCS_GUEST_GS_AR                  0x0000481EULL
#define VMCS_GUEST_LDTR_AR                0x00004820ULL
#define VMCS_GUEST_TR_AR                  0x00004822ULL
#define VMCS_GUEST_CR0                    0x00006800ULL
#define VMCS_GUEST_CR3                    0x00006802ULL
#define VMCS_GUEST_CR4                    0x00006804ULL
#define VMCS_GUEST_DR7                    0x0000681AULL
#define VMCS_GUEST_IA32_DEBUGCTL          0x00002802ULL
#define VMCS_GUEST_IA32_SYSENTER_CS        0x0000482AULL
#define VMCS_GUEST_IA32_SYSENTER_ESP      0x00006824ULL
#define VMCS_GUEST_IA32_SYSENTER_EIP      0x00006826ULL
#define VMCS_GUEST_IA32_EFER              0x00002806ULL
#define VMCS_HOST_IA32_EFER               0x00002C00ULL

#define VMCS_HOST_ES_SELECTOR             0x00000C00ULL
#define VMCS_HOST_CS_SELECTOR             0x00000C02ULL
#define VMCS_HOST_SS_SELECTOR             0x00000C04ULL
#define VMCS_HOST_DS_SELECTOR             0x00000C06ULL
#define VMCS_HOST_FS_SELECTOR             0x00000C08ULL
#define VMCS_HOST_GS_SELECTOR             0x00000C0AULL
#define VMCS_HOST_TR_SELECTOR             0x00000C0CULL
#define VMCS_HOST_CR0                     0x00006C00ULL
#define VMCS_HOST_CR3                     0x00006C02ULL
#define VMCS_HOST_CR4                     0x00006C04ULL
#define VMCS_HOST_FS_BASE                 0x00006C06ULL
#define VMCS_HOST_GS_BASE                 0x00006C08ULL
#define VMCS_HOST_TR_BASE                 0x00006C0AULL
#define VMCS_HOST_GDTR_BASE               0x00006C0CULL
#define VMCS_HOST_IDTR_BASE               0x00006C0EULL
#define VMCS_HOST_IA32_SYSENTER_CS        0x00004C00ULL
#define VMCS_HOST_IA32_SYSENTER_ESP       0x00006C10ULL
#define VMCS_HOST_IA32_SYSENTER_EIP       0x00006C12ULL
#define VMCS_HOST_RSP                     0x00006C14ULL
#define VMCS_HOST_RIP                     0x00006C16ULL

// vmexit 原因
#define EXIT_REASON_EXCEPTION_NMI         0
#define EXIT_REASON_EXTERNAL_INTERRUPT    1
#define EXIT_REASON_TRIPLE_FAULT          2
#define EXIT_REASON_CPUID                 10
#define EXIT_REASON_VMCALL                18
#define EXIT_REASON_EPT_VIOLATION         48
#define EXIT_REASON_EPT_MISCONFIG         49
#define EXIT_REASON_MSR_READ              31
#define EXIT_REASON_MSR_WRITE             32
#define EXIT_REASON_RDTSC                 16
#define EXIT_REASON_MONITOR_TRAP_FLAG     37   // MTF（Monitor Trap Flag）单步退出

// 控制位
#define PIN_BASED_EXT_INTR_EXITING        0x1
#define PIN_BASED_ACK_INTR_ON_EXIT        0x8000  // bit 15：acknowledge interrupt on exit
#define PROC_BASED_SECONDARY_CONTROLS     0x80000000ULL
#define PROC_BASED_CPUID_EXITING          0x400000ULL   // bit 22：CPUID exiting
#define PROC_BASED_RDTSC_EXITING          0x1000ULL     // bit 12：RDTSC exiting
#define PROC_BASED_MONITOR_TRAP_FLAG      0x8000000ULL  // bit 27：Monitor Trap Flag
#define PROC_BASED_USE_MSR_BITMAPS        0x10000000ULL // bit 28：Use MSR bitmaps
#define PROC2_ENABLE_EPT                  0x2
#define PROC2_ENABLE_VPID                 0x20
#define PROC2_ENABLE_RDTSCP               0x8
#define PROC2_UNRESTRICTED_GUEST          0x80

// exit controls 位
#define EXIT_CTL_HOST_ADDR_SPACE_SIZE     0x200ULL      // bit 9：host address space size
#define EXIT_CTL_LOAD_EFER                0x200000ULL   // bit 21：load IA32_EFER
// entry controls 位
#define ENTRY_CTL_IA32E_GUEST             0x200ULL      // bit 9：IA-32e mode guest
#define ENTRY_CTL_LOAD_EFER               0x8000ULL     // bit 15：load IA32_EFER

// EPT 页表项权限位
#define EPT_READ          (1ULL << 0)
#define EPT_WRITE         (1ULL << 1)
#define EPT_EXECUTE       (1ULL << 2)
#define EPT_MEMORY_TYPE_WB (6ULL << 3)    // WB 缓存类型
#define EPT_IGNORE_PAT    (1ULL << 6)
#define EPT_SUPER_PAGE    (1ULL << 7)     // 2MB 大页标志（在 PD 层）
#define EPT_ACCESSED      (1ULL << 8)     // accessed 位（避免 accessed 位 EPT violation）
#define EPT_PRESENT       (EPT_READ | EPT_WRITE | EPT_EXECUTE)

// ============ 每核上下文 ============
typedef struct _VT_PER_CORE {
    ULONG64  vmxonPhysical;
    ULONG64  vmcsPhysical;
    PVOID    vmxonVirtual;
    PVOID    vmcsVirtual;
    PVOID    selfSpinStack;
    PVOID    msrBitmapVirtual;   // MSR bitmap 页虚拟地址（4KB，4 个 1KB bitmap）
    ULONG64  msrBitmapPhysical;  // MSR bitmap 页物理地址
    BOOLEAN  launched;
    ULONG    coreIndex;
} VT_PER_CORE;

#define VT_MAX_CORES 256

// ============ 全局状态 ============
static BOOLEAN g_vtInitialized = FALSE;
static ULONG  g_vtTotalCores = 0;
static volatile LONG g_vtActiveCores = 0;
static KSPIN_LOCK g_vtLock;
static BOOLEAN g_vtLockInit = FALSE;
static VT_PER_CORE* g_vtCores[VT_MAX_CORES] = { 0 };

#define VT_MAX_HIDDEN_PAGES 64
static ULONG64 g_vtHiddenPages[VT_MAX_HIDDEN_PAGES];
static ULONG  g_vtHiddenCount = 0;

static BOOLEAN g_cpuidIntercept = FALSE;
static ULONG64 g_cpuidLeaf = 0;
static ULONG64 g_cpuidSubleaf = 0;
static BOOLEAN g_cpuidMatchSubleaf = FALSE;
static ULONG64 g_cpuidFake[4] = { 0, 0, 0, 0 };

// 关机标志：VtStop 置位后，各核 vmexit handler 检测到即 VMXOFF 退出 hypervisor。
// 由于 guest 进入后原系统成为 guest，无法从 guest 侧直接 VMXOFF（会触发 #UD），
// 必须在 vmexit handler（VMX root）里检测标志并执行 VMXOFF。
static volatile LONG g_vtShutdown = 0;

// 全局共享 EPT（identity map 对所有核一致，构建一次共享）。
// 在 VtStart（PASSIVE_LEVEL）构建，各核 VtInitVmcs 引用。
static ULONG64 g_eptPointer = 0;      // EPT pointer（PML4 物理地址 | 类型 | 级数）
static PVOID   g_eptPml4Va = NULL;    // EPT PML4 页虚拟地址
static PVOID   g_eptPdptVa = NULL;    // EPT PDPT 页虚拟地址

// EPT PD 页表数组：覆盖全部物理内存，每个 PD 页覆盖 1GB（512 个 2MB 大页）。
// g_eptPdVas[i] = 第 i 个 PD 页虚拟地址（i = 1GB 段索引）。
// 用固定上限 512 个 PD 页（覆盖 512GB），足够覆盖 x64 系统的全部物理内存。
#define VT_MAX_EPT_PD_PAGES 512
static PVOID   g_eptPdVas[VT_MAX_EPT_PD_PAGES];
static ULONG   g_eptPdPageCount = 0;  // 实际分配的 PD 页数

// 判断 guest 物理地址是否在隐藏页列表中。
// 并发语义：本函数在 vmexit handler（VMX root，任意核）执行，与 IOCTL 侧的
// VtHidePage/VtUnhidePage（写 g_vtHiddenPages）存在数据竞争。但不能在此加自旋锁
// （vmexit handler 里加锁会在持有锁的核上被抢占导致死锁）。
// 采用「无锁最终一致性」：最坏情况是本次 violation 漏判一次（放行访问），
// 下次访问再次触发 violation 时列表已一致，不会崩溃。写操作保证「先写元素
// 再递增 count」（写后顺序），读操作「先读 count 再读元素」，不会越界。
static BOOLEAN IsHiddenPage(ULONG64 guestPhysical)
{
    ULONG64 page = guestPhysical & ~0xFFFULL;
    ULONG count = g_vtHiddenCount;  // 先读 count（快照）
    for (ULONG i = 0; i < count; i++)
    {
        if (g_vtHiddenPages[i] == page)
            return TRUE;
    }
    return FALSE;
}

// INVEPT 刷新每核 EPT TLB（DPC 回调，在目标核上执行 INVEPT all-context）
extern VOID VtInvept(VOID);  // 汇编导出：INVEPT all-context（刷新本核 EPT TLB）
extern VOID VtVmcall(VOID);  // 汇编导出：VMCALL（guest 主动触发 vmexit，用于热卸载）

// EPT TLB 刷新请求标志【每核一份】：guest 侧翻转 EPT 权限后置位所有核的标志，
// 各核 vmexit handler（VMX root）检测到本核标志后执行 INVEPT。
// 关键点 1：INVEPT 只能在 VMX root 执行，不能在 guest（non-root）里直接执行（#UD），
//   所以必须通过 vmexit handler 延迟执行。
// 关键点 2：INVEPT 只作用于【执行它的那个逻辑处理器】（SDM 31.4.3.4 明确要求
//   多处理器必须逐核 TLB shootdown）。此前用单个全局标志，首个 vmexit 核消费后
//   其余核 TLB 残留旧权限，隐藏页对部分核失效。改为每核独立标志，各核各自刷新。
static volatile LONG g_eptFlushNeeded[VT_MAX_CORES];

// EPT 隐藏页「单步放行」追踪：EPT violation 命中隐藏页时，临时恢复该页权限放行
// 本次访问，并设置 MTF（monitor trap flag）；下一次 MTF vmexit 时重新清零权限。
// 每核记录当前放行的页，避免多核互相干扰。
static ULONG64 g_eptSingleStepPage[VT_MAX_CORES];  // 每核当前单步放行的页（0=无）
static BOOLEAN g_eptSingleStepActive[VT_MAX_CORES]; // 每核是否有待恢复的单步页（避免页地址 0 歧义）

// 每核「当前线程 TEB」追踪：GS_BASE 在 guest 用户态=TEB、内核态=KPCR，靠 SWAPGS 切换
// （SWAPGS 不触发 vmexit，无法拦截）。vmexit 时 CPU 不保存 guest GS_BASE，故用户态 TEB
// 会丢失。这里通过拦截 WRMSR KERNEL_GS_BASE（线程切换时内核写入新线程 TEB）追踪当前
// TEB，供 vmexit handler 按 guest CPL 恢复 guest GS_BASE 用。
static ULONG64 g_currentTeb[VT_MAX_CORES];

// 请求刷新 EPT TLB：置位【所有核】的标志，由各核 vmexit handler 在 VMX root 内
// 执行 INVEPT（逐核 shootdown）。不能直接在 guest 里 KeGenericCallDpc 执行 INVEPT
// （non-root 下 #UD）。
static VOID VtFlushEptTlb(VOID)
{
    for (ULONG i = 0; i < VT_MAX_CORES; i++)
        InterlockedExchange(&g_eptFlushNeeded[i], 1);
}

// ============ MSR bitmap + guest MSR 模拟 ============
// SDM 24.6.9：MSR bitmap 是 4KB，4 个 1KB 段：
//   [0x000-0x3FF] read  bitmap low  （MSR 0x00000000-0x00001FFF）
//   [0x400-0x7FF] read  bitmap high （MSR 0xC0000000-0xC0001FFF）
//   [0x800-0xBFF] write bitmap low
//   [0xC00-0xFFF] write bitmap high
// SDM 25.1.3：use_msr_bitmaps=0 时 guest 的任何 RDMSR/WRMSR 都【无条件】vmexit，
// 且此时 VMCS 里没有 MSR bitmap 地址字段 → 必须设置 use_msr_bitmaps 才能精确放行。
// 设置位：某 MSR 对应 bit=1 → 拦截（vmexit）；bit=0 → 放行（透传，不 vmexit）。
static VOID VtSetMsrBitmapBit(PUCHAR bitmap, ULONG32 msr, BOOLEAN read, BOOLEAN write)
{
    ULONG32 off, idx;
    if (msr <= 0x1FFF)
    {
        off = 0;
        idx = msr;
    }
    else if (msr >= 0xC0000000 && msr <= 0xC0001FFF)
    {
        off = 0x400;
        idx = msr & 0x1FFF;
    }
    else
    {
        return; // 不在 bitmap 覆盖范围（该范围 MSR 访问时无条件 vmexit，由 handler host 透传）
    }
    if (read)  bitmap[off + (idx >> 3)] |= (UCHAR)(1 << (idx & 7));
    if (write) bitmap[off + 0x800 + (idx >> 3)] |= (UCHAR)(1 << (idx & 7));
}

// 初始化 MSR bitmap：全 0（默认放行），仅拦截「有 VMCS guest 字段」的 MSR。
// 这些 MSR 在 vmentry 时会被 VMCS 字段覆盖，若不拦截并同步到 VMCS 字段，
// guest 运行期间的修改会丢失（FS/GS base 等极频繁，丢失即内核状态损坏）。
static VOID VtInitMsrBitmap(PVOID bitmap)
{
    RtlZeroMemory(bitmap, PAGE_SIZE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_IA32_SYSENTER_CS,  TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_IA32_SYSENTER_ESP, TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_IA32_SYSENTER_EIP, TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_IA32_DEBUGCTL,     TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_IA32_EFER,         TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_FS_BASE,           TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_GS_BASE,           TRUE, TRUE);
    VtSetMsrBitmapBit((PUCHAR)bitmap, MSR_KERNEL_GS_BASE,    TRUE, TRUE);
}

// 判断某 MSR 是否有 VMCS guest 字段（需 transfer_to_vmcs），返回对应字段编码。
static BOOLEAN VtMsrToVmcs(ULONG32 msr, ULONG64* vmcsField)
{
    switch (msr)
    {
    case MSR_IA32_SYSENTER_CS:  *vmcsField = VMCS_GUEST_IA32_SYSENTER_CS;  return TRUE;
    case MSR_IA32_SYSENTER_ESP: *vmcsField = VMCS_GUEST_IA32_SYSENTER_ESP; return TRUE;
    case MSR_IA32_SYSENTER_EIP: *vmcsField = VMCS_GUEST_IA32_SYSENTER_EIP; return TRUE;
    case MSR_IA32_DEBUGCTL:     *vmcsField = VMCS_GUEST_IA32_DEBUGCTL;     return TRUE;
    case MSR_IA32_EFER:         *vmcsField = VMCS_GUEST_IA32_EFER;         return TRUE;
    case MSR_FS_BASE:           *vmcsField = VMCS_GUEST_FS_BASE;           return TRUE;
    case MSR_GS_BASE:           *vmcsField = VMCS_GUEST_GS_BASE;           return TRUE;
    default: return FALSE;
    }
}

// 定位 guest 物理页对应的 EPT PD 项，返回其地址（找不到返回 NULL）。
// idx2m 参数为 2MB 大页索引（由调用方计算），返回该大页项在 PD 页内的指针。
static ULONG64* VtLocateEptPage(ULONG64 page)
{
    ULONG64 idx2m = page / (2 * 1024 * 1024);
    ULONG pdIndex = (ULONG)(idx2m / 512);
    ULONG pdOffset = (ULONG)(idx2m % 512);
    if (pdIndex >= g_eptPdPageCount || !g_eptPdVas[pdIndex])
        return NULL;
    return &((ULONG64*)g_eptPdVas[pdIndex])[pdOffset];
}

// 恢复某物理页的 EPT 权限（放行访问），供 EPT violation 单步放行用
static VOID VtEptRestorePage(ULONG64 page)
{
    ULONG64* entry = VtLocateEptPage(page);
    if (entry)
        *entry |= (EPT_READ | EPT_WRITE | EPT_EXECUTE);
}

// 重新清零某物理页的 EPT 权限（重新隐藏），供 MTF 恢复用
static VOID VtEptHidePageAgain(ULONG64 page)
{
    ULONG64* entry = VtLocateEptPage(page);
    if (entry)
        *entry &= ~(EPT_READ | EPT_WRITE | EPT_EXECUTE);
}

// 各核 VMCALL 触发 vmexit（DPC 回调，guest/non-root 内执行 VMCALL 是合法的）。
// 用途：热卸载时，广播到各核主动触发 vmexit，让 root 的 handler 检测 shutdown 标志。
static VOID VtVmcallPerCore(PKDPC Dpc, PVOID DeferredContext, PVOID SystemArgument1, PVOID SystemArgument2)
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    ULONG coreIndex = KeGetCurrentProcessorNumber();
    // 关键：只有已进入 VMX root 的核（launched）才执行 VMCALL。
    // 未 VMXON 的核执行 VMCALL 会 #UD（VMCALL 需要 VMX 环境）。
    if (coreIndex < VT_MAX_CORES && g_vtCores[coreIndex] && g_vtCores[coreIndex]->launched)
    {
        VtVmcall();  // 触发本核 vmexit（guest 内执行 VMCALL 合法）
    }
}

// ============ 汇编 vmexit 入口 ============
// vmexit.asm 中定义，保存/恢复 GPR 并调用 VmxHandleVmexit
extern void VmxVmexitHandler(void);
// 汇编 VMLAUNCH 包装：设置 guest 入口后 VMLAUNCH，返回 0=成功（进入 guest 后从标签返回），1=失败
extern ULONG VtDoVmlaunch(void);

// ============ guest 寄存器上下文（汇编保存到栈，传给 C handler） ============
// 关键：必须与 vmexit.asm 的 push/pop 顺序及【栈内存布局方向】精确对齐。
// 汇编 push 顺序：rax, rcx, rdx, rbx, rbp, rsi, rdi, r8..r15。
// 栈向下增长，第一个 push 的 rax 在【最高地址】，最后 push 的 r15 在【最低地址】。
// 因此结构体字段顺序必须与【内存地址递增方向】一致，即从栈顶（r15）到栈底（rax）：
//   r15, r14, ..., r8, rdi, rsi, rbp, rbx, rdx, rcx, rax
// 汇编里 regs 指针 = rsp（sub shadow 后指向栈顶 r15 的位置），字段递增即向 rax 方向。
// rsp 不在其中（vmexit 时 CPU 已把 guest RSP 存进 VMCS，汇编无需保存）。
typedef struct _GUEST_REGS {
    ULONG64 r15, r14, r13, r12, r11, r10, r9, r8;
    ULONG64 rdi, rsi, rbp, rbx, rdx, rcx, rax;
} GUEST_REGS;

// ============ 指令封装 ============
static UCHAR VtVmxOn(ULONG64 physAddr)  { return __vmx_on(&physAddr); }
static VOID  VtVmxOff(VOID)             { __vmx_off(); }
static UCHAR VtVmptrld(ULONG64 pa)      { return __vmx_vmptrld(&pa); }
static UCHAR VtVmclear(ULONG64 pa)      { return __vmx_vmclear(&pa); }
static UCHAR VtVmread(ULONG64 f, ULONG64* v) { return __vmx_vmread(f, v); }
static UCHAR VtVmwrite(ULONG64 f, ULONG64 v) { return __vmx_vmwrite(f, v); }

static ULONG64 VtReadMsr(ULONG32 msr)
{
    __try { return (ULONG64)__readmsr(msr); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static ULONG64 VtVaToPa(PVOID va) { return (ULONG64)MmGetPhysicalAddress(va).QuadPart; }

// ============ 段描述符表 / 选择器读取（x64 用独立 .asm 导出） ============
// SEG_TABLE 必须紧凑布局（2 字节 limit + 8 字节 base，共 10 字节），
// 与 sgdt/sidt 指令写入的 fword 内存布局一致。默认对齐会插入 6 字节 padding，
// 导致 base 偏移错误（严重 bug），故必须 pack(1)。
#pragma pack(push, 1)
typedef struct _SEG_TABLE { USHORT limit; ULONG64 base; } SEG_TABLE;
#pragma pack(pop)
extern VOID VtReadGdtr(SEG_TABLE* out);
extern VOID VtReadIdtr(SEG_TABLE* out);
extern USHORT VtReadCs(VOID);
extern USHORT VtReadSs(VOID);
extern USHORT VtReadDs(VOID);
extern USHORT VtReadEs(VOID);
extern USHORT VtReadFs(VOID);
extern USHORT VtReadGs(VOID);
extern USHORT VtReadTr(VOID);
extern USHORT VtReadLdtr(VOID);
extern ULONG64 VtReadTrBase(VOID);

// ============ CR0/CR4 固定位掩码（VMX 要求） ============
// guest/host 的 CR0/CR4 必须满足 IA32_VMX_CR0_FIXED0/FIXED1（及 CR4 对应）：
//   值 = (值 & FIXED1) | FIXED0
static ULONG64 VtFixCr0(ULONG64 cr0)
{
    ULONG64 fixed0 = VtReadMsr(MSR_IA32_VMX_CR0_FIXED0);
    ULONG64 fixed1 = VtReadMsr(MSR_IA32_VMX_CR0_FIXED1);
    return (cr0 & fixed1) | fixed0;
}

static ULONG64 VtFixCr4(ULONG64 cr4)
{
    ULONG64 fixed0 = VtReadMsr(MSR_IA32_VMX_CR4_FIXED0);
    ULONG64 fixed1 = VtReadMsr(MSR_IA32_VMX_CR4_FIXED1);
    return (cr4 & fixed1) | fixed0;
}

// ============ 控制字段调整（TRUE 版本优先，回退非 TRUE） ============
// VMX 控制字段调整算法（避免 VMENTRY 失败）：
//   TRUE MSR（0x48D-0x490）与非 TRUE MSR（0x481-0x484）语义不同：
//   - TRUE MSR：低 32 位 = allowed0（must-be-1），高 32 位 = allowed1（may-be-1）
//     算法：value = (value & allowed1) | allowed0
//   - 非 TRUE MSR：低 32 位 = 默认值（default1/default0 混合），高 32 位 = allowed1
//     算法：value = (value & allowed1) | fixed1，其中
//     fixed1 = 低 32 位里「高 32 位为 0」的位（不可改变，保持默认 1）
//   - IA32_VMX_PROCBASED_CTLS2（0x48B）无 TRUE 版本，低 32 位即 allowed0，用 TRUE 算法。
static ULONG64 VtAdjustPinCtls(ULONG64 value)
{
    ULONG64 msr = VtReadMsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS);
    BOOLEAN isTrue = (msr != 0);
    if (!msr) msr = VtReadMsr(MSR_IA32_VMX_PINBASED_CTLS);
    ULONG64 allowed1 = msr >> 32;
    ULONG64 low = msr & 0xFFFFFFFF;
    if (isTrue)
        return (value & allowed1) | low;              // TRUE：low 即 allowed0
    return (value & allowed1) | (low & ~allowed1);    // 非 TRUE：fixed1 = low 中不可改变的 1 位
}

static ULONG64 VtAdjustProcCtls(ULONG64 value)
{
    ULONG64 msr = VtReadMsr(MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
    BOOLEAN isTrue = (msr != 0);
    if (!msr) msr = VtReadMsr(MSR_IA32_VMX_PROCBASED_CTLS);
    ULONG64 allowed1 = msr >> 32;
    ULONG64 low = msr & 0xFFFFFFFF;
    if (isTrue)
        return (value & allowed1) | low;
    return (value & allowed1) | (low & ~allowed1);
}

static ULONG64 VtAdjustProc2Ctls(ULONG64 value)
{
    // 0x48B 无 TRUE 版本，低 32 位即 allowed0，直接用 TRUE 算法
    ULONG64 msr = VtReadMsr(MSR_IA32_VMX_PROCBASED_CTLS2);
    ULONG64 allowed1 = msr >> 32;
    ULONG64 allowed0 = msr & 0xFFFFFFFF;
    return (value & allowed1) | allowed0;
}

static ULONG64 VtAdjustExitCtls(ULONG64 value)
{
    ULONG64 msr = VtReadMsr(MSR_IA32_VMX_TRUE_EXIT_CTLS);
    BOOLEAN isTrue = (msr != 0);
    if (!msr) msr = VtReadMsr(MSR_IA32_VMX_EXIT_CTLS);
    ULONG64 allowed1 = msr >> 32;
    ULONG64 low = msr & 0xFFFFFFFF;
    if (isTrue)
        return (value & allowed1) | low;
    return (value & allowed1) | (low & ~allowed1);
}

static ULONG64 VtAdjustEntryCtls(ULONG64 value)
{
    ULONG64 msr = VtReadMsr(MSR_IA32_VMX_TRUE_ENTRY_CTLS);
    BOOLEAN isTrue = (msr != 0);
    if (!msr) msr = VtReadMsr(MSR_IA32_VMX_ENTRY_CTLS);
    ULONG64 allowed1 = msr >> 32;
    ULONG64 low = msr & 0xFFFFFFFF;
    if (isTrue)
        return (value & allowed1) | low;
    return (value & allowed1) | (low & ~allowed1);
}

// ============ CPUID ============
static VOID VtCpuidEx(INT leaf, INT subleaf, INT* eax, INT* ebx, INT* ecx, INT* edx)
{
    INT r[4];
    __cpuidex(r, leaf, subleaf);
    if (eax) *eax = r[0];
    if (ebx) *ebx = r[1];
    if (ecx) *ecx = r[2];
    if (edx) *edx = r[3];
}

// ============ 第一层：能力探测 ============
NTSTATUS VtProbe(PVOID buf, ULONG inlen)
{
    if (!buf || inlen < sizeof(VT_PROBE_RESULT))
        return STATUS_BUFFER_TOO_SMALL;

    PVT_PROBE_RESULT r = (PVT_PROBE_RESULT)buf;
    RtlZeroMemory(r, sizeof(VT_PROBE_RESULT));

    INT eax, ebx, ecx, edx;
    VtCpuidEx(0, 0, &eax, &ebx, &ecx, &edx);
    BOOLEAN intel = (ebx == 0x756E6547 && ecx == 0x6C65746E && edx == 0x49656E69);
    BOOLEAN amd = (ebx == 0x68747541 && ecx == 0x444D4163 && edx == 0x69746E65);

    VtCpuidEx(1, 0, &eax, &ebx, &ecx, &edx);
    BOOLEAN vmx = (ecx & (1 << 5)) != 0;   // VMX（CPUID.1:ECX bit 5）
    BOOLEAN smx = (ecx & (1 << 6)) != 0;
    BOOLEAN hvPresent = (ecx & 0x80000000) != 0;

    // SVM 检测位置是 CPUID.80000001:ECX bit 2（AMD 扩展功能 leaf），
    // 不是 CPUID.1:ECX bit 2（那是 DTES64）。在 AMD 分支里用正确 leaf 重新检测。

    if (intel)
    {
        r->vmxSupported = vmx ? 1 : 0;
        r->smxSupported = smx ? 1 : 0;
        if (vmx)
        {
            ULONG64 feat = VtReadMsr(MSR_IA32_FEATURE_CONTROL);
            // VMX 是否可用取决于「enable VMX outside SMX」（bit 2）。
            // 关键：lock（bit 0）=0 时行为未定义，但 enable outside SMX=1 时
            // VMXON 通常可成功。只看 bit 2，避免 lock=0 但 enable=1 时的误判。
            r->vmxEnabled = (feat & 0x4) ? 1 : 0;

            ULONG64 basic = VtReadMsr(MSR_IA32_VMX_BASIC);
            r->vmcsRevisionId = basic & 0x7FFFFFFF;         // bit 30:0（31 位 revision）
            r->vmcsRegionSize = (basic >> 32) & 0x1FFF;     // bit 44:32（13 位区域大小）

            ULONG64 proc2 = VtReadMsr(MSR_IA32_VMX_PROCBASED_CTLS2);
            // 关键：0x48B 的 allowed-1 位在高 32 位（bit 63:32）。EPT/VPID/unrestricted
            // guest 是 secondary control 的字段位（bit 1/5/7），对应 MSR 的 bit 33/37/39，
            // 即「字段位 << 32」。直接用字段位 & proc2 会检查到低 32 位的 allowed-0 区，
            // 得到错误的"不支持"（这是 EPT=否 的根因）。
            r->eptSupported = (proc2 & ((ULONG64)PROC2_ENABLE_EPT << 32)) ? 1 : 0;
            r->vpidSupported = (proc2 & ((ULONG64)PROC2_ENABLE_VPID << 32)) ? 1 : 0;
            r->unrestrictedGuest = (proc2 & ((ULONG64)PROC2_UNRESTRICTED_GUEST << 32)) ? 1 : 0;

            // use MSR bitmaps 是【primary】proc-based controls 的 bit 28，
            // 不是 secondary(0x48B) 的 bit 28（后者是 PML）。
            ULONG64 procForMsr = VtReadMsr(MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
            if (!procForMsr) procForMsr = VtReadMsr(MSR_IA32_VMX_PROCBASED_CTLS);
            // use MSR bitmaps 是 primary proc-based controls 的 bit 28，支持性看
            // 高 32 位 allowed-1 区（bit 60），非低 32 位 allowed-0 区（bit 28）。
            r->msrBitmapSupported = (procForMsr & (1ULL << 60)) ? 1 : 0;

            r->eptCapabilities = VtReadMsr(MSR_IA32_VMX_EPT_VPID_CAP);

            ULONG64 pin = VtReadMsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS);
            if (!pin) pin = VtReadMsr(MSR_IA32_VMX_PINBASED_CTLS);
            r->vmcsPinCtls = pin;

            ULONG64 proc = VtReadMsr(MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
            if (!proc) proc = VtReadMsr(MSR_IA32_VMX_PROCBASED_CTLS);
            r->vmcsProcCtls = proc;

            r->vmcsProcCtls2 = proc2;
        }
    }
    else if (amd)
    {
        // 用正确 leaf（CPUID.80000001:ECX bit 2）检测 SVM
        VtCpuidEx(0x80000001, 0, &eax, &ebx, &ecx, &edx);
        BOOLEAN svm = (ecx & (1 << 2)) != 0;
        r->vmxSupported = svm ? 1 : 0;
        r->vmxEnabled = svm ? 1 : 0;
        r->eptSupported = svm ? 1 : 0;
    }

    // hypervisorPresent：CPUID.1:ECX[31]，有 hypervisor 暴露自己（在某个 VM 中）。
    // vmxonActive：同为 CPUID.1:ECX[31] 的近似——表示"本 CPU 已在某 VM 中
    // （可能是宿主 hypervisor 的 guest）"。注意：这不等于"我们的 hypervisor
    // 已 VMXON"（那要用 g_vtInitialized）。嵌套虚拟化场景下，bit31=1 只说明
    // 在宿主的 guest 里，不代表我们自己的 hypervisor 已启动。
    r->hypervisorPresent = hvPresent ? 1 : 0;
    r->vmxonActive = hvPresent ? 1 : 0;

    VtCpuidEx(0x40000000, 0, &eax, &ebx, &ecx, &edx);
    // 关键：仅当 CPUID.40000000 返回有效 hypervisor leaf（eax >= 0x40000000）时，
    // ebx/ecx/edx 才承载 12 字节 vendor 字符串。否则（无 hypervisor）应保持空串。
    // 之前无条件拼接，导致无 hypervisor 时读到残留字节（如 vendor="t"）。
    if (eax >= 0x40000000)
    {
        RtlCopyMemory(&r->vendorName[0], &ebx, 4);
        RtlCopyMemory(&r->vendorName[4], &ecx, 4);
        RtlCopyMemory(&r->vendorName[8], &edx, 4);
    }
    r->vendorName[12] = '\0';

    DBG_PRINT("[ReceiptDriver] VT 探测：Intel=%d AMD=%d VMX=%d 启用=%d EPT=%d 已在VM=%d vendor=%s\n",
        intel, amd, r->vmxSupported, r->vmxEnabled, r->eptSupported, r->hypervisorPresent, r->vendorName);

    return STATUS_SUCCESS;
}

// ============ 第三层：vmexit 处理核心 ============
// 由汇编入口调用（regs 指向栈上的 GUEST_REGS）。
// 返回 TRUE = 应 VMRESUME；FALSE = 已 VMXOFF（shutdown），汇编应直接恢复 GPR 返回。
BOOLEAN VmxHandleVmexit(GUEST_REGS* regs)
{
    ULONG64 reason = 0, guestRip = 0, instrLen = 0;
    ULONG coreIndex = KeGetCurrentProcessorNumber();
    BOOLEAN gsBaseHandled = FALSE;  // 本轮是否已显式写 VMCS guest GS_BASE（WRMSR GS_BASE 时）
    VtVmread(VMCS_RO_VMEXIT_REASON, &reason);
    reason &= 0xFFFF;
    VtVmread(VMCS_GUEST_RIP, &guestRip);
    VtVmread(VMCS_RO_VMEXIT_INSTR_LEN, &instrLen);

    // 关机检测：VtStop 置位 g_vtShutdown 后，本核 vmexit 时执行 VMXOFF 退出。
    // 关键正确性：VMXOFF 后 CPU 回非 root，但 RIP/RSP 仍是 vmexit handler 的
    // （HOST_RSP 自旋栈 + VMXOFF 后一条指令），不会自动恢复 guest 上下文。
    // 因此 VMXOFF 前必须先从 VMCS 读出 guest RIP/RSP/RFLAGS，VMXOFF 后由汇编
    // 例程 VmxVmexitShutdown 恢复这些值并跳回 guest（见 vmexit.asm）。
    if (g_vtShutdown)
    {
        if (coreIndex < VT_MAX_CORES && g_vtCores[coreIndex])
        {
            // 关键：VMCALL 触发 vmexit 时，guest RIP 指向 VMCALL 指令本身（不递增）。
            // 若 iretq 直接跳回 VMCALL，而 VMXOFF 后 VMCALL 在非 VMX 模式会 #UD。
            // 因此对 VMCALL 退出，先推进 guest RIP（跳过 3 字节 VMCALL），再 VMXOFF。
            // 对其他退出（外部中断/异常/CPUID），guest RIP 语义不同，保持原值：
            //   - 外部中断：guest RIP = 被中断指令，iretq 直接恢复，无需跳过
            //   - CPUID：guest RIP = CPUID 指令，但 CPUID exiting 已处理跳过
            if (reason == EXIT_REASON_VMCALL)
            {
                VtVmwrite(VMCS_GUEST_RIP, guestRip + instrLen);
            }

            g_vtCores[coreIndex]->launched = FALSE;
            InterlockedDecrement(&g_vtActiveCores);
            return FALSE;  // 汇编走 shutdown 分支：VMREAD guest 上下文 → VMXOFF → 恢复 → 跳回
        }
        return TRUE;
    }

    // EPT TLB 刷新（每核独立标志，逐核 shootdown）：本核标志被置位时，
    // 在本核（VMX root 内）执行 INVEPT 刷新本核 TLB。
    // INVEPT 只能在 VMX root 执行，guest（non-root）执行会 #UD。
    if (g_eptFlushNeeded[coreIndex])
    {
        VtInvept();  // 刷新本核 EPT TLB（all-context）
        InterlockedExchange(&g_eptFlushNeeded[coreIndex], 0);
    }

    switch (reason)
    {
    case EXIT_REASON_EXCEPTION_NMI:
        // 异常/NMI 退出：需转发给 guest IDT。
        // 最小可用实现：通过 VM-entry interruption information 注入原异常。
        // 读取 exit interruption information 的向量 + 类型，原样注入回 guest。
        {
            ULONG64 intrInfo = 0, intrError = 0;
            VtVmread(VMCS_RO_VMEXIT_INTR_INFO, &intrInfo);

            // 注意：valid bit 是 bit 31（0x80000000），不是 bit 11（0x800 = error code valid）。
            if (intrInfo & 0x80000000ULL)
            {
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, intrInfo);
                VtVmread(VMCS_RO_VMEXIT_INTR_ERROR, &intrError);
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_ERROR, intrError);
                VtVmwrite(VMCS_CTRL_VMENTRY_INSTR_LEN, 0);
            }
        }
        break;

    case EXIT_REASON_MONITOR_TRAP_FLAG:
        // MTF（Monitor Trap Flag）单步退出（exit reason 37）。
        // 此前 EPT violation 命中隐藏页时临时放行 + 置 MTF，现在单步已完成，
        // 需重新隐藏该页并清除 MTF。关键：必须无条件清除 MTF，否则每执行一条
        // 指令就触发一次 MTF vmexit（reason 37 落入 default 会 VMRESUME），
        // 造成「每指令一 vmexit」风暴。
        {
            ULONG coreIndex = KeGetCurrentProcessorNumber();
            if (coreIndex < VT_MAX_CORES && g_eptSingleStepActive[coreIndex])
            {
                // 重新清零该页 EPT 权限（重新隐藏）
                VtEptHidePageAgain(g_eptSingleStepPage[coreIndex]);
                g_eptSingleStepPage[coreIndex] = 0;
                g_eptSingleStepActive[coreIndex] = FALSE;

                // 重新隐藏后刷新 TLB
                VtInvept();
            }

            // 无条件清除 MTF 位（单步已完成，恢复常规执行）
            ULONG64 procCtls = 0;
            VtVmread(VMCS_CTRL_PROC_BASED_EXEC, &procCtls);
            VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC, procCtls & ~PROC_BASED_MONITOR_TRAP_FLAG);
        }
        break;

    case EXIT_REASON_EXTERNAL_INTERRUPT:
        // 外部中断退出：必须重新注入该中断，否则中断丢失。
        // 读取 exit interruption information 的向量，通过 VMENTRY 中断注入回 guest。
        {
            ULONG64 intrInfo = 0;
            VtVmread(VMCS_RO_VMEXIT_INTR_INFO, &intrInfo);
            if (intrInfo & 0x80000000ULL)  // valid bit（bit 31）
            {
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, intrInfo);
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_ERROR, 0);
                VtVmwrite(VMCS_CTRL_VMENTRY_INSTR_LEN, 0);
            }
        }
        break;

    case EXIT_REASON_CPUID:
        // CPUID exiting 已开启（bit 22），所有 CPUID 都会 vmexit 到这里。
        // 关键：无论是否命中拦截 leaf，都必须跳过 CPUID 指令（advance RIP），
        // 否则 VMRESUME 后重新执行 CPUID → 无限 vmexit 循环。
        {
            ULONG64 leaf = regs->rax;
            ULONG64 subleaf = regs->rcx;

            // subleaf 精确匹配：leaf 命中 + (不要求精确 subleaf 或 subleaf 精确命中)
            BOOLEAN leafMatch = (leaf == g_cpuidLeaf || g_cpuidLeaf == 0);
            BOOLEAN subleafMatch = !g_cpuidMatchSubleaf || (subleaf == g_cpuidSubleaf);

            if (g_cpuidIntercept && leafMatch && subleafMatch)
            {
                // 命中拦截：伪造返回值
                regs->rax = g_cpuidFake[0];
                regs->rbx = g_cpuidFake[1];
                regs->rcx = g_cpuidFake[2];
                regs->rdx = g_cpuidFake[3];
            }
            else
            {
                // 未命中：执行真实 CPUID（在 VMX root 中执行），结果写回 guest 寄存器。
                // 注意：VMX root 中执行 CPUID 返回的是宿主机真实值，等价于透传。
                int r[4] = { 0, 0, 0, 0 };
                __cpuidex(r, (int)leaf, (int)subleaf);
                regs->rax = (ULONG64)(ULONG32)r[0];
                regs->rbx = (ULONG64)(ULONG32)r[1];
                regs->rcx = (ULONG64)(ULONG32)r[2];
                regs->rdx = (ULONG64)(ULONG32)r[3];
            }
            VtVmwrite(VMCS_GUEST_RIP, guestRip + instrLen);
        }
        break;

    case EXIT_REASON_EPT_VIOLATION:
        // EPT 权限隐藏的完整语义（消除死循环）：
        //   guest 访问被隐藏的页（EPT 权限=0）→ 触发此 violation。
        //   处理：临时恢复该页权限放行本次访问 + 设置 MTF；下一次 MTF vmexit
        //   时重新清零权限（重新隐藏）。这样每次访问都精确触发一次 violation，
        //   既不死循环，又保持「访问即拦截」的监控语义。
        //   （参考 HyperPlatform 的 EPT hook：violation 放行 + MTF 单步恢复）
        {
            ULONG64 gpa = 0;
            VtVmread(VMCS_RO_GUEST_PHYSICAL_ADDR, &gpa);
            ULONG64 page = gpa & ~0xFFFULL;

            if (IsHiddenPage(page))
            {
                // 命中隐藏页：临时恢复权限放行本次访问
                VtEptRestorePage(page);

                // 记录本核单步放行的页（MTF 恢复时用）
                ULONG coreIndex = KeGetCurrentProcessorNumber();
                if (coreIndex < VT_MAX_CORES)
                {
                    g_eptSingleStepPage[coreIndex] = page;
                    g_eptSingleStepActive[coreIndex] = TRUE;
                }

                // 设置 MTF：guest 执行一条指令后触发 vmexit，届时恢复隐藏
                ULONG64 procCtls = 0;
                VtVmread(VMCS_CTRL_PROC_BASED_EXEC, &procCtls);
                VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC, procCtls | PROC_BASED_MONITOR_TRAP_FLAG);

                // 放行后 EPT 权限已恢复，但 TLB 可能缓存了旧的 0 权限，需 INVEPT
                VtInvept();
            }
            else
            {
                // 未命中隐藏页：这是 EPT identity map 未覆盖的区域或编程错误。
                // 安全处理：注入 #PF（page fault）给 guest，让 guest 正常处理该访问失败。
                // interruption info 格式：
                //   bit 31 = valid(1)，bit 11 = error code valid(1，#PF 有 error code)，
                //   bit 10:8 = type(3 = hardware exception)，bit 7:0 = vector(14 = #PF)
                ULONG64 intrInfo = 0x80000000ULL | (1ULL << 11) | (3ULL << 8) | 14;
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, intrInfo);

                // 从 exit qualification 推导精确的 #PF error code：
                //   bit 0 = 数据读，bit 1 = 数据写，bit 2 = 取指
                // #PF error code 位：bit0 P=0(not present)，bit1 W/R(写=1)，
                //   bit2 U/S=1(user)，bit4 I/D(取指=1)
                ULONG64 exitQual = 0;
                VtVmread(VMCS_RO_EXIT_QUALIFICATION, &exitQual);
                ULONG64 pfErr = 0;
                if (exitQual & (1ULL << 2))       // instruction fetch
                    pfErr |= (1ULL << 4);          // I/D = 1
                else if (exitQual & (1ULL << 1))   // data write
                    pfErr |= (1ULL << 1);          // W/R = 1
                // else data read: W/R = 0
                pfErr |= (1ULL << 2);              // U/S = 1（EPT 视角的 user 访问）
                VtVmwrite(VMCS_CTRL_VMENTRY_INTR_ERROR, pfErr);
                VtVmwrite(VMCS_CTRL_VMENTRY_INSTR_LEN, 0);
            }
        }
        break;

    case EXIT_REASON_EPT_MISCONFIG:
        // EPT misconfiguration：EPT 页表项格式错误（保留位/对齐错误）。
        // 正常情况下不应触发（我们的 EPT identity map 用 2MB 对齐大页）。
        // 若触发说明 EPT 页表损坏，安全处理：注入 #PF 避免死循环。
        {
            ULONG64 intrInfo = 0x80000000ULL | (1ULL << 11) | (3ULL << 8) | 14; // #PF
            VtVmwrite(VMCS_CTRL_VMENTRY_INTR_INFO, intrInfo);
            VtVmwrite(VMCS_CTRL_VMENTRY_INTR_ERROR, 0);
            VtVmwrite(VMCS_CTRL_VMENTRY_INSTR_LEN, 0);
        }
        break;

    case EXIT_REASON_MSR_READ:
    case EXIT_REASON_MSR_WRITE:
        // MSR 拦截（use_msr_bitmaps=1 后，仅 bitmap 标记的 MSR 会到达这里）。
        // 关键正确性：VMX root 里 RDMSR/WRMSR 访问的是 HOST 的 MSR，而非 guest 的。
        // 对「有 VMCS guest 字段」的 MSR（FS/GS base、SYSENTER_*、DEBUGCTL、EFER），
        // vmentry 时会从 VMCS guest 字段加载覆盖，故必须 transfer_to_vmcs（读写 VMCS
        // 字段）；否则 guest 的修改在下次 vmentry 时丢失。对其余 MSR（LSTAR/STAR/
        // CSTAR/SFMASK/KERNEL_GS_BASE 等，host 与 guest 共享、无 VMCS 字段），host
        // 透传即为正确语义。
        {
            ULONG32 msr = (ULONG32)regs->rcx;
            if (msr == MSR_KERNEL_GS_BASE)
            {
                // KERNEL_GS_BASE 无 VMCS 字段（host/guest 共享），直接读写真实 MSR；
                // 写时追踪当前线程 TEB，供 vmentry 前按 guest CPL 恢复 GS_BASE 用。
                if (reason == EXIT_REASON_MSR_READ)
                {
                    ULONG64 v = VtReadMsr(msr);
                    regs->rax = v & 0xFFFFFFFF;
                    regs->rdx = v >> 32;
                }
                else
                {
                    ULONG64 v = (regs->rax & 0xFFFFFFFF) | (regs->rdx << 32);
                    __try { __writemsr(msr, v); } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    if (coreIndex < VT_MAX_CORES)
                        g_currentTeb[coreIndex] = v;
                }
            }
            else
            {
                ULONG64 vmcsField = 0;
                if (VtMsrToVmcs(msr, &vmcsField))
                {
                    if (reason == EXIT_REASON_MSR_READ)
                    {
                        ULONG64 v = 0;
                        VtVmread(vmcsField, &v);
                        regs->rax = v & 0xFFFFFFFF;
                        regs->rdx = v >> 32;
                    }
                    else
                    {
                        ULONG64 v = (regs->rax & 0xFFFFFFFF) | (regs->rdx << 32);
                        VtVmwrite(vmcsField, v);
                        // 显式 WRMSR GS_BASE：guest GS_BASE 已是新值，跳过 CPL 恢复
                        if (msr == MSR_GS_BASE)
                            gsBaseHandled = TRUE;
                    }
                }
                else
                {
                    if (reason == EXIT_REASON_MSR_READ)
                    {
                        ULONG64 v = VtReadMsr(msr);
                        regs->rax = v & 0xFFFFFFFF;
                        regs->rdx = v >> 32;
                    }
                    else
                    {
                        ULONG64 v = (regs->rax & 0xFFFFFFFF) | (regs->rdx << 32);
                        __try { __writemsr(msr, v); } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    }
                }
            }
            VtVmwrite(VMCS_GUEST_RIP, guestRip + instrLen);
        }
        break;

    case EXIT_REASON_VMCALL:
        // 放行 VMCALL
        VtVmwrite(VMCS_GUEST_RIP, guestRip + instrLen);
        break;

    case EXIT_REASON_RDTSC:
        // RDTSC 退出：放行（跳过指令，用真实 TSC）
        VtVmwrite(VMCS_GUEST_RIP, guestRip + instrLen);
        break;

    default:
        // 未处理的原因：直接 VMRESUME（不改 guest 状态）。
        // 注意：若原因是 EPT misconfig(49) 或 triple fault(2)，这里会导致
        // 无限循环或蓝屏。理论上应处理所有可能原因，但最小可用实现
        // 仅覆盖常见原因，其余依赖控制字段关闭对应 exit。
        break;
    }

    // ---- vmentry 前：恢复 guest GS_BASE（处理 SWAPGS 语义） ----
    // 关键：vmexit 时 CPU 不保存 guest GS_BASE，vmentry 时无条件从 VMCS guest GS_BASE
    // 字段加载固定值，会破坏 guest 在用户态（GS=TEB）/内核态（GS=KPCR）之间靠 SWAPGS
    // 切换的语义。这里按 guest CPL（CS.RPL）恢复正确的 GS_BASE：
    //   CPL=0（内核态）：guest GS = KPCR = 当前真实 GS_BASE（host 字段加载的值）。
    //   CPL=3（用户态）：guest GS = TEB = g_currentTeb[coreIndex]（拦截 WRMSR
    //                     KERNEL_GS_BASE 追踪的当前线程 TEB）。
    // 例外：本轮已显式 WRMSR GS_BASE（gsBaseHandled），其新值已在 VMCS guest 字段，
    //   不再覆盖。
    if (!gsBaseHandled)
    {
        ULONG64 guestCs = 0;
        VtVmread(VMCS_GUEST_CS_SELECTOR, &guestCs);
        ULONG cpl = (ULONG)(guestCs & 3);
        if (cpl == 3)
        {
            // guest 用户态：GS_BASE 应为当前线程 TEB
            ULONG64 teb = (coreIndex < VT_MAX_CORES) ? g_currentTeb[coreIndex] : 0;
            VtVmwrite(VMCS_GUEST_GS_BASE, teb);
        }
        else
        {
            // guest 内核态：GS_BASE 应为 KPCR = 当前真实 GS_BASE（host 已加载）
            VtVmwrite(VMCS_GUEST_GS_BASE, VtReadMsr(MSR_GS_BASE));
        }
    }

    return TRUE;  // 默认 VMRESUME
}

// ============ EPT identity map 构建 ============
// 构建 EPT 页表，用 2MB 大页做 identity map（GPA == HPA），覆盖前 512GB 物理内存。
// EPT 四级结构：PML4 → PDPT → PD（2MB 大页）。
// 每个 EPT 页表项 8 字节，指向下一级页表物理地址或大页物理地址。
// EPT pointer（VMCS_CTRL_EPT_POINTER）格式：PML4 物理地址 | 6（WB 内存类型）| 3（四级页表）。

// 构建 EPT identity map，返回 EPT PML4 物理地址（0=失败）。
// outPml4Va/outPdptVa 输出分配的页表虚拟地址（供卸载时释放）。
// 覆盖【全部物理内存】（含不连续高位内存），用 2MB 大页做 identity map。
// 结构：PML4[0] → PDPT[0..N] → PD[0..M]（每个 PD 项 2MB 大页）。
// 每个物理内存范围按其基址/大小，映射到对应 1GB 段的 PD 页。
// 分配的所有 PD 页虚拟地址记录到全局 g_eptPdVas[]，供释放与隐藏页翻转。
static ULONG64 VtBuildEptIdentityMap(PVOID* outPml4Va, PVOID* outPdptVa)
{
    if (outPml4Va) *outPml4Va = NULL;
    if (outPdptVa) *outPdptVa = NULL;
    g_eptPdPageCount = 0;
    RtlZeroMemory(g_eptPdVas, sizeof(g_eptPdVas));

    PHYSICAL_ADDRESS highest;
    highest.QuadPart = -1;

    // 遍历物理内存范围，计算需要覆盖的最高 1GB 段
    PPHYSICAL_MEMORY_RANGE ranges = MmGetPhysicalMemoryRanges();
    if (!ranges)
        return 0;

    ULONG64 maxEnd = 0;
    for (ULONG i = 0; ranges[i].NumberOfBytes.QuadPart != 0; i++)
    {
        ULONG64 end = ranges[i].BaseAddress.QuadPart + ranges[i].NumberOfBytes.QuadPart;
        if (end > maxEnd)
            maxEnd = end;
    }

    // 需要的 PD 页数（每页覆盖 1GB = 512 个 2MB 大页）。
    // 关键修复：覆盖范围必须包含 MMIO 区域（PCI/显卡/网卡/磁盘控制器/HPET/APIC 的
    // 寄存器映射在 3GB-4GB 的 hole 或 RAM 顶端之上），否则 guest 访问 MMIO 时 EPT
    // 无对应项 → EPT violation → handler 注入 #PF → 内核访问设备寄存器时崩溃（蓝屏）。
    // 采用全量覆盖：分配全部 VT_MAX_EPT_PD_PAGES（512）个 PD 页，覆盖 512GB 物理
    // 地址空间，绝对覆盖所有 RAM + 低位/高位 MMIO，无需精确枚举 MMIO 范围
    // （高位 MMIO 常紧跟 RAM 顶端之上，距离不定）。未映射的"幽灵地址"（无物理设备
    // 的 GPA）不会被 guest 内核访问，映射之无害。
    ULONG pdPageCount = VT_MAX_EPT_PD_PAGES;

    // PDPT 页：512 项，每项 1 个 PD 页（1GB），1 个 PDPT 页覆盖 512GB。
    // pdPageCount 上限 512（VT_MAX_EPT_PD_PAGES），所以 1 个 PDPT 页足够。

    // 分配 PML4 页
    PVOID pml4Va = MmAllocateContiguousMemory(PAGE_SIZE, highest);
    if (!pml4Va) { ExFreePool(ranges); return 0; }
    RtlZeroMemory(pml4Va, PAGE_SIZE);
    ULONG64 pml4Pa = VtVaToPa(pml4Va);

    // 分配 PDPT 页（覆盖 512GB 只需 1 页）
    PVOID pdptVa = MmAllocateContiguousMemory(PAGE_SIZE, highest);
    if (!pdptVa) { MmFreeContiguousMemory(pml4Va); ExFreePool(ranges); return 0; }
    RtlZeroMemory(pdptVa, PAGE_SIZE);
    ULONG64 pdptPa = VtVaToPa(pdptVa);

    // 分配 pdPageCount 个 PD 页，并记录到 g_eptPdVas
    ULONG allocatedPd = 0;
    for (ULONG p = 0; p < pdPageCount; p++)
    {
        PVOID pdVa = MmAllocateContiguousMemory(PAGE_SIZE, highest);
        if (!pdVa)
            break;
        RtlZeroMemory(pdVa, PAGE_SIZE);
        ULONG64 pdPa = VtVaToPa(pdVa);

        // PDPT[p] → PD 页
        ULONG64* pdpt = (ULONG64*)pdptVa;
        pdpt[p] = pdPa | EPT_READ | EPT_WRITE | EPT_EXECUTE;

        g_eptPdVas[p] = pdVa;
        allocatedPd = p + 1;
    }

    if (allocatedPd == 0)
    {
        MmFreeContiguousMemory(pdptVa);
        MmFreeContiguousMemory(pml4Va);
        ExFreePool(ranges);
        return 0;
    }
    g_eptPdPageCount = allocatedPd;

    // PML4[0] → PDPT
    ULONG64* pml4 = (ULONG64*)pml4Va;
    pml4[0] = pdptPa | EPT_READ | EPT_WRITE | EPT_EXECUTE;

    // 关键修复：identity map 覆盖 [0, pdPageCount*1GB) 的【所有】2MB 页（含 MMIO hole
    // 和 RAM 之间的 gap），不再只映射 MmGetPhysicalMemoryRanges 返回的 RAM 范围。
    // 原实现只映射 RAM，导致 guest 访问 MMIO（HPET/APIC/PCI/显卡/网卡/磁盘控制器
    // 寄存器，映射在 RAM 之外的保留地址）时 EPT 无对应项 → EPT violation →
    // handler 注入 #PF → 内核/驱动访问 MMIO 时 page fault → 蓝屏。
    // 现对覆盖范围内每个 2MB 页做 identity map（GPA == HPA），MMIO 地址的 identity
    // 映射指向真实设备寄存器，访问即透传，语义正确。
    ULONG64 mappedPages = 0;
    ULONG64 total2m = (ULONG64)pdPageCount * 512ULL;
    for (ULONG64 idx2m = 0; idx2m < total2m; idx2m++)
    {
        ULONG pdIndex = (ULONG)(idx2m / 512);
        ULONG pdOffset = (ULONG)(idx2m % 512);

        ULONG64* pd = (ULONG64*)g_eptPdVas[pdIndex];
        if (!pd)
            continue;

        ULONG64 hpa = idx2m * (2 * 1024 * 1024);

        // ignore PAT（bit 6）=1：memory type 由 EPT 项直接决定，不受 guest PAT 影响。
        // accessed（bit 8）=1：避免 accessed 位 EPT violation。
        // super page（bit 7）=1：2MB 大页。
        // memory type 统一 WB(6)：RAM 用 WB 正确；MMIO 用 WB 是「避免蓝屏 + 避免
        // UC-大页 misconfig」的工程折中（UC 内存类型不允许用于 2MB 大页，会触发
        // EPT misconfiguration）。若后续设备因 MMIO 缓存语义出现 subtle 问题，再对
        // MMIO 改用 4KB UC 页表精确映射。
        pd[pdOffset] = hpa | EPT_READ | EPT_WRITE | EPT_EXECUTE | EPT_MEMORY_TYPE_WB | EPT_IGNORE_PAT | EPT_SUPER_PAGE | EPT_ACCESSED;
        mappedPages++;
    }

    ExFreePool(ranges);

    if (outPml4Va) *outPml4Va = pml4Va;
    if (outPdptVa) *outPdptVa = pdptVa;

    DBG_PRINT("[ReceiptDriver] EPT identity map：%lu 个 PD 页（覆盖 %llu GB，RAM 顶 0x%llX），映射 %llu 个 2MB 页\n",
        g_eptPdPageCount, (ULONG64)g_eptPdPageCount, maxEnd, mappedPages);

    return pml4Pa | (6ULL << 3) | 3;
}

// ============ 每核 VMCS 初始化 ============
static BOOLEAN VtInitVmcs(VT_PER_CORE* core)
{
    // ---- 读取当前执行环境状态（VMLAUNCH 前，这些是 host 状态的来源） ----
    ULONG64 cr0 = __readcr0();
    ULONG64 cr3 = __readcr3();
    ULONG64 cr4 = __readcr4();
    ULONG64 efer = VtReadMsr(MSR_IA32_EFER);

    // 读取实际段选择器（而非硬编码）
    USHORT cs = VtReadCs();
    USHORT ss = VtReadSs();
    USHORT ds = VtReadDs();
    USHORT es = VtReadEs();
    USHORT fs = VtReadFs();
    USHORT gs = VtReadGs();
    USHORT tr = VtReadTr();
    USHORT ldtr = VtReadLdtr();

    // 读取 TR 描述符基址（TSS 基址，host/guest 恢复用）
    ULONG64 trBase = VtReadTrBase();

    // 读取 GDTR/IDTR 基址 + limit
    SEG_TABLE gdtr, idtr;
    VtReadGdtr(&gdtr);
    VtReadIdtr(&idtr);

    // ---- VMX 固定位调整 ----
    ULONG64 fixedCr0 = VtFixCr0(cr0);
    ULONG64 fixedCr4 = VtFixCr4(cr4);

    // ---- 控制字段（用 MSR 允许位调整，避免 VMENTRY 失败） ----
    // 开启 CPUID exiting（bit 22），否则 CPUID 拦截功能不生效。
    // 开启 use MSR bitmaps（bit 28）：SDM 25.1.3 规定 use_msr_bitmaps=0 时 guest 任何
    // RDMSR/WRMSR 都无条件 vmexit（且此时无 MSR bitmap 地址字段），必须开启它并配
    // bitmap 才能精确放行，避免每次 MSR 访问都落入 handler 造成语义错误 + 性能灾难。
    // 关键：必须同时开启 external-interrupt exiting（bit 0）与 acknowledge interrupt
    // on exit（bit 15）。若只开 exiting 不 ack：vmexit 时 CPU 不 ack 中断，
    // VM-exit interruption-information 的 valid 位=0，handler 读不到向量无法注入，
    // 且该中断在本地 APIC IRR 保持 pending → VMRESUME 后立即再次触发 vmexit →
    // 无限循环（guest 永远无法前进，表现为系统死机）。ack 后 CPU 把 IRR→ISR，
    // valid=1 且含向量，handler 注入后 guest 处理并 EOI，语义正确。
    ULONG64 pinCtls = VtAdjustPinCtls(PIN_BASED_EXT_INTR_EXITING | PIN_BASED_ACK_INTR_ON_EXIT);
    ULONG64 procCtls = VtAdjustProcCtls(PROC_BASED_SECONDARY_CONTROLS | PROC_BASED_CPUID_EXITING | PROC_BASED_USE_MSR_BITMAPS);
    ULONG64 proc2Ctls = VtAdjustProc2Ctls(PROC2_ENABLE_EPT | PROC2_ENABLE_VPID | PROC2_ENABLE_RDTSCP);
    // host address space size（bit 9）+ load IA32_EFER（bit 21）：让 host EFER 字段生效
    ULONG64 exitCtls = VtAdjustExitCtls(EXIT_CTL_HOST_ADDR_SPACE_SIZE | EXIT_CTL_LOAD_EFER);
    // IA-32e mode guest（bit 9）+ load IA32_EFER（bit 15）：让 guest EFER 字段生效
    ULONG64 entryCtls = VtAdjustEntryCtls(ENTRY_CTL_IA32E_GUEST | ENTRY_CTL_LOAD_EFER);

    // ---- VPID ----
    // 关键：仅在 enable VPID 位生效（CPU 支持且 allowed1 含 VPID 位）时才写非零 VPID。
    // enable VPID=0 时 VPID 字段必须为 0，写非零值会导致 VMENTRY 失败（VMfailValid）。
    if (proc2Ctls & PROC2_ENABLE_VPID)
        VtVmwrite(VMCS_VPID, (ULONG64)core->coreIndex + 1);
    else
        VtVmwrite(VMCS_VPID, 0);

    // ---- 控制字段写入 ----
    VtVmwrite(VMCS_CTRL_PIN_BASED_EXEC, pinCtls);
    VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC, procCtls);
    VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC2, proc2Ctls);
    VtVmwrite(VMCS_CTRL_VMEXIT_CONTROLS, exitCtls);
    VtVmwrite(VMCS_CTRL_VMENTRY_CONTROLS, entryCtls);

    // ---- MSR bitmap 地址（use_msr_bitmaps=1 时必需，否则 VM-entry 失败） ----
    // 仅当 CPU 支持 use_msr_bitmaps 且已分配 bitmap 页时写入；否则必须回退关闭该位。
    if (procCtls & PROC_BASED_USE_MSR_BITMAPS)
    {
        if (core->msrBitmapPhysical)
        {
            VtVmwrite(VMCS_CTRL_MSR_BITMAP, core->msrBitmapPhysical);
        }
        else
        {
            procCtls &= ~PROC_BASED_USE_MSR_BITMAPS;
            VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC, procCtls);
        }
    }

    // ---- host 状态（完整：CR0/CR3/CR4/EFER + 段选择器 + 段基址 + GDTR/IDTR/TR + sysenter） ----
    VtVmwrite(VMCS_HOST_CR0, fixedCr0);
    VtVmwrite(VMCS_HOST_CR3, cr3);
    VtVmwrite(VMCS_HOST_CR4, fixedCr4);
    VtVmwrite(VMCS_HOST_IA32_EFER, efer);
    VtVmwrite(VMCS_HOST_RSP, (ULONG64)core->selfSpinStack + 0x2000);
    VtVmwrite(VMCS_HOST_RIP, (ULONG64)VmxVmexitHandler);

    VtVmwrite(VMCS_HOST_CS_SELECTOR, cs);
    VtVmwrite(VMCS_HOST_SS_SELECTOR, ss);
    VtVmwrite(VMCS_HOST_DS_SELECTOR, ds);
    VtVmwrite(VMCS_HOST_ES_SELECTOR, es);
    VtVmwrite(VMCS_HOST_FS_SELECTOR, fs);
    VtVmwrite(VMCS_HOST_GS_SELECTOR, gs);
    VtVmwrite(VMCS_HOST_TR_SELECTOR, tr);
    VtVmwrite(VMCS_HOST_TR_BASE, trBase);
    VtVmwrite(VMCS_HOST_FS_BASE, VtReadMsr(MSR_FS_BASE));
    VtVmwrite(VMCS_HOST_GS_BASE, VtReadMsr(MSR_GS_BASE));
    VtVmwrite(VMCS_HOST_GDTR_BASE, gdtr.base);
    VtVmwrite(VMCS_HOST_IDTR_BASE, idtr.base);
    VtVmwrite(VMCS_HOST_IA32_SYSENTER_CS, VtReadMsr(MSR_IA32_SYSENTER_CS));
    VtVmwrite(VMCS_HOST_IA32_SYSENTER_ESP, VtReadMsr(MSR_IA32_SYSENTER_ESP));
    VtVmwrite(VMCS_HOST_IA32_SYSENTER_EIP, VtReadMsr(MSR_IA32_SYSENTER_EIP));

    // ---- guest 状态（等于当前执行环境，用固定位调整后的 CR0/CR4） ----
    VtVmwrite(VMCS_GUEST_CR0, fixedCr0);
    VtVmwrite(VMCS_GUEST_CR3, cr3);
    VtVmwrite(VMCS_GUEST_CR4, fixedCr4);
    VtVmwrite(VMCS_GUEST_IA32_EFER, efer);
    VtVmwrite(VMCS_GUEST_DR7, __readdr(7));
    VtVmwrite(VMCS_GUEST_IA32_DEBUGCTL, VtReadMsr(MSR_IA32_DEBUGCTL));
    // 注：IA32_TSC_AUX 无 VMCS guest 字段（是 host/guest 共享的 MSR），RDTSCP 透传即可，
    // 无需（也无法）通过 VMCS 模拟 per-core TSC_AUX。

    VtVmwrite(VMCS_GUEST_CS_SELECTOR, cs);
    VtVmwrite(VMCS_GUEST_SS_SELECTOR, ss);
    VtVmwrite(VMCS_GUEST_DS_SELECTOR, ds);
    VtVmwrite(VMCS_GUEST_ES_SELECTOR, es);
    VtVmwrite(VMCS_GUEST_FS_SELECTOR, fs);
    VtVmwrite(VMCS_GUEST_GS_SELECTOR, gs);
    VtVmwrite(VMCS_GUEST_TR_SELECTOR, tr);
    VtVmwrite(VMCS_GUEST_LDTR_SELECTOR, ldtr);

    // 段基址/limit/AR（x64 长模式：CS 基址 0，其余基址 0；FS/GS 用 MSR 基址）
    VtVmwrite(VMCS_GUEST_CS_BASE, 0);
    VtVmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_CS_AR, 0xA09B);
    VtVmwrite(VMCS_GUEST_SS_BASE, 0);
    VtVmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_SS_AR, 0xC093);
    VtVmwrite(VMCS_GUEST_DS_BASE, 0);
    VtVmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_DS_AR, 0xC093);
    VtVmwrite(VMCS_GUEST_ES_BASE, 0);
    VtVmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_ES_AR, 0xC093);
    VtVmwrite(VMCS_GUEST_FS_BASE, VtReadMsr(MSR_FS_BASE));
    VtVmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_FS_AR, 0xC093);
    VtVmwrite(VMCS_GUEST_GS_BASE, VtReadMsr(MSR_GS_BASE));
    VtVmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
    VtVmwrite(VMCS_GUEST_GS_AR, 0xC093);
    // GS_BASE 的 SWAPGS 语义：guest 用户态=TEB、内核态=KPCR，靠 SWAPGS 切换（不触发
    // vmexit）。此处初始值 = 内核态 KPCR；后续由 vmexit handler 按 guest CPL 动态恢复
    // 正确的 GS_BASE（见 VmxHandleVmexit 结尾的 CPL 恢复逻辑）。当前线程 TEB 的追踪
    // 初值取自当前 KERNEL_GS_BASE（VtInitVmcs 在 DPC 内核态上下文，KERNEL_GS=TEB）。
    if (core->coreIndex < VT_MAX_CORES)
        g_currentTeb[core->coreIndex] = VtReadMsr(MSR_KERNEL_GS_BASE);
    VtVmwrite(VMCS_GUEST_TR_BASE, trBase);
    VtVmwrite(VMCS_GUEST_TR_LIMIT, 0x67);
    VtVmwrite(VMCS_GUEST_TR_AR, 0x008B);

    // guest GDTR/IDTR：必须等于当前（原系统）的 GDTR/IDTR，否则 guest 里
    // 任何中断/异常处理（依赖 IDT）会崩溃。
    VtVmwrite(VMCS_GUEST_GDTR_BASE, gdtr.base);
    VtVmwrite(VMCS_GUEST_GDTR_LIMIT, gdtr.limit);
    VtVmwrite(VMCS_GUEST_IDTR_BASE, idtr.base);
    VtVmwrite(VMCS_GUEST_IDTR_LIMIT, idtr.limit);

    VtVmwrite(VMCS_GUEST_IA32_SYSENTER_CS, VtReadMsr(MSR_IA32_SYSENTER_CS));
    VtVmwrite(VMCS_GUEST_IA32_SYSENTER_ESP, VtReadMsr(MSR_IA32_SYSENTER_ESP));
    VtVmwrite(VMCS_GUEST_IA32_SYSENTER_EIP, VtReadMsr(MSR_IA32_SYSENTER_EIP));

    // ---- EPT 指针：若支持 EPT 则设置全局共享的 EPT pointer ----
    // EPT identity map 对所有核一致，在 VtStart（PASSIVE_LEVEL）构建一次，
    // 存全局 g_eptPointer，各核这里直接引用。
    if (proc2Ctls & PROC2_ENABLE_EPT)
    {
        if (g_eptPointer)
        {
            VtVmwrite(VMCS_CTRL_EPT_POINTER, g_eptPointer);
        }
        else
        {
            // EPT 页表未构建成功：关闭 EPT 位（回退 shadow 页表），保证 VMENTRY 成功
            proc2Ctls &= ~PROC2_ENABLE_EPT;
            VtVmwrite(VMCS_CTRL_PROC_BASED_EXEC2, proc2Ctls);
        }
    }

    return TRUE;
}

// ============ 每核启动/停止 ============
static VOID VtStartPerCore(PKDPC Dpc, PVOID DeferredContext, PVOID SystemArgument1, PVOID SystemArgument2)
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    ULONG coreIndex = KeGetCurrentProcessorNumber();
    if (coreIndex >= VT_MAX_CORES) return;

    VT_PER_CORE* core = g_vtCores[coreIndex];
    if (!core) return;

    // 关键前置：VMXON 要求 CR4.VMXE（bit 13）=1，否则 #UD（内核 DPC 上下文 = 蓝屏）。
    // Intel SDM §23.7：VMXON causes #UD if executed with CR4.VMXE = 0。
    // 虽 BIOS 启用 VT-x 时内核通常已预设 VMXE=1，但驱动必须显式保证（BIOS 禁用或
    // 某些启动路径下 VMXE 可能为 0），否则 VMXON 直接触发 #UD 蓝屏。
    ULONG64 cr4 = __readcr4();
    if (!(cr4 & (1ULL << 13)))
    {
        // 设置 CR4.VMXE（bit 13）。CR4 的 VMXE 位一旦在 VMX 操作中设置后不可清零，
        // 但 VMXON 前设置是允许的。
        __writecr4(cr4 | (1ULL << 13));
    }

    if (VtVmxOn(core->vmxonPhysical) != 0)
    {
        DBG_PRINT("[ReceiptDriver] 核 %lu VMXON 失败\n", coreIndex);
        return;
    }

    VtVmclear(core->vmcsPhysical);
    if (VtVmptrld(core->vmcsPhysical) != 0)
    {
        DBG_PRINT("[ReceiptDriver] 核 %lu VMPTRLD 失败\n", coreIndex);
        VtVmxOff();
        return;
    }

    // EPT identity map 已在 VtStart 构建（全局共享），这里直接初始化 VMCS。

    if (!VtInitVmcs(core))
    {
        VtVmclear(core->vmcsPhysical);
        VtVmxOff();
        return;
    }

    // 关键：VMLAUNCH 成功即进入 guest 永不返回，失败才返回错误码。
    // 因此在 VMLAUNCH 前标记 launched=TRUE；失败分支会置 FALSE。
    // 这样 VtStart 统计的 g_vtActiveCores 能正确反映已进入 VMX root 的核数。
    core->launched = TRUE;
    InterlockedIncrement(&g_vtActiveCores);

    // 用汇编包装 VtDoVmlaunch：内部设置 guest RIP/RSP/RFLAGS 后 VMLAUNCH。
    // 成功后（进入 guest 再从 VmlaunchDone 标签返回）返回 0，失败返回 1。
    ULONG err = VtDoVmlaunch();
    if (err != 0)
    {
        // VMLAUNCH 失败：回滚 launched 标志 + VMCLEAR + VMXOFF
        core->launched = FALSE;
        InterlockedDecrement(&g_vtActiveCores);
        DBG_PRINT("[ReceiptDriver] 核 %lu VMLAUNCH 失败 code=%lu\n", coreIndex, err);
        VtVmclear(core->vmcsPhysical);
        VtVmxOff();
        return;
    }

    // VMLAUNCH 成功进入 guest，guest 从 VmlaunchDone 标签返回这里（返回 0）。
    // 此时该核已在 VMX root，guest（原系统）继续正常执行。
    // 首次 vmexit 时 CPU 跳到 VmxVmexitHandler（VMCS HOST_RIP）。
    DBG_PRINT("[ReceiptDriver] 核 %lu 已进入 VMX root\n", coreIndex);
}

// ============ IOCTL 入口 ============
NTSTATUS VtStart(PVOID req)
{
    UNREFERENCED_PARAMETER(req);

    if (!g_vtLockInit)
    {
        KeInitializeSpinLock(&g_vtLock);
        g_vtLockInit = TRUE;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_vtLock, &irql);
    if (g_vtInitialized)
    {
        KeReleaseSpinLock(&g_vtLock, irql);
        return STATUS_ALREADY_REGISTERED;
    }
    g_vtInitialized = TRUE;
    KeReleaseSpinLock(&g_vtLock, irql);

    // 关键前置校验：VMXON 要求 IA32_FEATURE_CONTROL（0x3A）满足：
    //   - lock bit（bit 0）=1，否则 VMXON #GP
    //   - enable VMX outside SMX（bit 2）=1，否则 VMXON #GP
    // Intel SDM §23.7 明确：lock=0 或 outside-SMX=0 时 VMXON 触发 general-protection。
    // 若 BIOS 禁用 VT-x（FEATURE_CONTROL.lock=0 或 outside-SMX=0），VtProbe 能检测到
    // vmxEnabled=0，但 VtStart 此前不拦截，直接 VMXON 会导致 #GP 蓝屏。此处显式拒绝。
    // 注意：若 lock bit=0，软件理论上可写该 MSR 设置 bit 0/2 后 lock，但这是危险操作
    // （改写 BIOS 预留配置），且多数 BIOS 已 lock。稳妥做法：lock=0 或 outside-SMX=0
    // 时拒绝启动，返回明确错误，由上层提示用户在 BIOS 启用 VT-x。
    {
        ULONG64 feat = VtReadMsr(MSR_IA32_FEATURE_CONTROL);
        if (!(feat & 0x1) || !(feat & 0x4))
        {
            g_vtInitialized = FALSE;
            DBG_PRINT("[ReceiptDriver] VMX 未就绪：IA32_FEATURE_CONTROL=0x%llX（需 lock bit + enable VMX outside SMX）\n", feat);
            return STATUS_NOT_SUPPORTED;
        }
    }

    g_vtTotalCores = (ULONG)KeQueryActiveProcessorCount(NULL);
    g_vtActiveCores = 0;
    RtlZeroMemory(g_eptSingleStepPage, sizeof(g_eptSingleStepPage));
    RtlZeroMemory(g_eptSingleStepActive, sizeof(g_eptSingleStepActive));
    for (ULONG i = 0; i < VT_MAX_CORES; i++)
        g_eptFlushNeeded[i] = 0;
    RtlZeroMemory(g_currentTeb, sizeof(g_currentTeb));

    ULONG64 vmcsRev = VtReadMsr(MSR_IA32_VMX_BASIC) & 0x7FFFFFFF;  // bit 30:0 revision

    for (ULONG i = 0; i < g_vtTotalCores && i < VT_MAX_CORES; i++)
    {
        VT_PER_CORE* core = (VT_PER_CORE*)ExAllocatePoolWithTag(NonPagedPool, sizeof(VT_PER_CORE), 'vtCc');
        if (!core) continue;
        RtlZeroMemory(core, sizeof(VT_PER_CORE));
        core->coreIndex = i;

        PHYSICAL_ADDRESS highest;
        highest.QuadPart = -1;

        core->vmxonVirtual = MmAllocateContiguousMemory(PAGE_SIZE, highest);
        core->vmcsVirtual = MmAllocateContiguousMemory(PAGE_SIZE, highest);
        core->selfSpinStack = MmAllocateContiguousMemory(PAGE_SIZE * 2, highest);
        core->msrBitmapVirtual = MmAllocateContiguousMemory(PAGE_SIZE, highest);

        if (!core->vmxonVirtual || !core->vmcsVirtual || !core->selfSpinStack || !core->msrBitmapVirtual)
        {
            if (core->vmxonVirtual) MmFreeContiguousMemory(core->vmxonVirtual);
            if (core->vmcsVirtual) MmFreeContiguousMemory(core->vmcsVirtual);
            if (core->selfSpinStack) MmFreeContiguousMemory(core->selfSpinStack);
            if (core->msrBitmapVirtual) MmFreeContiguousMemory(core->msrBitmapVirtual);
            ExFreePoolWithTag(core, 'vtCc');
            continue;
        }

        RtlZeroMemory(core->vmxonVirtual, PAGE_SIZE);
        RtlZeroMemory(core->vmcsVirtual, PAGE_SIZE);
        core->vmxonPhysical = VtVaToPa(core->vmxonVirtual);
        core->vmcsPhysical = VtVaToPa(core->vmcsVirtual);
        core->msrBitmapPhysical = VtVaToPa(core->msrBitmapVirtual);
        // 初始化 MSR bitmap（默认放行，仅拦截有 VMCS guest 字段的 MSR）
        VtInitMsrBitmap(core->msrBitmapVirtual);
        // 关键：VMXON 区域和 VMCS 区域的前 4 字节都必须写 VMCS revision identifier，
        // 否则 VMXON/VMPTRLD 会 VMfailInvalid（revision 不匹配）。
        *(ULONG32*)core->vmxonVirtual = (ULONG32)vmcsRev;
        *(ULONG32*)core->vmcsVirtual = (ULONG32)vmcsRev;

        g_vtCores[i] = core;
    }

    // 构建全局共享 EPT identity map（PASSIVE_LEVEL 上下文，安全分配内存）。
    // identity map 对所有核一致，构建一次共享，各核 VtInitVmcs 引用 g_eptPointer。
    g_eptPointer = VtBuildEptIdentityMap(&g_eptPml4Va, &g_eptPdptVa);

    KeGenericCallDpc(VtStartPerCore, NULL);

    LONG launched = g_vtActiveCores;
    DBG_PRINT("[ReceiptDriver] Hypervisor 启动：%ld/%lu 核进入 VMX root\n", launched, g_vtTotalCores);

    if (launched == 0)
    {
        // 所有核 VMXON/VMLAUNCH 失败：清理已分配资源并复位状态，
        // 否则内存泄漏 + g_vtInitialized=TRUE 导致无法重试。
        DBG_PRINT("[ReceiptDriver] Hypervisor 启动失败（0 核进入），清理资源\n");

        // 释放每核资源（此时无核在 VMX root，可安全释放）
        for (ULONG i = 0; i < g_vtTotalCores && i < VT_MAX_CORES; i++)
        {
            VT_PER_CORE* core = g_vtCores[i];
            if (core)
            {
                if (core->vmxonVirtual) MmFreeContiguousMemory(core->vmxonVirtual);
                if (core->vmcsVirtual) MmFreeContiguousMemory(core->vmcsVirtual);
                if (core->selfSpinStack) MmFreeContiguousMemory(core->selfSpinStack);
                if (core->msrBitmapVirtual) MmFreeContiguousMemory(core->msrBitmapVirtual);
                ExFreePoolWithTag(core, 'vtCc');
                g_vtCores[i] = NULL;
            }
        }

        // 释放全局 EPT
        if (g_eptPml4Va) MmFreeContiguousMemory(g_eptPml4Va);
        if (g_eptPdptVa) MmFreeContiguousMemory(g_eptPdptVa);
        for (ULONG i = 0; i < g_eptPdPageCount; i++)
        {
            if (g_eptPdVas[i]) MmFreeContiguousMemory(g_eptPdVas[i]);
            g_eptPdVas[i] = NULL;
        }
        g_eptPointer = 0;
        g_eptPml4Va = NULL;
        g_eptPdptVa = NULL;
        g_eptPdPageCount = 0;

        g_vtInitialized = FALSE;
        g_vtActiveCores = 0;
        return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}

NTSTATUS VtStop(VOID)
{
    if (!g_vtInitialized)
        return STATUS_INVALID_DEVICE_STATE;

    // 加锁防止并发 VtStop（双重释放资源）。g_vtLock 在 VtStart 里初始化。
    if (!g_vtLockInit)
    {
        KeInitializeSpinLock(&g_vtLock);
        g_vtLockInit = TRUE;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_vtLock, &irql);
    if (!g_vtInitialized)
    {
        KeReleaseSpinLock(&g_vtLock, irql);
        return STATUS_INVALID_DEVICE_STATE;
    }
    // 先标记停止中，防止第二个 VtStop 进入释放路径
    g_vtInitialized = FALSE;
    KeReleaseSpinLock(&g_vtLock, irql);

    // 关键：guest 进入后，原系统成为 guest，无法从 guest 侧直接 VMXOFF（会 #UD）。
    // 正确做法（路径 A：VMCALL 退出握手）：
    //   1. 置位 g_vtShutdown 标志
    //   2. 广播 VMCALL 到各核，主动触发 vmexit（VMCALL 在 non-root 执行是合法的）
    //   3. 各核 vmexit handler 检测 shutdown 标志 → VMREAD guest 上下文 → VMXOFF → iretq
    InterlockedExchange(&g_vtShutdown, 1);

    // 广播 VMCALL：让每个仍处 VMX root 的核主动触发一次 vmexit。
    // 注意：此时本核（发起 VtStop 的核）也在 guest 里，KeGenericCallDpc 的
    // DPC 回调在 non-root 执行 VMCALL，触发 vmexit 进入 root 的 handler。
    KeGenericCallDpc(VtVmcallPerCore, NULL);

    // 等待各核完成退出（VMCALL 触发后，handler 里 VMXOFF 并 iretq 返回，
    // g_vtActiveCores 递减到 0 表示全部退出）。
    for (int spin = 0; spin < 200 && g_vtActiveCores > 0; spin++)
    {
        // 忙等待 1ms
        for (volatile int i = 0; i < 50000; i++)
        {
            _mm_pause();
        }
    }

    // 关键安全保护：若仍有核未退出（g_vtActiveCores > 0），说明 shutdown 未完成，
    // 此时释放 EPT 页表/VMCS 会导致仍在 VMX root 的核 use-after-free 崩溃。
    // 因此：未全部退出时不释放资源，仅复位标志，返回"部分核未退出"。
    if (g_vtActiveCores > 0)
    {
        DBG_PRINT("[ReceiptDriver] Hypervisor 停止未完成：仍有 %ld 核未退出，资源保持常驻\n", g_vtActiveCores);
        InterlockedExchange(&g_vtShutdown, 0);  // 撤销 shutdown，让 guest 继续运行
        // 恢复 initialized 状态（shutdown 未完成，hypervisor 仍在运行）
        InterlockedExchange8((CHAR*)&g_vtInitialized, TRUE);
        return STATUS_PENDING;
    }

    // 释放每核资源（此时各核已 VMXOFF 或未启动）
    for (ULONG i = 0; i < g_vtTotalCores && i < VT_MAX_CORES; i++)
    {
        VT_PER_CORE* core = g_vtCores[i];
        if (core)
        {
            if (core->vmxonVirtual) MmFreeContiguousMemory(core->vmxonVirtual);
            if (core->vmcsVirtual) MmFreeContiguousMemory(core->vmcsVirtual);
            if (core->selfSpinStack) MmFreeContiguousMemory(core->selfSpinStack);
            if (core->msrBitmapVirtual) MmFreeContiguousMemory(core->msrBitmapVirtual);
            ExFreePoolWithTag(core, 'vtCc');
            g_vtCores[i] = NULL;
        }
    }

    // 释放全局共享 EPT 页表
    if (g_eptPml4Va) MmFreeContiguousMemory(g_eptPml4Va);
    if (g_eptPdptVa) MmFreeContiguousMemory(g_eptPdptVa);
    for (ULONG i = 0; i < g_eptPdPageCount; i++)
    {
        if (g_eptPdVas[i]) MmFreeContiguousMemory(g_eptPdVas[i]);
        g_eptPdVas[i] = NULL;
    }
    g_eptPointer = 0;
    g_eptPml4Va = NULL;
    g_eptPdptVa = NULL;
    g_eptPdPageCount = 0;

    InterlockedExchange(&g_vtShutdown, 0);
    g_vtInitialized = FALSE;
    g_vtActiveCores = 0;
    g_vtHiddenCount = 0;
    g_cpuidIntercept = FALSE;
    g_cpuidLeaf = 0;
    g_cpuidSubleaf = 0;
    g_cpuidMatchSubleaf = FALSE;
    // 清理单步放行状态（与 VtStart 的清零保持一致，避免状态残留）
    RtlZeroMemory(g_eptSingleStepPage, sizeof(g_eptSingleStepPage));
    RtlZeroMemory(g_eptSingleStepActive, sizeof(g_eptSingleStepActive));

    DBG_PRINT("[ReceiptDriver] Hypervisor 已停止\n");
    return STATUS_SUCCESS;
}

NTSTATUS VtStatus(PVOID buf, ULONG inlen)
{
    if (!buf || inlen < sizeof(VT_STATUS_RESULT))
        return STATUS_BUFFER_TOO_SMALL;

    PVT_STATUS_RESULT r = (PVT_STATUS_RESULT)buf;
    RtlZeroMemory(r, sizeof(VT_STATUS_RESULT));
    r->running = g_vtInitialized ? 1 : 0;
    r->activeCores = (ULONG64)g_vtActiveCores;
    r->totalCores = (ULONG64)g_vtTotalCores;
    return STATUS_SUCCESS;
}

NTSTATUS VtHidePage(PVOID req)
{
    if (!req) return STATUS_INVALID_PARAMETER;

    // 关键：EPT 权限翻转要求 hypervisor 已启动（EPT 页表已构建）。
    // hypervisor 未启动时拒绝操作，避免"记录了隐藏页但 EPT 未翻转"的状态不一致。
    if (!g_vtInitialized || !g_eptPointer)
        return STATUS_INVALID_DEVICE_STATE;

    PVT_HIDE_PAGE_REQ r = (PVT_HIDE_PAGE_REQ)req;

    // 并发保护：g_vtHiddenPages/g_vtHiddenCount 被多核 vmexit handler（IsHiddenPage 读）
    // 与本 IOCTL（写）并发访问。用 g_vtLock 保护「检查重复 + 计数自增 + 数组写入」的
    // 原子性，避免两个 CPU 同时 VtHidePage 时 count 只增一次导致记录丢失。
    KIRQL hIrql;
    KeAcquireSpinLock(&g_vtLock, &hIrql);

    if (g_vtHiddenCount >= VT_MAX_HIDDEN_PAGES)
    {
        KeReleaseSpinLock(&g_vtLock, hIrql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ULONG64 page = r->guestPhysical & ~0xFFFULL;
    for (ULONG i = 0; i < g_vtHiddenCount; i++)
        if (g_vtHiddenPages[i] == page)
        {
            KeReleaseSpinLock(&g_vtLock, hIrql);
            return STATUS_SUCCESS; // 已隐藏
        }

    g_vtHiddenPages[g_vtHiddenCount++] = page;
    KeReleaseSpinLock(&g_vtLock, hIrql);

    // 翻转全局 EPT 页表中该 2MB 页的权限位（清零 → 访问触发 EPT violation）
    // EPT 结构：PML4[0] → PDPT[idx/512] → PD[idx%512]（2MB 大页），idx = gpa / 2MB。
    ULONG64 idx2m = page / (2 * 1024 * 1024);
    ULONG pdIndex = (ULONG)(idx2m / 512);
    ULONG pdOffset = (ULONG)(idx2m % 512);
    if (pdIndex < g_eptPdPageCount && g_eptPdVas[pdIndex])
    {
        ULONG64* pd = (ULONG64*)g_eptPdVas[pdIndex];
        // 清零权限位（bit 0/1/2），保留地址和 super page 标志
        pd[pdOffset] &= ~(EPT_READ | EPT_WRITE | EPT_EXECUTE);
        // 修改 EPT 后必须 INVEPT 刷新 TLB 缓存，否则旧权限仍被缓存
        VtFlushEptTlb();
    }

    DBG_PRINT("[ReceiptDriver] EPT 隐藏页 0x%llX（共 %lu 页）\n", page, g_vtHiddenCount);
    return STATUS_SUCCESS;
}

NTSTATUS VtUnhidePage(PVOID req)
{
    if (!req) return STATUS_INVALID_PARAMETER;
    PVT_HIDE_PAGE_REQ r = (PVT_HIDE_PAGE_REQ)req;
    ULONG64 page = r->guestPhysical & ~0xFFFULL;

    // 并发保护：与 VtHidePage 对称，用 g_vtLock 保护「查找 + 数组搬移 + 计数递减」。
    KIRQL uIrql;
    KeAcquireSpinLock(&g_vtLock, &uIrql);

    for (ULONG i = 0; i < g_vtHiddenCount; i++)
    {
        if (g_vtHiddenPages[i] == page)
        {
            // 移除隐藏记录（先搬移再递减，保持数组紧凑）
            for (ULONG j = i; j < g_vtHiddenCount - 1; j++)
                g_vtHiddenPages[j] = g_vtHiddenPages[j + 1];
            g_vtHiddenCount--;
            KeReleaseSpinLock(&g_vtLock, uIrql);

            // 恢复全局 EPT 权限位（仅当 EPT 仍构建，即 hypervisor 未停止）
            ULONG64 idx2m = page / (2 * 1024 * 1024);
            ULONG pdIndex = (ULONG)(idx2m / 512);
            ULONG pdOffset = (ULONG)(idx2m % 512);
            if (pdIndex < g_eptPdPageCount && g_eptPdVas[pdIndex])
            {
                ULONG64* pd = (ULONG64*)g_eptPdVas[pdIndex];
                pd[pdOffset] |= (EPT_READ | EPT_WRITE | EPT_EXECUTE);
                VtFlushEptTlb();
            }
            return STATUS_SUCCESS;
        }
    }
    KeReleaseSpinLock(&g_vtLock, uIrql);
    return STATUS_NOT_FOUND;
}

NTSTATUS VtCpuidIntercept(PVOID req)
{
    if (!req) return STATUS_INVALID_PARAMETER;
    PVT_CPUID_INTERCEPT_REQ r = (PVT_CPUID_INTERCEPT_REQ)req;

    // CPUID 拦截依赖 hypervisor 的 CPUID exiting（已 VMLAUNCH 才生效），
    // 未启动时允许设置标志（启动后自然生效），无需拒绝。
    g_cpuidIntercept = r->enable ? TRUE : FALSE;
    g_cpuidLeaf = r->leaf;
    g_cpuidSubleaf = r->subleaf;
    g_cpuidMatchSubleaf = r->matchSubleaf ? TRUE : FALSE;
    g_cpuidFake[0] = r->eax;
    g_cpuidFake[1] = r->ebx;
    g_cpuidFake[2] = r->ecx;
    g_cpuidFake[3] = r->edx;

    DBG_PRINT("[ReceiptDriver] CPUID 拦截 %s（leaf=0x%llX subleaf=0x%llX 精确=%d）\n",
        g_cpuidIntercept ? "开启" : "关闭", g_cpuidLeaf, g_cpuidSubleaf, g_cpuidMatchSubleaf);
    return STATUS_SUCCESS;
}

VOID VtCleanup(VOID)
{
    if (g_vtInitialized)
        VtStop();
}
