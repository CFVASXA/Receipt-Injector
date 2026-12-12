// ReceiptCore.cs - ReceiptCore.dll 的 P/Invoke 封装（C# UI → C++ 核心）
// 架构：C# WPF 只做 UI，全部核心逻辑（注入/驱动/内核RW/隐藏/混淆/抹除）在 ReceiptCore.dll。
// 核心 DLL 可被 AxProtector CTP + Themida 加壳，实现编译期+后处理双重保护。
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Receipt
{
    /// <summary>ReceiptCore.dll 导出接口的 P/Invoke 封装</summary>
    public static class ReceiptCore
    {
        private const string DllName = "ReceiptCore.dll";

        // ============ 注入 ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreInject(uint pid, string dllPath, int methodId, int randomize, int unlinkPeb, int eraseHeader, StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreUnloadDll(uint pid, string dllName, StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetLastInjectInfo(out uint pid, out ulong moduleBase);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetMethodCount();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetMethodName(int index, StringBuilder outName, int outNameLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetMethodDesc(int index, StringBuilder outDesc, int outDescLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetMethodRequiresDriver(int index);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetMethodWow64Only(int index);

        // ============ 进程枚举 ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreListProcesses();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetProcess(int index, out uint pid, StringBuilder name, int nameLen, StringBuilder arch, int archLen, StringBuilder path, int pathLen);

        // ============ 驱动 ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverLoad(string driverPath, StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverUnload(StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverIsLoaded();

        // ============ 隐藏/混淆 ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreUnlinkPeb(uint pid, ulong moduleBase);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreErasePeHeader(uint pid, ulong moduleBase);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CorePatchAmsi();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CorePatchEtw();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CorePatchTelemetryAll();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreUnhookNtdll();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreCheckDebug(uint pid);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreSetCriticalProcess(int enable);

        // ============ 抹除 ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearEventLogs();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDeletePrefetch();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearRegistryTraces();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDeleteUsnJournal(string drive);

        // ============ BYOVD 内核 RW ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreProbeProviders();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvLoad(StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvMapDriver(string driverPath, StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvUnload();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDsePatch(int disable, out ulong outAddress, StringBuilder outMessage, int outMessageLen);

        // ============ 自检 ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreSelfTest(StringBuilder outMessage, int outMessageLen);

        // ============ 进程环境检测 ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreIsElevated();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreIsHvciEnabled();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreIsVulnerableDriverBlocklistEnabled();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreIsTestSigningEnabled();

        [DllImport(DllName, CharSet = CharSet.Ansi, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetArch(uint pid, StringBuilder outArch, int outArchLen);

        // ============ 模块枚举 ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreListModules(uint pid);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreGetModule(int index, StringBuilder outName, int nameLen, StringBuilder outPath, int pathLen, StringBuilder outBase, int baseLen, StringBuilder outSize, int sizeLen);

        // ============ 地址解析 ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreResolveApi(string module, string procName, out ulong outAddr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreResolveLdrLoadDll(out ulong outAddr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreResolveLoadLibraryW(out ulong outAddr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreResolveThreadInitAnchor(out ulong outAddr);

        // ============ 隐藏 / 混淆（Cloak 全量） ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreHideWindow(uint pid);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreHideFile(string path);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreRandomizeTimestamp(string path);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreFlipToExecuteRead(uint pid, ulong addr, uint size);

        // ============ 抹除（Forensics 全量） ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDisableLastAccess();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearShellbags();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearSrum();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearAmcache();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreClearShimCache();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDelayedDelete(string path);

        // ============ 驱动高级操作（Driver 全量） ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverOpen(StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverClose();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverCleanupAll();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverProtectProcess(uint pid);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverUnprotectProcess(uint pid);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverHideDll(uint pid, ulong moduleBase);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverEarlyBirdSet(ulong ldrLoadDll, string targetExe, string dllPath);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverKnownDllPatch(ulong createThread, ulong loadLibraryW, string dllPath, uint pid);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverHookZwMapView(ulong targetPid, ulong hookAddr, ulong replacement, uint mode);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverCmCallbackHide(int enable);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreDriverEraseTraces();

        // ============ BYOVD 链（KernelRwChain 全量） ============
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvGetProviderCount();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvGetProvider(int index, StringBuilder outName, int nameLen, StringBuilder outStatus, int statusLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvGetProviderFull(int index, StringBuilder outName, int nameLen, StringBuilder outStatus, int statusLen, StringBuilder outDetail, int detailLen, StringBuilder outBlacklist, int blacklistLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvMapDriverEx(string driverPath, out ulong outBase, StringBuilder outMessage, int outMessageLen);

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreBydvGetCurrentName(StringBuilder outName, int nameLen);

        // ============ 虚拟化 / Hypervisor 检测（vT） ============
        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreHypervisorDetect(out int outIsVirtual, out int outScore, out int outVendorId, StringBuilder outVendorName, int vendorNameLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreHypervisorGetCheckCount();

        [DllImport(DllName, CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreHypervisorGetCheck(int index, StringBuilder outName, int nameLen, out int outDetected, StringBuilder outDetail, int detailLen);

        // ============ VT-x / Hypervisor（驱动层） ============
        [DllImport(DllName, CharSet = CharSet.Ansi, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtProbe(out ulong outVmxSupported, out ulong outVmxEnabled, out ulong outEptSupported, out ulong outHypervisorPresent, StringBuilder outVendor, int vendorLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtStart();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtStop();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtStatus(out ulong outRunning, out ulong outActiveCores, out ulong outTotalCores);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtHidePage(ulong guestPhysical);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtUnhidePage(ulong guestPhysical);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtCpuidIntercept(int enable, ulong leaf, ulong eax, ulong ebx, ulong ecx, ulong edx);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern int CoreVtCpuidInterceptEx(int enable, ulong leaf, ulong subleaf, int matchSubleaf, ulong eax, ulong ebx, ulong ecx, ulong edx);

        // ============ 便捷封装方法（返回结果对象，供 UI 直接调用） ============

        public sealed class OpResult
        {
            public bool Ok { get; set; }
            public string Message { get; set; } = "";
            public int Code { get; set; }
        }

        private static OpResult Make(int code, StringBuilder sb)
        {
            return new OpResult { Ok = code == 0, Code = code, Message = sb?.ToString() ?? "" };
        }

        public static OpResult Inject(uint pid, string dllPath, int methodId, bool randomize, bool unlinkPeb, bool eraseHeader)
        {
            var sb = new StringBuilder(1024);
            int code = CoreInject(pid, dllPath, methodId, randomize ? 1 : 0, unlinkPeb ? 1 : 0, eraseHeader ? 1 : 0, sb, sb.Capacity);
            return Make(code, sb);
        }

        /// <summary>回传最近一次注入成功的 PID + 模块基址（供 W→X 翻转 / 手动隐藏）。</summary>
        public static (uint pid, ulong moduleBase) GetLastInjectInfo()
        {
            CoreGetLastInjectInfo(out uint pid, out ulong baseAddr);
            return (pid, baseAddr);
        }

        public static OpResult UnloadDll(uint pid, string dllName)
        {
            var sb = new StringBuilder(1024);
            return Make(CoreUnloadDll(pid, dllName, sb, sb.Capacity), sb);
        }

        public static int MethodCount => CoreGetMethodCount();

        public static string GetMethodName(int index)
        {
            var sb = new StringBuilder(256);
            CoreGetMethodName(index, sb, sb.Capacity);
            return sb.ToString();
        }

        public static string GetMethodDesc(int index)
        {
            var sb = new StringBuilder(1024);
            CoreGetMethodDesc(index, sb, sb.Capacity);
            return sb.ToString();
        }

        public static bool GetMethodRequiresDriver(int index) => CoreGetMethodRequiresDriver(index) != 0;
        public static bool GetMethodWow64Only(int index) => CoreGetMethodWow64Only(index) != 0;

        public sealed class ProcInfo
        {
            public uint Pid;
            public string Name = "";
            public string Arch = "";
            public string Path = "";
        }

        public static System.Collections.Generic.List<ProcInfo> ListProcesses()
        {
            var list = new System.Collections.Generic.List<ProcInfo>();
            int count = CoreListProcesses();
            for (int i = 0; i < count; i++)
            {
                var name = new StringBuilder(256);
                var arch = new StringBuilder(32);
                var path = new StringBuilder(512);
                uint pid;
                if (CoreGetProcess(i, out pid, name, name.Capacity, arch, arch.Capacity, path, path.Capacity) == 0)
                {
                    list.Add(new ProcInfo { Pid = pid, Name = name.ToString(), Arch = arch.ToString(), Path = path.ToString() });
                }
            }
            return list;
        }

        public static OpResult DriverLoad(string driverPath)
        {
            var sb = new StringBuilder(1024);
            return Make(CoreDriverLoad(driverPath, sb, sb.Capacity), sb);
        }

        public static OpResult DriverUnload()
        {
            var sb = new StringBuilder(1024);
            return Make(CoreDriverUnload(sb, sb.Capacity), sb);
        }

        public static bool DriverIsLoaded => CoreDriverIsLoaded() != 0;

        public static bool UnlinkPeb(uint pid, ulong moduleBase) => CoreUnlinkPeb(pid, moduleBase) == 0;
        public static bool ErasePeHeader(uint pid, ulong moduleBase) => CoreErasePeHeader(pid, moduleBase) == 0;
        public static bool PatchAmsi() => CorePatchAmsi() == 0;
        public static bool PatchEtw() => CorePatchEtw() == 0;
        public static bool PatchTelemetryAll() => CorePatchTelemetryAll() == 0;
        public static bool UnhookNtdll() => CoreUnhookNtdll() == 0;
        public static bool CheckDebug(uint pid) => CoreCheckDebug(pid) != 0;
        public static bool SetCriticalProcess(bool enable) => CoreSetCriticalProcess(enable ? 1 : 0) == 0;

        public static int ClearEventLogs() => CoreClearEventLogs();
        public static int DeletePrefetch() => CoreDeletePrefetch();
        public static bool ClearRegistryTraces() => CoreClearRegistryTraces() == 0;
        public static bool DeleteUsnJournal(string drive) => CoreDeleteUsnJournal(drive) == 0;

        public static int ProbeProviders() => CoreProbeProviders();

        public static OpResult BydvLoad()
        {
            var sb = new StringBuilder(4096);
            return Make(CoreBydvLoad(sb, sb.Capacity), sb);
        }

        public static OpResult BydvMapDriver(string driverPath)
        {
            var sb = new StringBuilder(4096);
            return Make(CoreBydvMapDriver(driverPath, sb, sb.Capacity), sb);
        }

        public static void BydvUnload() => CoreBydvUnload();

        // ============ DSE 补丁（PatchGuard 窗口控制） ============

        // disable=false：禁用 DSE（写 g_CiOptions=0）；disable=true：恢复默认（写 6）。
        // gCiOptions 回传定位到的内核地址（供日志）。
        public static OpResult DsePatch(bool disable, out ulong gCiOptions)
        {
            var sb = new StringBuilder(512);
            ulong addr = 0;
            var r = Make(CoreDsePatch(disable ? 1 : 0, out addr, sb, sb.Capacity), sb);
            gCiOptions = addr;
            return r;
        }

        // 原子加载：禁用 DSE → SCM 加载驱动 → 恢复 DSE（把 g_CiOptions 被修改的窗口压到最小）。
        public static OpResult DseLoadDriverAtomic(string driverPath)
        {
            ulong addr;
            var off = DsePatch(false, out addr);
            if (!off.Ok) return off;

            OpResult load;
            OpResult restore = null;
            try
            {
                load = DriverLoad(driverPath);   // sc create + sc start
            }
            finally
            {
                restore = DsePatch(true, out addr);   // 无论成败都恢复
            }

            // 若恢复 DSE 失败，追加告警（残留 DSE=0 会增加 PatchGuard 风险）
            if (!restore.Ok)
                load.Message = load.Message + "\n[警告] DSE 恢复失败：" + restore.Message;
            return load;
        }

        public static OpResult SelfTest()
        {
            var sb = new StringBuilder(1024);
            return Make(CoreSelfTest(sb, sb.Capacity), sb);
        }

        // ============ 补充便捷封装（迁移：UI 只调这里） ============

        public static bool IsElevated() => CoreIsElevated() != 0;
        public static bool IsHvciEnabled() => CoreIsHvciEnabled() != 0;
        public static bool IsVulnerableDriverBlocklistEnabled() => CoreIsVulnerableDriverBlocklistEnabled() != 0;
        public static bool IsTestSigningEnabled() => CoreIsTestSigningEnabled() != 0;

        public static string GetArch(uint pid)
        {
            var sb = new StringBuilder(32);
            CoreGetArch(pid, sb, sb.Capacity);
            return sb.ToString();
        }

        public sealed class ModuleInfo
        {
            public string Name = "";
            public string Path = "";
            public string BaseAddr = "";
            public string Size = "";
        }

        public static System.Collections.Generic.List<ModuleInfo> ListModules(uint pid)
        {
            var list = new System.Collections.Generic.List<ModuleInfo>();
            int count = CoreListModules(pid);
            for (int i = 0; i < count; i++)
            {
                var name = new StringBuilder(256);
                var path = new StringBuilder(512);
                var baseAddr = new StringBuilder(32);
                var size = new StringBuilder(32);
                if (CoreGetModule(i, name, name.Capacity, path, path.Capacity, baseAddr, baseAddr.Capacity, size, size.Capacity) == 0)
                {
                    list.Add(new ModuleInfo { Name = name.ToString(), Path = path.ToString(), BaseAddr = baseAddr.ToString(), Size = size.ToString() });
                }
            }
            return list;
        }

        public static ulong ResolveApi(string module, string procName)
        {
            CoreResolveApi(module, procName, out ulong addr);
            return addr;
        }

        public static ulong ResolveLdrLoadDll()
        {
            CoreResolveLdrLoadDll(out ulong addr);
            return addr;
        }

        public static ulong ResolveLoadLibraryW()
        {
            CoreResolveLoadLibraryW(out ulong addr);
            return addr;
        }

        public static ulong ResolveThreadInitAnchor()
        {
            CoreResolveThreadInitAnchor(out ulong addr);
            return addr;
        }

        public static bool HideWindow(uint pid) => CoreHideWindow(pid) == 0;
        public static bool HideFile(string path) => CoreHideFile(path) == 0;
        public static bool RandomizeTimestamp(string path) => CoreRandomizeTimestamp(path) == 0;
        public static bool FlipToExecuteRead(uint pid, ulong addr, uint size) => CoreFlipToExecuteRead(pid, addr, size) == 0;

        public static bool DisableLastAccess() => CoreDisableLastAccess() == 0;
        public static bool ClearShellbags() => CoreClearShellbags() == 0;
        public static bool ClearSrum() => CoreClearSrum() == 0;
        public static bool ClearAmcache() => CoreClearAmcache() == 0;
        public static bool ClearShimCache() => CoreClearShimCache() == 0;
        public static bool DelayedDelete(string path) => CoreDelayedDelete(path) == 0;

        public static OpResult DriverOpen()
        {
            var sb = new StringBuilder(1024);
            return Make(CoreDriverOpen(sb, sb.Capacity), sb);
        }

        public static void DriverClose() => CoreDriverClose();
        public static bool DriverCleanupAll() => CoreDriverCleanupAll() == 0;
        public static bool DriverProtectProcess(uint pid) => CoreDriverProtectProcess(pid) == 0;
        public static bool DriverUnprotectProcess(uint pid) => CoreDriverUnprotectProcess(pid) == 0;
        public static bool DriverHideDll(uint pid, ulong moduleBase) => CoreDriverHideDll(pid, moduleBase) == 0;
        public static bool DriverEarlyBirdSet(ulong ldrLoadDll, string targetExe, string dllPath) => CoreDriverEarlyBirdSet(ldrLoadDll, targetExe, dllPath) == 0;
        public static bool DriverKnownDllPatch(ulong createThread, ulong loadLibraryW, string dllPath, uint pid) => CoreDriverKnownDllPatch(createThread, loadLibraryW, dllPath, pid) == 0;
        public static bool DriverHookZwMapView(ulong targetPid, ulong hookAddr, ulong replacement, uint mode) => CoreDriverHookZwMapView(targetPid, hookAddr, replacement, mode) == 0;
        public static bool DriverCmCallbackHide(bool enable) => CoreDriverCmCallbackHide(enable ? 1 : 0) == 0;
        public static bool DriverEraseTraces() => CoreDriverEraseTraces() == 0;

        public sealed class ProviderInfo
        {
            // WPF Binding 只会读取 CLR 属性，不会绑定 public field；使用属性以确保 provider 列表实际显示。
            public string Name { get; set; } = "";
            public string Status { get; set; } = "";
            public string Detail { get; set; } = "";
            public string Blacklist { get; set; } = "";
        }

        public static System.Collections.Generic.List<ProviderInfo> GetProviders()
        {
            var list = new System.Collections.Generic.List<ProviderInfo>();
            int count = CoreBydvGetProviderCount();
            for (int i = 0; i < count; i++)
            {
                var name = new StringBuilder(128);
                var status = new StringBuilder(128);
                var detail = new StringBuilder(512);
                var blacklist = new StringBuilder(128);
                if (CoreBydvGetProviderFull(i, name, name.Capacity, status, status.Capacity, detail, detail.Capacity, blacklist, blacklist.Capacity) == 0)
                {
                    list.Add(new ProviderInfo
                    {
                        Name = name.ToString(),
                        Status = status.ToString(),
                        Detail = detail.ToString(),
                        Blacklist = blacklist.ToString(),
                    });
                }
            }
            return list;
        }

        public static OpResult BydvMapDriverEx(string driverPath, out ulong baseAddr)
        {
            var sb = new StringBuilder(4096);
            var r = Make(CoreBydvMapDriverEx(driverPath, out baseAddr, sb, sb.Capacity), sb);
            return r;
        }

        public static string BydvGetCurrentName()
        {
            var sb = new StringBuilder(128);
            CoreBydvGetCurrentName(sb, sb.Capacity);
            return sb.ToString();
        }

        // ============ 虚拟化检测便捷封装 ============

        public sealed class HypervisorCheck
        {
            public string Name = "";
            public bool Detected = false;
            public string Detail = "";
        }

        public sealed class HypervisorReport
        {
            public bool IsVirtual = false;
            public int Score = 0;
            public int VendorId = 0;
            public string VendorName = "";
            public System.Collections.Generic.List<HypervisorCheck> Checks = new System.Collections.Generic.List<HypervisorCheck>();
        }

        public static HypervisorReport HypervisorDetect()
        {
            var report = new HypervisorReport();
            var name = new StringBuilder(128);
            CoreHypervisorDetect(out int isVirtual, out int score, out int vendorId, name, name.Capacity);
            report.IsVirtual = isVirtual != 0;
            report.Score = score;
            report.VendorId = vendorId;
            report.VendorName = name.ToString();

            int count = CoreHypervisorGetCheckCount();
            for (int i = 0; i < count; i++)
            {
                var n = new StringBuilder(256);
                var d = new StringBuilder(512);
                if (CoreHypervisorGetCheck(i, n, n.Capacity, out int detected, d, d.Capacity) == 0)
                {
                    report.Checks.Add(new HypervisorCheck
                    {
                        Name = n.ToString(),
                        Detected = detected != 0,
                        Detail = d.ToString(),
                    });
                }
            }
            return report;
        }

        // ============ VT-x / Hypervisor 便捷封装 ============

        public sealed class VtProbeInfo
        {
            public bool VmxSupported = false;
            public bool VmxEnabled = false;
            public bool EptSupported = false;
            public bool HypervisorPresent = false;
            public string Vendor = "";
        }

        public static VtProbeInfo VtProbe()
        {
            var info = new VtProbeInfo();
            var vendor = new StringBuilder(16);
            if (CoreVtProbe(out ulong vmxSupported, out ulong vmxEnabled, out ulong eptSupported, out ulong hvPresent, vendor, vendor.Capacity) == 0)
            {
                info.VmxSupported = vmxSupported != 0;
                info.VmxEnabled = vmxEnabled != 0;
                info.EptSupported = eptSupported != 0;
                info.HypervisorPresent = hvPresent != 0;
                info.Vendor = vendor.ToString();
            }
            return info;
        }

        public static bool VtStart() => CoreVtStart() == 0;
        public static bool VtStop() => CoreVtStop() == 0;

        public static (bool running, ulong activeCores, ulong totalCores) VtStatus()
        {
            CoreVtStatus(out ulong running, out ulong active, out ulong total);
            return (running != 0, active, total);
        }

        public static bool VtHidePage(ulong guestPhysical) => CoreVtHidePage(guestPhysical) == 0;
        public static bool VtUnhidePage(ulong guestPhysical) => CoreVtUnhidePage(guestPhysical) == 0;
        public static bool VtCpuidIntercept(bool enable, ulong leaf, ulong eax, ulong ebx, ulong ecx, ulong edx) => CoreVtCpuidIntercept(enable ? 1 : 0, leaf, eax, ebx, ecx, edx) == 0;
        public static bool VtCpuidInterceptEx(bool enable, ulong leaf, ulong subleaf, bool matchSubleaf, ulong eax, ulong ebx, ulong ecx, ulong edx) => CoreVtCpuidInterceptEx(enable ? 1 : 0, leaf, subleaf, matchSubleaf ? 1 : 0, eax, ebx, ecx, edx) == 0;
    }
}
