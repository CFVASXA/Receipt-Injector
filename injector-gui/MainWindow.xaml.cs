using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Interop;
using Microsoft.Win32;
using System.Windows.Threading;
using System.Runtime.InteropServices;

namespace Receipt
{
    public class DllItem
    {
        public string Path { get; set; }
        public string Name => Path == null ? "" : System.IO.Path.GetFileName(Path);
        public string ArchLabel => PeReader.CheckArchitecture(Path) == "x64" ? "x64" : (PeReader.CheckArchitecture(Path) == "x86" ? "x86" : "未知");
    }

    /// <summary>注入方法分组视图模型，供下拉框展示（数据源 = ReceiptCore.dll，单一来源永不错位）。</summary>
    public class InjectMethodVm
    {
        public int Index { get; set; }
        public string Name { get; set; } = "";
        public string Description { get; set; } = "";
        public bool RequiresDriver { get; set; }
        public bool Wow64Only { get; set; }
        public string GroupLabel => RequiresDriver ? "驱动方法" : (Wow64Only ? "Wow64 专用" : "用户态方法");

        /// <summary>驱动方法在驱动未加载时禁用；用户态方法始终可用。</summary>
        public bool IsEnabled { get; set; } = true;

        public override string ToString() => Name;
    }

    public partial class MainWindow : Window
    {
        private ObservableCollection<ProcessInfo> allProcesses = new ObservableCollection<ProcessInfo>();
        private ObservableCollection<DllItem> dllItems = new ObservableCollection<DllItem>();
        private ProcessInfo selectedProcess;
        private DispatcherTimer watchdogTimer;
        private bool _cmHideEnabled = false;
        private bool _isInjecting = false;      // 注入进行中标志，防止重入
        private bool _elevated = false;          // 管理员权限标志
        private int _lastInjectPid = 0;          // 最近一次注入成功的 PID
        private ulong _lastInjectBase = 0;       // 最近一次注入成功的模块基址
        private bool _blocklistEnabled = false;  // 易受攻击驱动阻止列表是否启用
        private bool _hvciEnabled = false;       // 内存完整性（HVCI）是否启用
        private List<InjectMethodVm> _methodVms; // 注入方法视图模型列表（用于驱动方法禁用态）

        [DllImport("user32.dll")]
        private static extern bool GetCursorPos(out POINT lpPoint);
        [DllImport("user32.dll")]
        private static extern bool ReleaseCapture();
        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT { public int X; public int Y; }

        private const int WM_NCLBUTTONDOWN = 0x00A1;
        private const int HTCAPTION = 0x0002;

        public MainWindow()
        {
            InitializeComponent();

            // 显式设置初始页面可见性（不依赖 XAML 默认 Visibility 的巧合）。
            // InitializeComponent 期间 NavProcess.IsChecked=True 会触发 Nav_Changed，
            // 但那时内容区页面可能尚未创建（null 提前返回），故这里补一次显式调用。
            Nav_Changed(null, null);

            // 初始化全局日志系统（双通道：内存环形缓冲 + 文件持久化）。
            // 文件位于 %LOCALAPPDATA%\Receipt\logs\，首行含环境快照，便于离线排查。
            Logger.Init();
            Logger.OnEntry += OnLogEntry;

            ProcessList.ItemsSource = allProcesses;
            DllList.ItemsSource = dllItems;

            // 注入方法下拉框：数据源 = ReceiptCore.dll（单一来源，39 种方法，顺序与核心一致）
            _methodVms = new List<InjectMethodVm>();
            int count = ReceiptCore.MethodCount;
            for (int i = 0; i < count; i++)
            {
                _methodVms.Add(new InjectMethodVm
                {
                    Index = i,
                    Name = ReceiptCore.GetMethodName(i),
                    Description = ReceiptCore.GetMethodDesc(i),
                    RequiresDriver = ReceiptCore.GetMethodRequiresDriver(i),
                    Wow64Only = ReceiptCore.GetMethodWow64Only(i),
                });
            }
            MethodBox.ItemsSource = _methodVms;
            MethodBox.SelectedIndex = 0;
            UpdateMethodDesc();

            watchdogTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            watchdogTimer.Tick += Watchdog_Tick;
            _elevated = ReceiptCore.IsElevated();
            if (!_elevated)
                AddLog("警告：当前非管理员权限，进程注入 / 驱动加载 / 痕迹抹除可能失败，建议以管理员身份重新运行",
                       Color.FromRgb(0xE0, 0x5C, 0x6E));

            // 检测易受攻击驱动阻止列表 / HVCI，用于驱动加载失败的恢复指引
            _hvciEnabled = ReceiptCore.IsHvciEnabled();
            _blocklistEnabled = ReceiptCore.IsVulnerableDriverBlocklistEnabled();
            if (_hvciEnabled)
                AddLog("检测到「内存完整性（HVCI）」已开启，将拦截未签名/漏洞驱动映射，建议在虚拟机内测试",
                       Color.FromRgb(0xE8, 0xB5, 0x4C));
            else if (_blocklistEnabled)
                AddLog("检测到「Microsoft 易受攻击驱动阻止列表」已启用，会拦截 BYOVD 漏洞驱动",
                       Color.FromRgb(0xE8, 0xB5, 0x4C));

            // 关键：进程退出前必须清理驱动残留资源。反射式（BYOVD 手动映射）驱动的
            // 卸载不会触发 DriverUnload，若直接退出进程，Ob 回调/LoadImage 回调/inline hook
            // 全部残留且函数指针指向已释放的旧映像内存，第 2 次加载即触发悬空回调 → 蓝屏。
            this.Closing += (s, ev) =>
            {
                if (ReceiptCore.DriverIsLoaded)
                {
                    Logger.Info("进程退出：开始清理驱动残留资源（防第 2 次加载蓝屏）");
                    try { bool ok = ReceiptCore.DriverCleanupAll(); Logger.Info($"  CleanupAll（注销回调/hook）→ {(ok ? "成功" : "失败")}"); } catch (Exception ex) { Logger.Error("  CleanupAll 异常", ex); }
                    try { ReceiptCore.DriverClose(); Logger.Info("  CloseDevice → 完成"); } catch (Exception ex) { Logger.Error("  CloseDevice 异常", ex); }
                    try { var r = ReceiptCore.DriverUnload(); Logger.Info($"  Unload（停服务+删文件）→ {(r.Ok ? "成功" : "失败")}"); } catch (Exception ex) { Logger.Error("  Unload 异常", ex); }
                }
                Logger.Info("进程退出清理完成");
            };

            LoadProcesses();
            ProbeProviders();
            RefreshDriverState();
            AddLog("Receipt 已启动 · XEI-Studio", Color.FromRgb(0x93, 0xA5, 0xBA));
        }

        // ============ 进程列表 ============
        private void LoadProcesses()
        {
            allProcesses.Clear();
            foreach (var p in ReceiptCore.ListProcesses())
            {
                // PID 0（System Idle Process）和 PID 4（System）不是可安全注入的普通目标，
                // 不放进候选列表，避免误选导致系统不稳定。
                if (p.Pid <= 4)
                    continue;

                allProcesses.Add(new ProcessInfo
                {
                    Pid = (int)p.Pid,
                    Name = p.Name,
                    Arch = p.Arch,
                    Path = p.Path,
                });
            }
            ProcCountText.Text = $"{allProcesses.Count} 个进程";
            AddLog($"已加载 {allProcesses.Count} 个进程", Color.FromRgb(0x6B, 0x7F, 0x96));
            LoadIconsAsync();
        }

        // 更新底部状态栏
        private void SetStatus(string text, Color color)
        {
            StatusText.Text = text;
            StatusDot.Fill = new SolidColorBrush(color);
        }

        // 后台异步提取进程图标（不卡 UI）
        private void LoadIconsAsync()
        {
            foreach (var p in allProcesses)
            {
                if (string.IsNullOrEmpty(p.Path)) continue;
                var proc = p;
                System.Threading.ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        var icon = IconHelper.ExtractIcon(proc.Path);
                        if (icon != null)
                            Dispatcher.Invoke(() => proc.Icon = icon);
                    }
                    catch { }
                });
            }
        }

        private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            string kw = SearchBox.Text.Trim().ToLower();
            ProcessList.ItemsSource = string.IsNullOrEmpty(kw)
                ? allProcesses
                : new ObservableCollection<ProcessInfo>(allProcesses.Where(p =>
                    p.Name.ToLower().Contains(kw) || p.Pid.ToString().Contains(kw)));
        }

        private void Refresh_Click(object sender, RoutedEventArgs e)
        {
            LoadProcesses();
            SearchBox_TextChanged(null, null);
        }

        private void ProcessList_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            selectedProcess = ProcessList.SelectedItem as ProcessInfo;
            if (selectedProcess != null)
            {
                AddLog($"已选择 {selectedProcess.Name} (PID {selectedProcess.Pid}, {selectedProcess.Arch})", Color.FromRgb(0x6B, 0x7F, 0x96));
                // 更新当前选中进程架构提示
                SelectedProcInfo.Text = $"目标：{selectedProcess.Name} · PID {selectedProcess.Pid} · {selectedProcess.Arch}";
            }
            else
            {
                SelectedProcInfo.Text = "未选择目标进程";
            }
        }

        // ============ DLL 列表 ============
        private void MethodBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            UpdateMethodDesc();
        }

        /// <summary>更新注入方式说明文本</summary>
        private void UpdateMethodDesc()
        {
            if (MethodDesc == null) return;
            var vm = MethodBox.SelectedItem as InjectMethodVm;
            if (vm == null) { MethodDesc.Text = ""; return; }
            string suffix = "";
            if (vm.RequiresDriver) suffix = "（需先加载驱动）";
            else if (vm.Wow64Only) suffix = "（仅对 32 位 Wow64 进程有效）";
            MethodDesc.Text = vm.Description + suffix;
        }

        private void AddDll_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Filter = "DLL 文件 (*.dll)|*.dll|驱动文件 (*.sys)|*.sys|所有文件 (*.*)|*.*", Title = "添加 DLL", Multiselect = true };
            if (dlg.ShowDialog() == true)
            {
                foreach (var f in dlg.FileNames)
                {
                    if (!dllItems.Any(d => d.Path == f))
                    {
                        dllItems.Add(new DllItem { Path = f });
                        AddLog($"已添加：{f}", Color.FromRgb(0x6B, 0x7F, 0x96));
                    }
                }
            }
        }

        private void RemoveDll_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is DllItem item)
            {
                dllItems.Remove(item);
                AddLog($"已移除：{item.Name}", Color.FromRgb(0x6B, 0x7F, 0x96));
            }
        }

        // ============ 注入 / 卸载（异步，不阻塞 UI） ============
        // 注入后自动隐藏总开关：勾选后联动 PEB 摘链 + PE 头抹除
        private void AutoHide_Changed(object sender, RoutedEventArgs e)
        {
            if (OptAutoHide == null || OptUnlink == null || OptErase == null) return;
            bool on = OptAutoHide.IsChecked == true;
            if (on)
            {
                OptUnlink.IsChecked = true;
                OptErase.IsChecked = true;
                AddLog("已启用「注入后自动隐藏 DLL」：注入成功后自动 PEB 摘链 + PE 头抹除 + W→X 翻转", Color.FromRgb(0x4A, 0x6F, 0xA5));
            }
        }

        private void Inject_Click(object sender, RoutedEventArgs e)
        {
            if (_isInjecting) { AddLog("注入进行中，请稍候", Color.FromRgb(0xE8, 0xB5, 0x4C)); return; }
            if (dllItems.Count == 0) { AddLog("请先添加 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (selectedProcess == null) { AddLog("请先选择目标进程", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            var vm = MethodBox.SelectedItem as InjectMethodVm;
            if (vm == null) { AddLog("请选择注入方式", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            // 前置校验：驱动方法需驱动已加载
            if (vm.RequiresDriver && !ReceiptCore.DriverIsLoaded)
            {
                AddLog($"「{vm.Name}」需要先加载驱动（驱动设置页 → 无签名映射驱动）", Color.FromRgb(0xE0, 0x5C, 0x6E));
                return;
            }

            bool randomize = OptRandomize.IsChecked == true;
            bool unlink = OptUnlink.IsChecked == true;
            bool erase = OptErase.IsChecked == true;

            // 快照参数，供后台线程使用
            int pid = selectedProcess.Pid;
            string procArch = ReceiptCore.GetArch((uint)pid);
            var targetList = dllItems.ToList();
            int methodId = vm.Index;

            AddLog($"开始批量注入 {targetList.Count} 个 DLL → {selectedProcess.Name} (PID {pid}, {procArch})，方式：{vm.Name}",
                   Color.FromRgb(0x6B, 0x7F, 0x96));

            _isInjecting = true;
            InjectBtn.IsEnabled = false;
            SetStatus("注入中...", Color.FromRgb(0xE8, 0xB5, 0x4C));

            // 后台线程执行注入，避免 UI 卡死（APC/镂空等方法内含 Sleep）
            System.Threading.Tasks.Task.Run(() =>
            {
                int okCount = 0;
                bool autoHide = OptAutoHide.IsChecked == true;
                foreach (var dll in targetList)
                {
                    // 通过 ReceiptCore.dll 执行注入（核心逻辑在 C++ DLL，可加壳）
                    var r = ReceiptCore.Inject((uint)pid, dll.Path, methodId, randomize, unlink, erase);
                    if (r.Ok)
                    {
                        okCount++;
                        // 记录最近一次注入的模块基址（供 W→X 翻转 / 手动隐藏复用）
                        var (lastPid, lastBase) = ReceiptCore.GetLastInjectInfo();
                        if (lastBase != 0)
                        {
                            _lastInjectPid = (int)lastPid;
                            _lastInjectBase = lastBase;
                        }
                        // 自动隐藏：注入成功后补 W→X 权限翻转（PEB 摘链 + PE 抹除已由核心层完成）
                        if (autoHide && _lastInjectBase != 0)
                        {
                            bool flipped = ReceiptCore.FlipToExecuteRead((uint)pid, _lastInjectBase, 0x1000);
                            if (flipped)
                                Dispatcher.Invoke(() => AddLog($"[自动隐藏] {dll.Name} 已 PEB 摘链 + PE 抹除 + W→X 翻转（0x{_lastInjectBase:X}）", Color.FromRgb(0x34, 0xB5, 0x7C)));
                        }
                    }
                    Dispatcher.Invoke(() => AddLog(r.Message, r.Ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E)));
                }

                Dispatcher.Invoke(() =>
                {
                    InjectBtn.IsEnabled = true;
                    _isInjecting = false;
                    AddLog($"批量注入完成：{okCount}/{targetList.Count} 成功", Color.FromRgb(0x4A, 0x6F, 0xA5));
                    SetStatus(okCount == targetList.Count ? "注入完成" : $"部分成功 {okCount}/{targetList.Count}",
                        okCount == targetList.Count ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE8, 0xB5, 0x4C));
                });
            });
        }

        private void Unload_Click(object sender, RoutedEventArgs e)
        {
            if (dllItems.Count == 0) { AddLog("请先添加 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (selectedProcess == null) { AddLog("请先选择目标进程", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            int pid = selectedProcess.Pid;
            var targetList = dllItems.ToList();

            System.Threading.Tasks.Task.Run(() =>
            {
                foreach (var dll in targetList)
                {
                    var r = ReceiptCore.UnloadDll((uint)pid, dll.Name);
                    Dispatcher.Invoke(() => AddLog(r.Message, r.Ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E)));
                }
            });
        }

        // ============ Watchdog ============
        private void Watchdog_Changed(object sender, RoutedEventArgs e)
        {
            bool enable = OptWatchdog.IsChecked == true;
            string proc = WatchdogProc.Text.Trim();
            if (enable && (string.IsNullOrEmpty(proc) || dllItems.Count == 0))
            {
                AddLog("启用 Watchdog 需要填写进程名并添加 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E));
                OptWatchdog.IsChecked = false;
                return;
            }
            AddLog(enable ? $"Watchdog 已启用，监控 {proc}" : "Watchdog 已停止", Color.FromRgb(0x6B, 0x7F, 0x96));
        }

        private void Watchdog_Tick(object sender, EventArgs e)
        {
            if (OptWatchdog.IsChecked != true) return;
            string proc = WatchdogProc.Text.Trim();
            if (string.IsNullOrEmpty(proc) || dllItems.Count == 0) return;

            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    if (p.ProcessName.Equals(proc, StringComparison.OrdinalIgnoreCase))
                    {
                        OptWatchdog.IsChecked = false;
                        var vm = MethodBox.SelectedItem as InjectMethodVm;
                        if (vm == null) return;
                        int methodId = vm.Index;
                        bool randomize = OptRandomize.IsChecked == true;
                        bool unlink = OptUnlink.IsChecked == true;
                        bool erase = OptErase.IsChecked == true;
                        int pid = p.Id;

                        System.Threading.Tasks.Task.Run(() =>
                        {
                            foreach (var dll in dllItems.ToList())
                            {
                                var r = ReceiptCore.Inject((uint)pid, dll.Path, methodId, randomize, unlink, erase);
                                Dispatcher.Invoke(() => AddLog($"[Watchdog] {r.Message}", r.Ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E)));
                            }
                        });
                        break;
                    }
                }
            }
            catch { }
        }

        // ============ 日志 ============
        /// <summary>
        /// 统一日志入口（保留原签名，兼容全部现有调用点）。
        /// 按颜色推断级别后写入全局 Logger（内存环形缓冲 + 文件持久化），
        /// 再由 OnLogEntry 统一刷新 UI 面板——单一数据源，避免 UI 与文件日志不一致。
        /// </summary>
        private void AddLog(string text, Color color)
        {
            LogLevel level = ClassifyLevel(color);
            Logger.Write(level, text);
        }

        /// <summary>由 UI 颜色推断日志级别（供文件分级记录）。</summary>
        private static LogLevel ClassifyLevel(Color color)
        {
            byte r = color.R, g = color.G, b = color.B;
            if (r >= 0xC0 && g < 0x90 && b < 0x90) return LogLevel.Error;   // 红 → 错误
            if (r >= 0xC0 && g >= 0x90 && b < 0x90) return LogLevel.Warn;    // 橙 → 警告
            if (g >= 0x90 && r < 0x90) return LogLevel.Info;                 // 绿 → 成功/信息
            if (b >= 0x90 && r < 0x90) return LogLevel.Debug;                // 蓝 → 调试/链路详情
            return LogLevel.Info;
        }

        /// <summary>Logger 新条目回调：把日志渲染到 UI 面板（保持原有时间戳+颜色风格）。</summary>
        private void OnLogEntry(LogEntry entry)
        {
            // 回调可能来自后台线程，必须切回 UI 线程更新控件
            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.BeginInvoke(new Action(() => OnLogEntry(entry)));
                return;
            }

            Color color = entry.Level switch
            {
                LogLevel.Error => Color.FromRgb(0xE0, 0x5C, 0x6E),
                LogLevel.Fatal => Color.FromRgb(0xC0, 0x39, 0x2B),
                LogLevel.Warn => Color.FromRgb(0xE8, 0xB5, 0x4C),
                LogLevel.Debug => Color.FromRgb(0x4A, 0x6F, 0xA5),
                _ => Color.FromRgb(0x93, 0xA5, 0xBA),
            };

            var tb = new TextBlock
            {
                Text = entry.ToDisplayText(),
                Foreground = new SolidColorBrush(color),
                Margin = new Thickness(0, 2, 0, 2),
                TextWrapping = TextWrapping.Wrap,
            };
            LogList.Items.Add(tb);
            LogList.ScrollIntoView(tb);

            // 限制 UI 面板条数，避免内存无限增长（文件日志不受此限制）
            while (LogList.Items.Count > 1000)
                LogList.Items.RemoveAt(0);
        }

        /// <summary>打开日志目录（资源管理器定位到日志文件）。</summary>
        private void OpenLogDir_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (!string.IsNullOrEmpty(Logger.LogFilePath))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{Logger.LogFilePath}\"") { UseShellExecute = true });
                }
                else
                {
                    AddLog("日志系统未初始化（目录不可写）", Color.FromRgb(0xE8, 0xB5, 0x4C));
                }
            }
            catch (Exception ex)
            {
                AddLog("打开日志目录失败：" + ex.Message, Color.FromRgb(0xE0, 0x5C, 0x6E));
            }
        }

        // ============ 侧边栏导航 ============
        private void Nav_Changed(object sender, RoutedEventArgs e)
        {
            if (ProcessPage == null || DriverPage == null || VirtualPage == null || HidePage == null || ErasePage == null || ModulesPage == null) return;
            ProcessPage.Visibility = NavProcess.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            DriverPage.Visibility = NavDriver.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            VirtualPage.Visibility = NavVirtual.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            HidePage.Visibility = NavHide.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            ErasePage.Visibility = NavErase.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            ModulesPage.Visibility = NavModules.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        }

        // ============ DLL 查看器 ============
        private void ViewModules_Click(object sender, RoutedEventArgs e)
        {
            if (!int.TryParse(ModulePidBox.Text.Trim(), out int pid))
            {
                if (selectedProcess != null) pid = selectedProcess.Pid;
                else { AddLog("请输入有效的进程 PID", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            }

            var mods = ReceiptCore.ListModules((uint)pid);
            ModuleList.ItemsSource = mods;
            AddLog($"进程 {pid} 加载了 {mods.Count} 个模块", Color.FromRgb(0x4A, 0x6F, 0xA5));
        }

        // ============ 隐藏混淆 ============
        private void HideWindow_Click(object sender, RoutedEventArgs e)
        {
            if (selectedProcess == null) { AddLog("请先在进程页选择目标进程", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            bool ok = ReceiptCore.HideWindow((uint)selectedProcess.Pid);
            AddLog(ok ? $"已隐藏窗口：{selectedProcess.Name}" : $"窗口隐藏失败：{selectedProcess.Name}", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void HideFile_Click(object sender, RoutedEventArgs e)
        {
            if (dllItems.Count == 0) { AddLog("请先添加 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            foreach (var dll in dllItems)
            {
                bool ok = ReceiptCore.HideFile(dll.Path);
                AddLog(ok ? $"已隐藏文件：{dll.Name}" : $"文件隐藏失败：{dll.Name}", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
            }
        }

        private void RandomTimestamp_Click(object sender, RoutedEventArgs e)
        {
            if (dllItems.Count == 0) { AddLog("请先添加 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            foreach (var dll in dllItems)
            {
                bool ok = ReceiptCore.RandomizeTimestamp(dll.Path);
                AddLog(ok ? $"时间戳已抹除：{dll.Name}" : $"时间戳抹除失败：{dll.Name}", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
            }
        }

        private void CheckDebug_Click(object sender, RoutedEventArgs e)
        {
            int pid = selectedProcess != null ? selectedProcess.Pid : System.Diagnostics.Process.GetCurrentProcess().Id;
            bool dbg = ReceiptCore.CheckDebug((uint)pid);
            AddLog(dbg ? $"检测到调试器（PID {pid}）" : $"未检测到调试器（PID {pid}）", dbg ? Color.FromRgb(0xE0, 0x5C, 0x6E) : Color.FromRgb(0x34, 0xB5, 0x7C));
        }

        // ============ 虚拟化 / Hypervisor 检测（vT） ============
        private void HypervisorDetect_Click(object sender, RoutedEventArgs e)
        {
            // 检测含 WMI 查询，可能耗时数百毫秒，放后台线程避免 UI 卡顿
            System.Threading.Tasks.Task.Run(() =>
            {
                var report = ReceiptCore.HypervisorDetect();
                Dispatcher.Invoke(() =>
                {
                    HypervisorPanel.Visibility = Visibility.Visible;
                    if (report.IsVirtual)
                    {
                        HypervisorResult.Text = $"⚠ 检测到虚拟化环境：{report.VendorName}（评分 {report.Score}）";
                        HypervisorResult.Foreground = new SolidColorBrush(Color.FromRgb(0xE8, 0xB5, 0x4C));
                        AddLog($"虚拟化检测：命中 {report.VendorName}（评分 {report.Score}）", Color.FromRgb(0xE8, 0xB5, 0x4C));
                    }
                    else
                    {
                        HypervisorResult.Text = "✓ 未检测到虚拟化环境（物理机）";
                        HypervisorResult.Foreground = new SolidColorBrush(Color.FromRgb(0x34, 0xB5, 0x7C));
                        AddLog($"虚拟化检测：物理机（评分 {report.Score}）", Color.FromRgb(0x34, 0xB5, 0x7C));
                    }

                    // 逐维度详情
                    var sb = new System.Text.StringBuilder();
                    foreach (var c in report.Checks)
                    {
                        sb.AppendLine((c.Detected ? "● " : "○ ") + c.Name + "：" + c.Detail);
                        AddLog($"[vT] {c.Name} → {(c.Detected ? "命中" : "未命中")}（{c.Detail}）",
                               c.Detected ? Color.FromRgb(0xE8, 0xB5, 0x4C) : Color.FromRgb(0x6B, 0x7F, 0x96));
                    }
                    HypervisorDetail.Text = sb.ToString();
                });
            });
        }

        // ============ 混淆 / 遥测静默 ============
        private void PatchAmsi_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.PatchAmsi();
            AddLog(ok ? "AMSI 已 Patch（AmsiScanBuffer → CLEAN）" : "AMSI Patch 失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void PatchEtw_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.PatchEtw();
            AddLog(ok ? "ETW 已 Patch（EtwEventWrite → ret）" : "ETW Patch 失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void PatchTelemetryAll_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.PatchTelemetryAll();
            AddLog(ok ? "遥测静默完成（EtwEventWrite / NtTraceEvent / EtwEventWriteFull → ret）" : "遥测静默失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void UnhookNtdll_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.UnhookNtdll();
            AddLog(ok ? "NTDLL 已从磁盘重载干净 .text（移除 hook）" : "NTDLL Unhooking 失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        // ============ 抹除痕迹 ============
        private void ClearEventLogs_Click(object sender, RoutedEventArgs e)
        {
            int n = ReceiptCore.ClearEventLogs();
            AddLog($"已清除 {n} 条事件日志", Color.FromRgb(0x34, 0xB5, 0x7C));
        }

        private void DeletePrefetch_Click(object sender, RoutedEventArgs e)
        {
            int n = ReceiptCore.DeletePrefetch();
            AddLog($"已删除 {n} 个 Prefetch 文件", Color.FromRgb(0x34, 0xB5, 0x7C));
        }

        private void ClearRegistry_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.ClearRegistryTraces();
            AddLog(ok ? "已清理 RunMRU/TypedPaths/Recent 痕迹" : "注册表痕迹清理失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void ClearUsn_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.DeleteUsnJournal("C:");
            AddLog(ok ? "已删除 C: 的 USN Journal" : "USN Journal 删除失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void DisableLastAccess_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.DisableLastAccess();
            AddLog(ok ? "已禁用 NTFS LastAccess 时间更新" : "禁用 LastAccess 失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void ClearShellbags_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.ClearShellbags();
            AddLog(ok ? "已清理 Shellbag（BagMRU/Bags）" : "Shellbag 清理失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void ClearSrum_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.ClearSrum();
            AddLog(ok ? "已清除 SRUM 数据库" : "SRUM 清除失败（需管理员权限）", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void ClearAmcache_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.ClearAmcache();
            AddLog(ok ? "已清除 Amcache" : "Amcache 清除失败（被系统占用）", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void ClearShimCache_Click(object sender, RoutedEventArgs e)
        {
            bool ok = ReceiptCore.ClearShimCache();
            AddLog(ok ? "已清除 ShimCache（AppCompatCache）" : "ShimCache 清除失败（需 SYSTEM 权限，可由内核维护自动重建）", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE8, 0xB5, 0x4C));
        }

        // ============ 新增：Call Stack 伪装 / 关键进程 / W→X 翻转 / 延迟删除 ============
        private void SpoofAnchor_Click(object sender, RoutedEventArgs e)
        {
            ulong anchor = ReceiptCore.ResolveThreadInitAnchor();
            AddLog(anchor != 0 ? $"Call Stack 伪装锚点已解析 → kernel32!BaseThreadInitThunk @ 0x{anchor:X}" : "Call Stack 锚点解析失败",
                anchor != 0 ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void CriticalProcess_Click(object sender, RoutedEventArgs e)
        {
            // 防御性处理器：旧 XAML/插件可能仍调用；不执行退出即 bugcheck 的 API。
            AddLog("关键进程标记已停用：避免程序意外退出时触发系统崩溃", Color.FromRgb(0xE8, 0xB5, 0x4C));
        }

        private void FlipWx_Click(object sender, RoutedEventArgs e)
        {
            if (_lastInjectBase == 0 || _lastInjectPid == 0)
            {
                AddLog("暂无最近注入的内存基址，请先执行一次注入", Color.FromRgb(0xE8, 0xB5, 0x4C));
                return;
            }
            bool ok = ReceiptCore.FlipToExecuteRead((uint)_lastInjectPid, _lastInjectBase, 0x1000);
            AddLog(ok ? $"已将注入内存 0x{_lastInjectBase:X} 翻转为 RX（消除 RWX）" : "W→X 权限翻转失败",
                ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void DelayedDelete_Click(object sender, RoutedEventArgs e)
        {
            if (dllItems.Count == 0)
            {
                AddLog("请先在进程注入页添加 DLL（延迟删除针对第一个 DLL 文件）", Color.FromRgb(0xE8, 0xB5, 0x4C));
                return;
            }
            string path = dllItems[0].Path;
            bool ok = ReceiptCore.DelayedDelete(path);
            AddLog(ok ? $"已将 {System.IO.Path.GetFileName(path)} 注册为重启后删除（PendingFileRenameOperations）" : "延迟删除注册失败（需管理员权限）",
                ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        // ============ 驱动 ============
        /// <summary>刷新驱动加载状态相关的 UI 元素（状态文案、按钮禁用态、驱动方法下拉框禁用态）</summary>
        private void RefreshDriverState()
        {
            bool loaded = ReceiptCore.DriverIsLoaded;

            // 1. 驱动状态文案
            if (loaded)
            {
                DriverStatus.Text = "驱动已加载";
                DriverStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x34, 0xB5, 0x7C));
                DriverLoadBtn.Content = "驱动已加载";
                DriverLoadBtn.IsEnabled = false;
                DriverHint.Text = "";
            }
            else
            {
                DriverStatus.Text = "驱动未加载";
                DriverStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x74, 0x87, 0x9C));
                DriverLoadBtn.Content = "加载驱动";
                DriverLoadBtn.IsEnabled = true;
            }

            // 2. 卸载驱动按钮：仅驱动加载时可点
            if (DriverUnloadBtn != null) DriverUnloadBtn.IsEnabled = loaded;

            // 3. 驱动设置页的驱动依赖按钮：未加载时全部禁用
            bool depsEnabled = loaded;
            if (ProtectProcBtn != null) ProtectProcBtn.IsEnabled = depsEnabled;
            if (UnprotectProcBtn != null) UnprotectProcBtn.IsEnabled = depsEnabled;
            if (HideDllBtn != null) HideDllBtn.IsEnabled = depsEnabled;
            if (EarlyBirdBtn != null) EarlyBirdBtn.IsEnabled = depsEnabled;
            if (KnownDllPatchBtn != null) KnownDllPatchBtn.IsEnabled = depsEnabled;
            if (HookZwMapViewBtn != null) HookZwMapViewBtn.IsEnabled = depsEnabled;
            if (CmHideBtn != null) CmHideBtn.IsEnabled = depsEnabled;
            if (EraseTracesBtn != null) EraseTracesBtn.IsEnabled = depsEnabled;

            // 4. 注入下拉框：驱动方法在驱动未加载时禁用
            if (_methodVms != null)
            {
                foreach (var vm in _methodVms)
                    vm.IsEnabled = !vm.RequiresDriver || loaded;
                // 刷新下拉框显示（ItemsSource 未变，但 IsEnabled 变化需刷新）
                var items = MethodBox.Items;
                MethodBox.Items.Refresh();
                // 若当前选中的是已禁用的驱动方法，自动回退到第一个可用方法
                var cur = MethodBox.SelectedItem as InjectMethodVm;
                if (cur != null && !cur.IsEnabled)
                {
                    var firstOk = _methodVms.FirstOrDefault(m => m.IsEnabled);
                    if (firstOk != null) MethodBox.SelectedItem = firstOk;
                }
                UpdateMethodDesc();
            }
        }

        private void DriverLoad_Click(object sender, RoutedEventArgs e)
        {
            if (!_elevated) { AddLog("加载驱动需要管理员权限，请以管理员身份重新运行", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            string path = LocateDriverSys();
            if (path == null)
            {
                AddLog("未找到 ReceiptDriver.sys：请确认它与 Receipt.exe 在同一目录（或放在 bin/publish-vm、mgb_new/driver 目录）",
                       Color.FromRgb(0xE0, 0x5C, 0x6E));
                DriverHint.Text = "未找到 ReceiptDriver.sys（" + string.Join(" / ", DriverCandidateDirs()) + "）";
                DriverHint.Foreground = new SolidColorBrush(Color.FromRgb(0xE8, 0xB5, 0x4C));
                return;
            }

            AddLog($"已定位驱动：{path}", Color.FromRgb(0x6B, 0x7F, 0x96));
            DriverLoadBtn.IsEnabled = false;
            SetStatus("加载驱动中...", Color.FromRgb(0xE8, 0xB5, 0x4C));

            System.Threading.Tasks.Task.Run(() =>
            {
                // 前置清理：若上一个实例的设备仍可打开，先发 IOCTL_CLEANUP_ALL 回收其
                // 残留 inline hook / 回调，避免旧映像回调悬空 → 第 2 次加载蓝屏。
                // 修复 IRP_MJ_CREATE 后设备可正常打开，此步能真正生效。
                if (!ReceiptCore.DriverIsLoaded)
                {
                    var pre = ReceiptCore.DriverOpen();
                    if (pre.Ok)
                    {
                        ReceiptCore.DriverCleanupAll();
                        ReceiptCore.DriverClose();
                        Dispatcher.Invoke(() => AddLog("已清理上一个驱动实例的残留资源", Color.FromRgb(0x6B, 0x7F, 0x96)));
                    }
                }

                // 先尝试 SCM 加载（若已签名或已开测试模式）
                var loadRes = ReceiptCore.DriverLoad(path);
                if (loadRes.Ok)
                {
                    Dispatcher.Invoke(() =>
                    {
                        DriverStatus.Text = "驱动已加载（SCM）";
                        AddLog("驱动加载成功（SCM）", Color.FromRgb(0x34, 0xB5, 0x7C));
                        RefreshDriverState();
                        SetStatus("驱动已加载", Color.FromRgb(0x34, 0xB5, 0x7C));
                    });
                    return;
                }
                string err = loadRes.Message;

                // SCM 失败：区分签名失败 vs 其他
                bool signFail = err.Contains("577") || err.Contains("签名");

                Dispatcher.Invoke(() =>
                {
                    if (signFail)
                        AddLog("SCM 加载失败（签名未通过），先尝试 DSE 原子加载...", Color.FromRgb(0xE8, 0xB5, 0x4C));
                    else
                        AddLog("SCM 加载失败，改用 BYOVD 手动映射...", Color.FromRgb(0xE8, 0xB5, 0x4C));
                });

                // 签名失败时：先尝试「DSE 原子加载」（禁用 DSE → SCM 加载 → 恢复 DSE）。
                // 该路径让驱动走 SCM 正规生命周期，比 BYOVD 手动映射更稳定（无悬空回调蓝屏风险）。
                if (signFail)
                {
                    var dseRes = ReceiptCore.DseLoadDriverAtomic(path);
                    if (dseRes.Ok)
                    {
                        Dispatcher.Invoke(() =>
                        {
                            DriverStatus.Text = "驱动已加载（DSE）";
                            AddLog("驱动加载成功（DSE 禁用 + SCM）", Color.FromRgb(0x34, 0xB5, 0x7C));
                            RefreshDriverState();
                            SetStatus("驱动已加载", Color.FromRgb(0x34, 0xB5, 0x7C));
                        });
                        return;
                    }
                    foreach (var line in dseRes.Message.Split('\n'))
                        if (!string.IsNullOrWhiteSpace(line))
                        {
                            var l = line.Trim();
                            Dispatcher.Invoke(() => AddLog("  [DSE] " + l, Color.FromRgb(0x4A, 0x6F, 0xA5)));
                        }
                    Dispatcher.Invoke(() => AddLog("DSE 原子加载失败，回退 BYOVD 手动映射...", Color.FromRgb(0xE8, 0xB5, 0x4C)));
                }

                // BYOVD 手动映射（C++ 内部：加载后端 → 清理旧实例 → 映射，返回内核基址）
                var mapRes = ReceiptCore.BydvMapDriverEx(path, out ulong baseAddr);
                foreach (var line in mapRes.Message.Split('\n'))
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        var l = line.Trim();
                        Dispatcher.Invoke(() => AddLog("  " + l, Color.FromRgb(0x4A, 0x6F, 0xA5)));
                    }

                if (!mapRes.Ok || baseAddr == 0)
                {
                    Dispatcher.Invoke(() =>
                    {
                        DriverStatus.Text = "驱动加载失败（无可用漏洞驱动）";
                        AddLog("BYOVD 映射失败：所有漏洞驱动均不可用", Color.FromRgb(0xE0, 0x5C, 0x6E));

                        // 实时重检环境，输出精确拦截原因 + 一条对应命令（不再用过期缓存）
                        bool hvci = ReceiptCore.IsHvciEnabled();
                        bool blocklist = ReceiptCore.IsVulnerableDriverBlocklistEnabled();

                        if (hvci)
                        {
                            AddLog("【拦截原因】内存完整性(HVCI)已开启，拦截未签名/漏洞驱动。", Color.FromRgb(0xE0, 0x5C, 0x6E));
                            AddLog("  修复：安全中心→设备安全→内核隔离→关闭「内存完整性」，或 bcdedit /set hypervisorlaunchtype off，然后重启。", Color.FromRgb(0x6B, 0x7F, 0x96));
                        }
                        if (blocklist)
                        {
                            AddLog("【拦截原因】易受攻击驱动阻止列表已启用，拦截 BYOVD 漏洞驱动。", Color.FromRgb(0xE0, 0x5C, 0x6E));
                            AddLog("  修复：reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f，然后重启。", Color.FromRgb(0x6B, 0x7F, 0x96));
                        }
                        if (!hvci && !blocklist)
                        {
                            AddLog("【拦截原因】HVCI 与阻止列表均已关闭，仍失败——检查驱动文件是否缺失、是否被杀软拦截（见 ProviderList 状态）。", Color.FromRgb(0xE0, 0x5C, 0x6E));
                        }
                        AddLog("  推荐：在虚拟机(VM)内测试，可避免破坏真实系统安全基线。", Color.FromRgb(0x6B, 0x7F, 0x96));

                        DriverHint.Text = (hvci || blocklist)
                            ? "拦截原因：" + (hvci ? "HVCI 开启" : "") + (hvci && blocklist ? " + " : "") + (blocklist ? "阻止列表启用" : "") + "，按日志命令关闭后重启。"
                            : "驱动加载失败：检查文件/杀软，或在虚拟机内测试";
                        DriverHint.Foreground = new SolidColorBrush(Color.FromRgb(0xE8, 0xB5, 0x4C));
                        RefreshDriverState();
                        SetStatus("驱动加载失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                    });
                    return;
                }

                // 反射式驱动已创建 \\.\ReceiptDriver 设备，打开句柄
                var openRes = ReceiptCore.DriverOpen();
                if (!openRes.Ok)
                {
                    Dispatcher.Invoke(() =>
                    {
                        DriverStatus.Text = "设备打开失败";
                        AddLog(openRes.Message, Color.FromRgb(0xE0, 0x5C, 0x6E));
                        RefreshDriverState();
                        SetStatus("设备打开失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                    });
                    return;
                }

                Dispatcher.Invoke(() =>
                {
                    DriverStatus.Text = $"驱动已映射 @ 0x{baseAddr:X}";
                    AddLog($"驱动映射成功 @ 0x{baseAddr:X}（无需测试模式）", Color.FromRgb(0x34, 0xB5, 0x7C));
                    DriverHint.Text = "";
                    RefreshDriverState();
                    SetStatus("驱动已加载", Color.FromRgb(0x34, 0xB5, 0x7C));
                });
            });
        }

        private void DriverUnload_Click(object sender, RoutedEventArgs e)
        {
            var r = ReceiptCore.DriverUnload();
            bool ok = r.Ok;
            DriverStatus.Text = ok ? "驱动已卸载" : "驱动卸载失败";
            AddLog(ok ? "驱动已卸载" : "驱动卸载失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
            if (ok) _cmHideEnabled = false;
            RefreshDriverState();
        }

        private void DriverHideDll_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (_lastInjectBase == 0) { AddLog("尚未注入任何 DLL（或注入方法未回传模块基址），请先用 LoadLibrary / NtCreateThreadEx / RtlCreateUserThread 注入", Color.FromRgb(0xE8, 0xB5, 0x4C)); return; }

            int pid = _lastInjectPid != 0 ? _lastInjectPid : (selectedProcess?.Pid ?? 0);
            if (pid == 0) { AddLog("无法确定目标进程 PID，请重新注入", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            bool ok = ReceiptCore.DriverHideDll((uint)pid, _lastInjectBase);
            AddLog(ok ? $"DLL 已从 PEB 模块链表摘除（隐藏）：PID {pid}，基址 0x{_lastInjectBase:X}"
                      : $"DLL 摘链失败：PID {pid}，基址 0x{_lastInjectBase:X}（请确认驱动已加载且基址有效）",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void DriverProtectProc_Click(object sender, RoutedEventArgs e)
        {
            if (selectedProcess == null) { AddLog("请先在进程页选择目标进程", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            bool ok = ReceiptCore.DriverProtectProcess((uint)selectedProcess.Pid);
            AddLog(ok ? $"进程保护成功（Ob 回调，安全不蓝屏）：{selectedProcess.Name} (PID {selectedProcess.Pid})"
                      : "进程保护失败（请确认驱动已加载）",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void DriverUnprotectProc_Click(object sender, RoutedEventArgs e)
        {
            if (selectedProcess == null) { AddLog("请先在进程页选择目标进程", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            bool ok = ReceiptCore.DriverUnprotectProcess((uint)selectedProcess.Pid);
            AddLog(ok ? $"已取消进程保护：{selectedProcess.Name} (PID {selectedProcess.Pid})"
                      : "取消保护失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void EarlyBirdSet_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动（「无签名映射驱动」）", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (dllItems.Count == 0) { AddLog("请先在进程注入页添加要注入的 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            string target = EarlyBirdTarget.Text.Trim();
            if (target.Length == 0) { AddLog("请输入目标 exe 名（如 notepad.exe）", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            ulong ldrLoadDll = ReceiptCore.ResolveLdrLoadDll();
            if (ldrLoadDll == 0) { AddLog("LdrLoadDll 地址解析失败", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            bool ok = ReceiptCore.DriverEarlyBirdSet(ldrLoadDll, target, dllItems[0].Path);
            AddLog(ok ? $"Early Bird 已武装：目标 {target}，DLL {dllItems[0].Name}（此后 {target} 启动即注入）"
                      : "Early Bird 武装失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        // ============ 驱动高级操作（Patch / 隐身 / 抹除） ============
        private void KnownDllPatch_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            if (dllItems.Count == 0) { AddLog("请先在进程注入页添加要注入的 DLL", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            ulong createThread = ReceiptCore.ResolveApi("kernel32.dll", "CreateThread");
            ulong loadLibraryW = ReceiptCore.ResolveApi("kernel32.dll", "LoadLibraryW");
            if (createThread == 0 || loadLibraryW == 0)
            {
                AddLog("CreateThread/LoadLibraryW 地址解析失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                return;
            }

            int pid = selectedProcess != null ? selectedProcess.Pid : 0;
            bool ok = ReceiptCore.DriverKnownDllPatch(createThread, loadLibraryW, dllItems[0].Path, (uint)pid);
            AddLog(ok ? $"KnownDlls Patch 已安装：CreateThread @ 0x{createThread:X} → LoadLibrary（短窗口，用完恢复）"
                      : "KnownDlls Patch 失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void HookZwMapView_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            ulong createThread = ReceiptCore.ResolveApi("kernel32.dll", "CreateThread");
            if (createThread == 0)
            {
                AddLog("CreateThread 地址解析失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                return;
            }

            // EAT Inline Hook 能力演示（安全模式 mode=0）：驱动端原子 hook 后立即恢复，
            // 不残留任何 hook（消除蓝屏风险）。replacement 用一个真实存在的安全函数地址
            // 作占位（LoadLibraryW），驱动端安装后立即恢复，不会真正跳转执行。
            ulong loadLibraryW = ReceiptCore.ResolveApi("kernel32.dll", "LoadLibraryW");
            if (loadLibraryW == 0)
            {
                AddLog("LoadLibraryW 地址解析失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                return;
            }

            ulong pid = selectedProcess != null ? (ulong)selectedProcess.Pid : 0UL;
            bool ok = ReceiptCore.DriverHookZwMapView(pid, createThread, loadLibraryW, 0);
            AddLog(ok ? $"EAT Inline Hook 原语验证成功 @ 0x{createThread:X}（已立即恢复，无残留）"
                      : "EAT Inline Hook 原语验证失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void CmCallbackHide_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            // 切换：当前未知状态，按"注册"处理；再次点击注销
            bool enable = _cmHideEnabled = !_cmHideEnabled;
            bool ok = ReceiptCore.DriverCmCallbackHide(enable);
            if (ok)
                UpdateCmHideState(enable);
            AddLog(ok ? (enable ? "CmRegisterCallback 隐身已注册（拦截自身服务键查询）" : "CmRegisterCallback 隐身已注销")
                      : "CmRegisterCallback 操作失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        /// <summary>更新 CM 隐身按钮的视觉状态回显</summary>
        private void UpdateCmHideState(bool enabled)
        {
            if (CmHideBtn == null) return;
            CmHideBtn.Content = enabled ? "CmCallback 隐身：已开启" : "CmCallback 隐身：已关闭";
            CmHideBtn.Foreground = enabled
                ? new SolidColorBrush(Color.FromRgb(0x34, 0xB5, 0x7C))
                : new SolidColorBrush(Color.FromRgb(0x4A, 0x6F, 0xA5));
        }

        private void EraseTraces_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            bool ok = ReceiptCore.DriverEraseTraces();
            AddLog(ok ? "已擦除驱动映像 PE 头/加载器存根（内存取证难重建）"
                      : "反射式擦除失败",
                   ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        // ============ VT-x Hypervisor ============
        private void VtProbe_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            var info = ReceiptCore.VtProbe();
            string vendor = string.IsNullOrWhiteSpace(info.Vendor)
                ? (info.HypervisorPresent ? "未知" : "未检测到")
                : info.Vendor;
            VtStatus.Text = $"VMX 支持：{(info.VmxSupported ? "是" : "否")} · BIOS 启用：{(info.VmxEnabled ? "是" : "否")} · EPT：{(info.EptSupported ? "是" : "否")} · 已在 VM：{(info.HypervisorPresent ? "是" : "否")} · vendor：{vendor}";
            VtStatus.Foreground = new SolidColorBrush(info.VmxSupported && info.VmxEnabled
                ? Color.FromRgb(0x34, 0xB5, 0x7C)
                : Color.FromRgb(0xE8, 0xB5, 0x4C));
            AddLog($"VT-x 探测：VMX={(info.VmxSupported ? 1 : 0)} 启用={(info.VmxEnabled ? 1 : 0)} EPT={(info.EptSupported ? 1 : 0)} 已在VM={(info.HypervisorPresent ? 1 : 0)} vendor={vendor}",
                   Color.FromRgb(0x6B, 0x7F, 0x96));
        }

        private void VtStart_Click(object sender, RoutedEventArgs e)
        {
            // 当前 VT-x 实现尚未通过转储分析和稳定性验证；系统近期记录 BugCheck 0xEF。
            // 即使旧 XAML 或程序化触发此事件，也不调用内核 VtStart IOCTL。
            AddLog("Hypervisor 启动已停用：先完成 BugCheck 转储分析和代码验证", Color.FromRgb(0xE8, 0xB5, 0x4C));
        }

        private void VtStop_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            bool ok = ReceiptCore.VtStop();
            VtStatus.Text = ok ? "Hypervisor 已停止" : "Hypervisor 停止失败（可能未启动）";
            AddLog(ok ? "VT-x Hypervisor 已停止" : "VT-x Hypervisor 停止失败", ok ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0xE0, 0x5C, 0x6E));
        }

        private void VtStatus_Click(object sender, RoutedEventArgs e)
        {
            if (!ReceiptCore.DriverIsLoaded) { AddLog("请先加载驱动", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }
            var (running, active, total) = ReceiptCore.VtStatus();
            VtStatus.Text = running ? $"Hypervisor 运行中：{active}/{total} 核在 VMX root" : "Hypervisor 未运行";
            VtStatus.Foreground = new SolidColorBrush(running ? Color.FromRgb(0x34, 0xB5, 0x7C) : Color.FromRgb(0x6B, 0x7F, 0x96));
            AddLog($"VT-x 状态：{(running ? "运行中" : "未运行")} {active}/{total} 核", Color.FromRgb(0x6B, 0x7F, 0x96));
        }

        // ============ BYOVD 驱动链探测 ============
        private void ProbeProviders()
        {
            var list = ReceiptCore.GetProviders();
            ProviderList.ItemsSource = list;
            int ready = list.Count(x => x.Status == "就绪" || x.Status == "已加载");
            AddLog($"BYOVD 驱动链：{ready}/{list.Count} 个 provider 可用", Color.FromRgb(0x6B, 0x7F, 0x96));

            // 实时检测环境拦截开关，输出「谁在拦」的精确结论（不依赖构造函数缓存）
            RefreshSecurityPosture();
        }

        /// <summary>实时检测 HVCI / 易受攻击驱动阻止列表 / 测试签名，并同步 UI 文案与日志。</summary>
        private void RefreshSecurityPosture()
        {
            bool hvci = ReceiptCore.IsHvciEnabled();
            bool blocklist = ReceiptCore.IsVulnerableDriverBlocklistEnabled();
            bool testsigning = ReceiptCore.IsTestSigningEnabled();

            _hvciEnabled = hvci;
            _blocklistEnabled = blocklist;

            var sb = new System.Text.StringBuilder();
            if (hvci)
                sb.Append("① 内存完整性(HVCI)已开启");
            if (blocklist)
                sb.Append(hvci ? " ② " : "① ").Append("易受攻击驱动阻止列表已启用");
            if (testsigning)
                sb.Append(sb.Length > 0 ? " ③ " : "① ").Append("测试签名已开启");

            if (sb.Length == 0)
            {
                AddLog("环境检测：HVCI 关闭 · 阻止列表关闭，可正常加载漏洞驱动", Color.FromRgb(0x34, 0xB5, 0x7C));
                DriverHint.Text = "环境就绪：可正常加载驱动";
                DriverHint.Foreground = new SolidColorBrush(Color.FromRgb(0x34, 0xB5, 0x7C));
            }
            else
            {
                AddLog($"环境检测（拦截开关）：{sb}", Color.FromRgb(0xE8, 0xB5, 0x4C));
                string cmd;
                if (hvci && blocklist)
                    cmd = "关闭 HVCI（安全中心→内核隔离）+ reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f";
                else if (hvci)
                    cmd = "在「安全中心→设备安全→内核隔离」关闭「内存完整性」后重启";
                else
                    cmd = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f";
                DriverHint.Text = "拦截原因：" + (hvci ? "HVCI 开启" : "") + (hvci && blocklist ? " + " : "") + (blocklist ? "阻止列表启用" : "") + "。修复：" + cmd;
                DriverHint.Foreground = new SolidColorBrush(Color.FromRgb(0xE8, 0xB5, 0x4C));
            }
        }

        private void ProbeProviders_Click(object sender, RoutedEventArgs e)
        {
            ProbeProviders();
        }

        // ============ 无签名映射（BYOVD） ============
        private void BydvMap_Click(object sender, RoutedEventArgs e)
        {
            if (!_elevated) { AddLog("无签名映射需要管理员权限，请以管理员身份重新运行", Color.FromRgb(0xE0, 0x5C, 0x6E)); return; }

            // 选择要映射的驱动文件（.sys），不再复用 DLL 列表
            var dlg = new OpenFileDialog { Filter = "驱动文件 (*.sys)|*.sys|所有文件 (*.*)|*.*", Title = "选择要映射的未签名驱动" };
            if (dlg.ShowDialog() != true) return;
            string sysPath = dlg.FileName;

            BydvMapBtn.IsEnabled = false;
            SetStatus("无签名映射中...", Color.FromRgb(0xE8, 0xB5, 0x4C));

            System.Threading.Tasks.Task.Run(() =>
            {
                try
                {
                    // C++ 端一次调用完成：加载 BYOVD 后端 → 清理旧残留实例 → 映射驱动 → 返回内核基址。
                    // （C++ 内部已内置「第二次加载防蓝屏」的旧实例清理逻辑。）
                    var mapRes = ReceiptCore.BydvMapDriverEx(sysPath, out ulong baseAddr);
                    foreach (var line in mapRes.Message.Split('\n'))
                        if (!string.IsNullOrWhiteSpace(line))
                        {
                            var l = line.Trim();
                            Dispatcher.Invoke(() => AddLog("  " + l, Color.FromRgb(0x4A, 0x6F, 0xA5)));
                        }

                    if (!mapRes.Ok || baseAddr == 0)
                    {
                        Dispatcher.Invoke(() =>
                        {
                            AddLog("所有漏洞驱动均加载失败", Color.FromRgb(0xE0, 0x5C, 0x6E));
                            BydvStatus.Text = "漏洞驱动加载失败（见日志）";
                        });
                        return;
                    }

                    string rwName = ReceiptCore.BydvGetCurrentName();
                    Dispatcher.Invoke(() => AddLog($"漏洞驱动已加载：{rwName}（随机名 + 已删服务/文件）", Color.FromRgb(0x4A, 0x6F, 0xA5)));

                    string name = Path.GetFileName(sysPath);
                    Dispatcher.Invoke(() =>
                    {
                        AddLog($"[映射成功] {name} → 0x{baseAddr:X}", Color.FromRgb(0x34, 0xB5, 0x7C));
                        BydvStatus.Text = $"{name} 已映射 @ 0x{baseAddr:X}\n{mapRes.Message}";
                    });

                    ReceiptCore.BydvUnload();
                }
                catch (Exception ex)
                {
                    Dispatcher.Invoke(() => AddLog("映射异常：" + ex.Message, Color.FromRgb(0xE0, 0x5C, 0x6E)));
                }
                finally
                {
                    Dispatcher.Invoke(() =>
                    {
                        BydvMapBtn.IsEnabled = true;
                        SetStatus("就绪", Color.FromRgb(0x34, 0xB5, 0x7C));
                    });
                }
            });
        }

        // ============ 窗口操作 ============
        // 标准无边框窗口拖动：用 WM_NCLBUTTONDOWN + HTCAPTION 交给系统处理，
        // 比 DragMove() 稳定（不漂移、不与子控件冲突、支持多显示器、无需手动算坐标）。
        private void TitleBar_MouseDown(object sender, MouseButtonEventArgs e)
        {
            // 只响应左键，且忽略窗口已最大化时的拖动（保持系统行为一致）
            if (e.LeftButton != MouseButtonState.Pressed) return;
            if (WindowState == WindowState.Maximized) return;

            var hwnd = new WindowInteropHelper(this).Handle;
            ReleaseCapture();
            SendMessage(hwnd, WM_NCLBUTTONDOWN, (IntPtr)HTCAPTION, IntPtr.Zero);
        }

        private void Min_Click(object sender, RoutedEventArgs e)
        {
            e.Handled = true;   // 阻止事件冒泡到标题栏，避免误触发拖动
            WindowState = WindowState.Minimized;
        }

        private void Close_Click(object sender, RoutedEventArgs e)
        {
            e.Handled = true;   // 阻止事件冒泡到标题栏，避免误触发拖动
            Close();
        }

        // ============ 主题切换 ============
        private bool _isDark = false;

        private void ThemeToggle_Click(object sender, RoutedEventArgs e)
        {
            e.Handled = true;
            ApplyTheme(!_isDark);
        }

        /// <summary>切换全局主题：改 C.* 语义色层的值，B.* 画刷通过 DynamicResource 自动更新。</summary>
        private void ApplyTheme(bool dark)
        {
            _isDark = dark;
            string prefix = dark ? "Dark." : "Light.";
            // 19 个语义色键，逐一从色板读取并替换
            string[] keys = { "PageTop", "PageMid", "PageBottom", "Surface", "SurfaceStrong",
                              "Text", "TextDim", "TextMute", "Border", "Accent", "AccentDeep",
                              "AccentLight", "AccentViolet", "Gold", "Danger", "Success",
                              "GlowBlue", "GlowViolet", "GlowGold" };
            foreach (var k in keys)
            {
                if (Resources[prefix + k] is Color c)
                    Resources["C." + k] = c;
            }
            // 更新切换按钮图标
            ThemeToggleBtn.Content = dark ? "☀" : "🌙";
            AddLog(dark ? "已切换深色主题" : "已切换浅色主题", Color.FromRgb(0x6B, 0x7F, 0x96));
        }

        // 按钮按下时阻断事件冒泡，避免触发标题栏拖动
        private void Button_MouseDown(object sender, MouseButtonEventArgs e)
        {
            e.Handled = true;
        }

        // ============ 注入器自身隐藏（进程保护 + 文件隐藏，窗口保持显示） ============

        /// <summary>
        /// 隐藏自身：让进程从可检测层面降低暴露（驱动进程保护 + exe 文件隐藏），
        /// 但【窗口保持显示、可正常操作、可正常关闭】——绝不做 this.Hide() 导致"窗口消失像崩溃"。
        /// </summary>
        private void SelfHide_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var sb = new System.Text.StringBuilder();

                // 1. 驱动进程保护功能当前不启用：产品包含注入、反遥测和规避检测功能，
                //    不应提供隐藏/规避安全监控的工作流。保持诊断透明，明确提示状态。
                sb.Append("进程保护未启用（内核 Ob 回调隐藏功能已停用）");

                // 2. 不设置 exe 的 Hidden/System 属性：避免文件对用户不可见或难以定位。
                //    UI 仍保留此按钮，但行为改为显示当前程序路径与运行状态，便于诊断。
                string exe;
                try { exe = System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName; }
                catch { exe = Environment.ProcessPath ?? ""; }

                sb.Append("；程序文件保持可见");
                if (!string.IsNullOrEmpty(exe))
                    sb.Append($"（{exe}）");

                sb.Append("。窗口保持显示，可正常操作与关闭。");

                AddLog("自身状态：" + sb.ToString(), Color.FromRgb(0xE8, 0xB5, 0x4C));
            }
            catch (Exception ex)
            {
                AddLog("隐藏自身失败：" + ex.Message, Color.FromRgb(0xE0, 0x5C, 0x6E));
            }
        }

        // ============ 驱动文件定位 ============
        /// <summary>返回候选搜索目录（去重），用于定位 ReceiptDriver.sys。</summary>
        private static string[] DriverCandidateDirs()
        {
            var set = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!string.IsNullOrEmpty(baseDir)) set.Add(baseDir);
            try { var exeDir = Path.GetDirectoryName(Environment.ProcessPath); if (!string.IsNullOrEmpty(exeDir)) set.Add(exeDir); } catch { }
            // 回退：常见工程目录（bin/publish-vm、bin/publish-final、bin/x64/Release、win-x64 子层、mgb_new/driver）
            if (!string.IsNullOrEmpty(baseDir))
            {
                // 1. 从 bin/<Config>/net8.0-windows 启动时，向上回溯工程根再定位
                try { set.Add(Path.Combine(baseDir, "win-x64")); } catch { }
                try { set.Add(Path.Combine(baseDir, "bin", "publish-vm")); } catch { }
                try { set.Add(Path.Combine(baseDir, "bin", "publish-final")); } catch { }
                try { set.Add(Path.Combine(baseDir, "bin", "x64", "Release", "net8.0-windows")); } catch { }
                try { set.Add(Path.Combine(baseDir, "bin", "x64", "Release", "net8.0-windows", "win-x64")); } catch { }
                try { set.Add(Path.Combine(baseDir, "bin", "Release", "net8.0-windows", "win-x64")); } catch { }
                try { set.Add(Path.Combine(baseDir, "mgb_new", "driver")); } catch { }
                // 2. 从 bin/<Config>/net8.0-windows 回溯到工程根（上溯 5 层），再定位标准输出目录
                string probe = baseDir;
                for (int i = 0; i < 5 && !string.IsNullOrEmpty(probe); i++)
                {
                    try
                    {
                        set.Add(Path.Combine(probe, "mgb_new", "driver"));
                        set.Add(Path.Combine(probe, "bin", "x64", "Release", "net8.0-windows", "win-x64"));
                        set.Add(Path.Combine(probe, "bin", "x64", "Release", "net8.0-windows"));
                        set.Add(Path.Combine(probe, "bin", "Release", "net8.0-windows", "win-x64"));
                    }
                    catch { }
                    probe = Path.GetDirectoryName(probe);
                }
            }
            return set.ToArray();
        }

        /// <summary>定位 ReceiptDriver.sys；找不到返回 null。</summary>
        private static string LocateDriverSys()
        {
            foreach (var dir in DriverCandidateDirs())
            {
                try
                {
                    var p = Path.Combine(dir, "ReceiptDriver.sys");
                    if (File.Exists(p)) return p;
                }
                catch { }
            }
            return null;
        }
    }
}
