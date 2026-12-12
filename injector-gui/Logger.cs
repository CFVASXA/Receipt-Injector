using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Receipt
{
    /// <summary>
    /// 日志级别。按严重程度递增：Debug &lt; Info &lt; Warn &lt; Error &lt; Fatal。
    /// </summary>
    public enum LogLevel
    {
        Debug = 0,
        Info = 1,
        Warn = 2,
        Error = 3,
        Fatal = 4,
    }

    /// <summary>单条日志记录（含线程、时间戳、级别、消息、可选异常堆栈）。</summary>
    public sealed class LogEntry
    {
        public DateTime Time { get; set; }
        public LogLevel Level { get; set; }
        public int ThreadId { get; set; }
        public string Message { get; set; } = "";
        public string StackTrace { get; set; }

        public string LevelTag => Level switch
        {
            LogLevel.Debug => "DBG",
            LogLevel.Info => "INF",
            LogLevel.Warn => "WRN",
            LogLevel.Error => "ERR",
            LogLevel.Fatal => "FTL",
            _ => "???"
        };

        /// <summary>单行文本表示（供 UI 面板显示）。</summary>
        public string ToDisplayText()
        {
            var sb = new StringBuilder();
            sb.Append(Time.ToString("HH:mm:ss.fff"));
            sb.Append(" [").Append(LevelTag).Append(']');
            sb.Append(' ').Append(Message);
            if (!string.IsNullOrEmpty(StackTrace))
                sb.Append("  \u21b3 ").Append(StackTrace.Replace("\r\n", " ").Replace("\n", " "));
            return sb.ToString();
        }

        /// <summary>完整文本表示（供落盘，含线程 ID 与完整堆栈）。</summary>
        public string ToFileText()
        {
            var sb = new StringBuilder();
            sb.Append(Time.ToString("yyyy-MM-dd HH:mm:ss.fff"));
            sb.Append(" [").Append(LevelTag).Append("][TID:").Append(ThreadId).Append(']');
            sb.Append(' ').Append(Message);
            if (!string.IsNullOrEmpty(StackTrace))
                sb.AppendLine().Append(StackTrace);
            return sb.ToString();
        }
    }

    /// <summary>
    /// Receipt 全局日志系统。
    /// 双通道设计：
    ///   1. 内存环形缓冲（UI 面板订阅展示，自动裁剪避免无限增长）；
    ///   2. 文件持久化（%LOCALAPPDATA%\Receipt\logs\Receipt-yyyyMMdd.log），
    ///      首行写入环境快照（OS/权限/HVCI/阻止列表/驱动路径），
    ///      用户可直接把日志文件发回排查，无需逐张截图。
    /// 线程安全：内部用 ConcurrentQueue + 后台异步 flush，任意线程可安全调用。
    /// </summary>
    public static class Logger
    {
        private const int MaxInMemory = 2000;                       // 内存环形缓冲上限
        private static readonly ConcurrentQueue<LogEntry> _pending = new ConcurrentQueue<LogEntry>();
        private static readonly List<LogEntry> _ring = new List<LogEntry>();
        private static readonly object _ringLock = new object();
        private static readonly object _fileLock = new object();

        private static string _logDir;
        private static string _logFile;
        private static int _flushRunning = 0;

        /// <summary>新日志落内存缓冲时触发（UI 订阅以刷新面板）。参数为最新一条日志。</summary>
        public static event Action<LogEntry> OnEntry;

        /// <summary>当前日志文件完整路径（若尚未初始化则为 null）。</summary>
        public static string LogFilePath => _logFile;

        /// <summary>
        /// 初始化日志系统：确定日志目录/文件，写入环境快照头。
        /// 幂等，重复调用不会重复写头。异常安全（日志系统失败绝不抛给调用方）。
        /// </summary>
        public static void Init(string environmentSnapshot = null)
        {
            if (_logDir != null) return;

            try
            {
                string baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                _logDir = Path.Combine(baseDir, "Receipt", "logs");
                Directory.CreateDirectory(_logDir);
                _logFile = Path.Combine(_logDir, "Receipt-" + DateTime.Now.ToString("yyyyMMdd") + ".log");

                // 写文件头：环境快照，便于离线排查（不必再依赖截图）。
                if (environmentSnapshot == null)
                    environmentSnapshot = BuildEnvironmentSnapshot();

                lock (_fileLock)
                {
                    File.AppendAllText(_logFile,
                        "════════════════════════════════════════════════════════════════\r\n" +
                        environmentSnapshot + "\r\n" +
                        "════════════════════════════════════════════════════════════════\r\n",
                        new UTF8Encoding(false));
                }
            }
            catch
            {
                // 日志目录不可写：降级为仅内存日志，不影响主功能。
                _logDir = null;
                _logFile = null;
            }
        }

        /// <summary>采集当前环境快照（供日志文件头，一次性记录排查所需全部上下文）。</summary>
        private static string BuildEnvironmentSnapshot()
        {
            var sb = new StringBuilder();
            sb.AppendLine("Receipt 启动环境快照");
            sb.AppendLine("  时间          : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss zzz"));
            try { sb.AppendLine("  操作系统      : " + Environment.OSVersion.VersionString); } catch { }
            try { sb.AppendLine("  是否64位      : " + (Environment.Is64BitProcess ? "是" : "否")); } catch { }
            try { sb.AppendLine("  是否管理员    : " + (ReceiptCore.IsElevated() ? "是" : "否")); } catch { }
            try { sb.AppendLine("  HVCI(内存完整性): " + (ReceiptCore.IsHvciEnabled() ? "开启" : "关闭")); } catch { }
            try { sb.AppendLine("  易受攻击驱动阻止列表: " + (ReceiptCore.IsVulnerableDriverBlocklistEnabled() ? "启用" : "关闭")); } catch { }
            try { sb.AppendLine("  测试签名      : " + (ReceiptCore.IsTestSigningEnabled() ? "开启" : "关闭")); } catch { }
            try { sb.AppendLine("  .NET 运行时  : " + Environment.Version); } catch { }
            try { sb.AppendLine("  进程路径      : " + Environment.ProcessPath); } catch { }
            try { sb.AppendLine("  工作目录      : " + Directory.GetCurrentDirectory()); } catch { }
            try
            {
                string drv = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ReceiptDriver.sys");
                sb.AppendLine("  驱动文件存在  : " + (File.Exists(drv) ? "是（" + drv + "）" : "否"));
            }
            catch { }
            return sb.ToString();
        }

        /// <summary>写入一条日志（任意线程安全）。</summary>
        public static void Write(LogLevel level, string message, Exception ex = null)
        {
            var entry = new LogEntry
            {
                Time = DateTime.Now,
                Level = level,
                ThreadId = Thread.CurrentThread.ManagedThreadId,
                Message = message ?? "",
                StackTrace = ex?.ToString(),
            };
            Enqueue(entry);
        }

        public static void Debug(string msg) => Write(LogLevel.Debug, msg);
        public static void Info(string msg) => Write(LogLevel.Info, msg);
        public static void Warn(string msg) => Write(LogLevel.Warn, msg);
        public static void Error(string msg) => Write(LogLevel.Error, msg);
        public static void Error(string msg, Exception ex) => Write(LogLevel.Error, msg, ex);
        public static void Fatal(string msg) => Write(LogLevel.Fatal, msg);
        public static void Fatal(string msg, Exception ex) => Write(LogLevel.Fatal, msg, ex);

        /// <summary>入队 + 触发 UI 事件 + 异步 flush 到文件。</summary>
        private static void Enqueue(LogEntry entry)
        {
            // 1. 内存环形缓冲（供 UI 面板展示）
            lock (_ringLock)
            {
                _ring.Add(entry);
                while (_ring.Count > MaxInMemory)
                    _ring.RemoveAt(0);
            }

            // 2. 通知订阅者（UI 线程刷新面板）
            try { OnEntry?.Invoke(entry); } catch { }

            // 3. 入待写队列，触发后台 flush
            _pending.Enqueue(entry);
            if (Interlocked.CompareExchange(ref _flushRunning, 1, 0) == 0)
            {
                Task.Run(FlushLoop);
            }
        }

        /// <summary>后台 flush：批量把待写队列刷入文件（单后台线程，无需手动同步锁）。</summary>
        private static void FlushLoop()
        {
            try
            {
                while (_pending.TryDequeue(out LogEntry entry))
                {
                    AppendToFile(entry);
                }
            }
            finally
            {
                Interlocked.Exchange(ref _flushRunning, 0);
                // 若退出时又有人入队，补一次 flush 避免丢日志
                if (!_pending.IsEmpty && Interlocked.CompareExchange(ref _flushRunning, 1, 0) == 0)
                    Task.Run(FlushLoop);
            }
        }

        private static void AppendToFile(LogEntry entry)
        {
            if (_logFile == null) return;
            try
            {
                lock (_fileLock)
                {
                    File.AppendAllText(_logFile, entry.ToFileText() + "\r\n", new UTF8Encoding(false));
                }
            }
            catch
            {
                // 文件写入失败：静默降级为内存日志（磁盘满/占用等场景不拖垮主流程）
            }
        }

        /// <summary>取得内存缓冲快照（供 UI 面板初始化/刷新）。</summary>
        public static List<LogEntry> Snapshot()
        {
            lock (_ringLock)
            {
                return new List<LogEntry>(_ring);
            }
        }

        /// <summary>清空内存缓冲（不影响已落盘文件）。</summary>
        public static void ClearMemory()
        {
            lock (_ringLock) _ring.Clear();
        }
    }
}
