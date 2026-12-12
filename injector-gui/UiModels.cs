// UiModels.cs - UI 层专用类型（进程视图模型 + 图标提取 + PE 架构解析）
// 架构：C# 只做 UI。这些类型是纯展示层辅助（数据来源走 ReceiptCore.dll），
// 不含任何业务逻辑（无注入/驱动/内核 RW/隐藏/抹除实现）。
using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Interop;

namespace Receipt
{
    /// <summary>进程列表视图模型（含图标，供 WPF 绑定）。数据字段由 ReceiptCore.ListProcesses 填充。</summary>
    public class ProcessInfo : INotifyPropertyChanged
    {
        public int Pid { get; set; }
        public string Name { get; set; }
        public string Arch { get; set; }
        public string Path { get; set; }
        public string Initial => string.IsNullOrEmpty(Name) ? "?" : Name.Substring(0, 1).ToUpper();

        private ImageSource icon;
        public ImageSource Icon
        {
            get => icon;
            set { icon = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Icon))); }
        }

        public event PropertyChangedEventHandler PropertyChanged;
    }

    /// <summary>进程图标提取（带缓存，后台线程调用，纯 UI 展示辅助）。</summary>
    public static class IconHelper
    {
        private static readonly ConcurrentDictionary<string, ImageSource> cache = new ConcurrentDictionary<string, ImageSource>();

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr obj);

        public static ImageSource ExtractIcon(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            if (cache.TryGetValue(path, out var cached)) return cached;
            try
            {
                using var icon = System.Drawing.Icon.ExtractAssociatedIcon(path);
                if (icon == null) return null;
                using var bmp = icon.ToBitmap();
                IntPtr hbmp = bmp.GetHbitmap();
                try
                {
                    var src = Imaging.CreateBitmapSourceFromHBitmap(hbmp, IntPtr.Zero,
                        System.Windows.Int32Rect.Empty, BitmapSizeOptions.FromWidthAndHeight(20, 20));
                    src.Freeze();
                    cache[path] = src;
                    return src;
                }
                finally { DeleteObject(hbmp); }
            }
            catch { return null; }
        }
    }

    /// <summary>PE 架构解析（本地文件只读探测，纯展示辅助，用于 DLL 列表显示 x64/x86 标签）。</summary>
    public static class PeReader
    {
        public static string CheckArchitecture(string path)
        {
            try
            {
                using var fs = File.OpenRead(path);
                var dos = new byte[64];
                if (fs.Read(dos, 0, 64) < 64) return "unknown";
                int peOffset = BitConverter.ToInt32(dos, 0x3C);
                fs.Seek(peOffset, SeekOrigin.Begin);
                var pe = new byte[6];
                if (fs.Read(pe, 0, 6) < 6) return "unknown";
                ushort machine = BitConverter.ToUInt16(pe, 4);
                return machine == 0x8664 ? "x64" : (machine == 0x14C ? "x86" : "unknown");
            }
            catch { return "unknown"; }
        }
    }
}
