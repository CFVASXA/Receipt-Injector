using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

class Program
{
    static void Main()
    {
        string src = @"D:\Pictures\微信图片_20261205155714_342_8.jpg";
        string outIco = @"E:\C++\minigameappbase\injector-gui\Receipt.ico";

        using var img = new Bitmap(src);
        Console.WriteLine($"原图 {img.Width}x{img.Height}");
        int w = img.Width, h = img.Height;
        Console.WriteLine($"四角: 左上{img.GetPixel(0,0)} 右上{img.GetPixel(w-1,0)} 左下{img.GetPixel(0,h-1)} 右下{img.GetPixel(w-1,h-1)}");
        Console.WriteLine($"中心: {img.GetPixel(w/2, h/2)}");

        // 生成多尺寸 PNG 图标（256/128/64/48/32/16）
        int[] sizes = { 256, 128, 64, 48, 32, 16 };
        var pngs = new System.Collections.Generic.List<byte[]>();

        foreach (int s in sizes)
        {
            using var bmp = new Bitmap(s, s);
            using (var g = Graphics.FromImage(bmp))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(img, 0, 0, s, s);
            }
            using var ms = new MemoryStream();
            bmp.Save(ms, ImageFormat.Png);
            pngs.Add(ms.ToArray());
        }

        // 构建 ICO 文件（PNG 格式）
        using (var fs = new FileStream(outIco, FileMode.Create))
        using (var bw = new BinaryWriter(fs))
        {
            bw.Write((ushort)0); // reserved
            bw.Write((ushort)1); // type = icon
            bw.Write((ushort)sizes.Length); // count

            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                int s = sizes[i];
                bw.Write((byte)(s == 256 ? 0 : s)); // width
                bw.Write((byte)(s == 256 ? 0 : s)); // height
                bw.Write((byte)0); // colors
                bw.Write((byte)0); // reserved
                bw.Write((ushort)1); // planes
                bw.Write((ushort)32); // bitcount
                bw.Write(pngs[i].Length); // size
                bw.Write(offset); // offset
                offset += pngs[i].Length;
            }
            foreach (var png in pngs) bw.Write(png);
        }

        Console.WriteLine($"已生成: {outIco}");
        Console.WriteLine($"大小: {new FileInfo(outIco).Length} 字节");
    }
}
