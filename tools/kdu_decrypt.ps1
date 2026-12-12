# KDU .bin 驱动解密还原工具
# 链路：.bin -> XOR(0xF62E6CE0, 逐字节 _rotl) -> msdelta ApplyDeltaB(RAW) -> 原始 .sys
$ErrorActionPreference = "Stop"

$src = @"
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class KduDecrypt
{
    [StructLayout(LayoutKind.Sequential)]
    public struct DELTA_INPUT { public IntPtr lpcStart; public IntPtr uSize; public bool Editable; }
    [StructLayout(LayoutKind.Sequential)]
    public struct DELTA_OUTPUT { public IntPtr lpStart; public IntPtr uSize; }

    [DllImport("msdelta.dll", SetLastError = true)]
    private static extern bool ApplyDeltaB(long fileType, DELTA_INPUT lpSource, DELTA_INPUT lpDelta, ref DELTA_OUTPUT lpTarget);
    [DllImport("msdelta.dll", SetLastError = true)]
    private static extern bool DeltaFree(IntPtr lpMemory);

    static uint RotL(uint v, int n) { return (v << n) | (v >> (32 - n)); }

    public static byte[] Decode(byte[] data, uint key)
    {
        byte[] buf = (byte[])data.Clone();
        uint k = key;
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = (byte)(buf[i] ^ (byte)(k & 0xFF));
            k = RotL(k, 1);
        }
        return buf;
    }

    public static byte[] Decompress(byte[] delta)
    {
        IntPtr pin = Marshal.AllocHGlobal(delta.Length);
        Marshal.Copy(delta, 0, pin, delta.Length);
        DELTA_INPUT di = new DELTA_INPUT { lpcStart = pin, uSize = (IntPtr)delta.Length, Editable = false };
        DELTA_INPUT src = new DELTA_INPUT { lpcStart = IntPtr.Zero, uSize = IntPtr.Zero, Editable = false };
        DELTA_OUTPUT outp = new DELTA_OUTPUT { lpStart = IntPtr.Zero, uSize = IntPtr.Zero };
        bool ok = ApplyDeltaB(1, src, di, ref outp); // DELTA_FILE_TYPE_RAW = 1
        if (!ok)
        {
            int err = Marshal.GetLastWin32Error();
            Marshal.FreeHGlobal(pin);
            throw new Exception("ApplyDeltaB failed, win32err=" + err);
        }
        byte[] result = new byte[(long)outp.uSize];
        Marshal.Copy(outp.lpStart, result, 0, result.Length);
        DeltaFree(outp.lpStart);
        Marshal.FreeHGlobal(pin);
        return result;
    }

    public static byte[] Process(byte[] data)
    {
        return Decompress(Decode(data, 0xF62E6CE0));
    }
}
"@

Add-Type -TypeDefinition $src

function Convert-KduBin {
    param([string]$InFile, [string]$OutFile)
    $bytes = [System.IO.File]::ReadAllBytes($InFile)
    $raw = [KduDecrypt]::Process($bytes)
    [System.IO.File]::WriteAllBytes($OutFile, $raw)
    $head = ($raw[0..1] | ForEach-Object { $_.ToString("X2") }) -join ' '
    Write-Output ("{0} -> {1}  ({2} bytes, head: {3})" -f (Split-Path $InFile -Leaf), (Split-Path $OutFile -Leaf), $raw.Length, $head)
}

$drvDir = "E:/C++/minigameappbase/opensource/KDU/Source/Utils/DBPACK/drv"
$outDir = "E:/C++/minigameappbase/injector-gui/drivers"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$map = @{
    "RTCore64.bin"     = "RTCore64.sys"
    "dbutildrv2.bin"   = "dbutildrv2.sys"
    "DbUtil2_3.bin"    = "dbutil_2_3.sys"
    "iQVM64.bin"       = "iqvw64e.sys"
}

foreach ($k in $map.Keys) {
    $in = Join-Path $drvDir $k
    $out = Join-Path $outDir $map[$k]
    Convert-KduBin -InFile $in -OutFile $out
}

Write-Output "=== 完成 ==="
