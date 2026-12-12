#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把还原出的 .sys 驱动文件生成为 C# 内嵌资源 .cs（格式对齐 IntelDriverResource.cs）"""
import os

def gen(sys_path, cs_path, class_name):
    with open(sys_path, 'rb') as f:
        data = f.read()
    lines = []
    lines.append(f"// {os.path.basename(sys_path)} embedded resource (auto-generated)")
    lines.append("namespace Receipt {")
    lines.append(f"    public static class {class_name} {{")
    lines.append(f"        public static readonly byte[] Driver = new byte[{len(data)}] {{")
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hexes = ', '.join('0x%02X' % b for b in chunk)
        lines.append("            " + hexes + ",")
    lines.append("        };")
    lines.append("    }")
    lines.append("}")
    with open(cs_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print(f"{os.path.basename(sys_path)} ({len(data)} bytes) -> {os.path.basename(cs_path)}")

base = "E:/C++/minigameappbase/injector-gui"
gen(f"{base}/drivers/RTCore64.sys",   f"{base}/RTCore64Resource.cs",   "RTCore64Resource")
gen(f"{base}/drivers/dbutildrv2.sys", f"{base}/DellDBUtilResource.cs", "DellDBUtilResource")
print("done")
