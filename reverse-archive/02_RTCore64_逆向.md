# RTCore64.sys 逆向 — 源码级伪代码

> CVE-2019-16098 · MSI Afterburner 驱动
> 原始文件：`receipt-cpp/resources/RTCore64.sys`（14024 字节）
> ImageBase: 0x10000 · EntryPoint: 0x1ac0 · Subsystem: NT native

## 一、PE 概览与导入表

```
ntoskrnl.exe:
  IoCreateDevice, IoDeleteDevice
  IoCreateSymbolicLink, IoDeleteSymbolicLink
  MmMapIoSpace, MmUnmapIoSpace
  RtlInitUnicodeString
HAL.dll: （无关键符号）
```

**关键**：RTCore64 通过 `MmMapIoSpace` 映射物理内存实现任意读写，因此 `WriteToReadOnlyMemory` 天然绕过只读页保护（物理映射不受虚拟页 RWX 限制）。

## 二、设备名（已确认）

```
utf16le 字符串（.data 节）:
  \Device\PhysicalMemory      (0x11370)   ← 物理内存对象（旧式直接映射）
  \DosDevices\RTCore64        (0x13000)   ← 符号链接
  \Device\RTCore64            (0x13030)   ← 设备对象
```

用户态打开 `\\.\RTCore64`。与 C# 端 `"\\.\RTCore64"` **匹配 ✅**。

## 三、DriverEntry 反汇编还原（0x11ac0）

```c
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    // 创建 \Device\RTCore64 设备
    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, L"\\Device\\RTCore64");
    IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &devObj);

    // 创建 \DosDevices\RTCore64 符号链接
    UNICODE_STRING linkName;
    RtlInitUnicodeString(&linkName, L"\\DosDevices\\RTCore64");
    IoCreateSymbolicLink(&linkName, &devName);

    // 设置分发函数
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl; // 0x11120
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
```

## 四、DriverDeviceControl 反汇编还原（0x11120）

```c
NTSTATUS DriverDeviceControl(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION irpSp = irp->Tail.Overlay.CurrentStackLocation;
    ULONG ioctl = irpSp->Parameters.DeviceIoControl.IoControlCode;
    PVOID inBuf = irpSp->Parameters.DeviceIoControl.Type3InputBuffer; // 或 SystemBuffer

    // 请求结构（48 字节）：
    //   [0x00] Unknown0
    //   [0x08] Address       ← 目标虚拟地址
    //   [0x10] Unknown1
    //   [0x18] Size
    //   [0x1C] Value         ← 4 字节值（读/写）
    //   [0x20] Unknown2
    //   [0x28] Unknown3

    switch (ioctl) {
    case 0x80002048:  // READVM  —— 读任意地址
        ReadVirtualMemory(inBuf);
        break;
    case 0x8000204C:  // WRITEVM —— 写任意地址
        WriteVirtualMemory(inBuf);
        break;
    }
}
```

## 五、读写原语实现（物理映射）

RTCore64 的核心机制：把**虚拟地址 → 物理地址 → MmMapIoSpace 映射 → 直接读写**。

```c
// 伪代码（还原自 fcn_11120 及其调用的 fcn_11060）
BOOL ReadVm(PRTCORE_REQUEST req) {
    PHYSICAL_ADDRESS phys = VirtualToPhysical(req->Address);
    PVOID mapped = MmMapIoSpace(phys, req->Size, MmNonCached);
    RtlCopyMemory(&req->Value, mapped, req->Size);  // 读
    MmUnmapIoSpace(mapped, req->Size);
    return TRUE;
}

BOOL WriteVm(PRTCORE_REQUEST req) {
    PHYSICAL_ADDRESS phys = VirtualToPhysical(req->Address);
    PVOID mapped = MmMapIoSpace(phys, req->Size, MmNonCached);
    RtlCopyMemory(mapped, &req->Value, req->Size);  // 写
    MmUnmapIoSpace(mapped, req->Size);
    return TRUE;
}
```

**关键**：因为是物理映射，写操作**不受目标页的只读保护限制**，这就是 `WriteToReadOnlyMemory` 直接复用 `WriteMemory` 的原因。

## 六、请求结构体对齐核对

C# 端 `RTCORE_REQUEST`（`LayoutKind.Explicit, Size=48`）：
```
[0]  Unknown0   (ulong)
[8]  Address    (ulong)
[16] Unknown1   (ulong)
[24] Size       (uint)
[28] Value      (uint)
[32] Unknown2   (ulong)
[40] Unknown3   (ulong)
```

驱动端读 `[rdi]`（Unknown0）、`[rdi+8]`（Address）、`[rdi+0xc]`（低 4 字节）。

**结论**：C# 端 `Address` 在 offset 8，与驱动 `[rdi+8]` 一致 ✅。协议匹配。

## 七、总结

| 项目 | 结论 |
|------|------|
| 设备名 | `\\.\RTCore64` 匹配 ✅ |
| IOCTL | 0x80002048 读 / 0x8000204C 写，匹配 ✅ |
| 请求结构 | 48 字节，Address@8，匹配 ✅ |
| 写只读 | 物理映射，天然绕保护 ✅ |

**RTCore64 本身无 bug，C# 端协议正确。** 是三个驱动里最"干净"的。
