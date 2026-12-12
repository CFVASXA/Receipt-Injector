# IntelDriver.sys（iqvw64e.sys）逆向 — 源码级伪代码

> CVE-2015-2291 · Intel NAL 驱动
> 原始文件：`receipt-cpp/resources/IntelDriver.sys`（34568 字节）
> ImageBase: 0x10000 · EntryPoint: 0x5d2200 · Subsystem: NT native

## 一、PE 概览

| 节 | VMA | 大小 | 说明 |
|----|-----|------|------|
| .text | 0x11000 | 0x4615 | 核心代码（含 DriverUnload/DeviceControl） |
| .rdata | 0x16000 | 0x7c0 | 只读数据（字符串、导入表） |
| .data | 0x17000 | 0x200 | 可写数据（全局状态） |
| .pdata | 0x5e1000 | 0x408 | 异常表 |
| INIT | 0x5e2000 | 0x7a8 | DriverEntry（INIT 节，加载后可丢弃） |
| .rsrc | 0x5e3000 | 0x3f8 | 版本资源 |

## 二、导入表（关键内核 API）

```
ntoskrnl.exe:
  IoCreateDevice, IoDeleteDevice
  IoCreateSymbolicLink, IoDeleteSymbolicLink
  MmGetPhysicalAddress, MmMapIoSpace, MmUnmapIoSpace
  MmMapLockedPagesSpecifyCache, MmUnmapLockedPages
  RtlInitUnicodeString, KeWaitForSingleObject
  IoBuildSynchronousFsdRequest, ZwClose, ZwEnumerateValueKey, ZwOpenKey
  IoGetDeviceObjectPointer, IoGetDeviceInterfaces
  ObReferenceObjectByPointer
HAL.dll:
  KeStallExecutionProcessor
```

## 三、DriverEntry 反汇编还原（0x5e2000 起）

```c
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    DbgPrint("\nNal Windows Driver Loaded -- Compiled %s %s\n", "Nov 14 2013", "07:22:40");

    // 清零全局状态（0x17120 处，256 个 0x110 字节的条目，PCI 设备上下文池）
    memset(g_PciCtx, 0, sizeof(g_PciCtx));   // 0x100 个 0x110 字节

    // 设置分发函数表
    DriverObject->DriverUnload                         = DriverUnload;      // [rbx+0x68] = 0x11010
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DriverCreate;      // [rbx+0x70] = 0x11090
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DriverClose;       // [rbx+0x80] = 0x110f0
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl;// [rbx+0xe0] = 0x11150

    // 创建设备对象
    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, L"\\Device\\Nal");
    PDEVICE_OBJECT devObj;
    NTSTATUS st = IoCreateDevice(DriverObject, 0x18, &devName,
                                 FILE_DEVICE_UNKNOWN, 0, FALSE, &devObj);
    if (!NT_SUCCESS(st)) {
        DbgPrint("Nal Windows DriverIoCreateDevice failed. Status = 0x%0x\n", st);
        return STATUS_UNSUCCESSFUL;   // 0xC0000001
    }

    // 创建符号链接
    UNICODE_STRING linkName;
    RtlInitUnicodeString(&linkName, L"\\DosDevices\\Nal");
    IoCreateSymbolicLink(&linkName, &devName);
    return STATUS_SUCCESS;
}
```

**关键事实**：设备名 = `\Device\Nal`，符号链接 = `\DosDevices\Nal`，用户态打开 `\\.\Nal`。

## 四、DriverUnload 反汇编还原（0x11010）— 关键

```c
VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    DbgPrint("Nal Windows Driver Unload: Starting\n");

    UNICODE_STRING link;
    RtlInitUnicodeString(&link, L"\\??\\Nal");   // 注意用 \??\Nal
    IoDeleteSymbolicLink(&link);

    if (DriverObject->DeviceObject)              // [rbx+8] 判空！
        IoDeleteDevice(DriverObject->DeviceObject);
    else
        DbgPrint("Nal Windows Driver Unload: IoDeleteDevice NOT called: NULL DeviceObject\n");

    DbgPrint("Nal Windows Driver Unload: Leaving...\n");
}
```

**反汇编证据**（0x11042-0x11049）：
```
0x11042  mov rcx, qword [rbx + 8]      ; DeviceObject
0x11046  test rcx, rcx
0x11049  je 0x11063                    ; 为空则跳过 IoDeleteDevice
0x1104b  call IoDeleteDevice
```

**结论**：这个版本的 iqvw64e.sys 的 DriverUnload **已经做了 DeviceObject 判空保护**，不会 `IoDeleteDevice(NULL)` 蓝屏。
- 之前"Intel 驱动卸载必然蓝屏"的判断，**在这个具体二进制上不成立**。
- 但这仍不意味着可以随意卸载：卸载是安全路径，但会破坏已建立的能力链（设备被删后无法复用）。

## 五、DriverDeviceControl 反汇编还原（0x11150）— IOCTL 分发表

```c
NTSTATUS DriverDeviceControl(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION irpSp = irp->Tail.Overlay.CurrentStackLocation;
    PVOID inBuf = irpSp->Parameters.DeviceIoControl.Type3InputBuffer; // [rax+0x20]
    ULONG ioctl = irpSp->Parameters.DeviceIoControl.IoControlCode;     // [rax+0x18]

    if (!inBuf) {
        DbgPrint("NalDeviceControl: InputBuffer was NULL\n");
        return STATUS_INVALID_DEVICE_REQUEST; // 0xC000000D
    }

    switch (ioctl) {
    case 0x80862013: return fcn_13fa0(inBuf);
    case 0x8086200F: return fcn_11330(inBuf);
    case 0x8086200B: return fcn_11a60(inBuf);
    case 0x80862007: return fcn_113c0(inBuf);   // ← 主分发器（MemCopy 等）
    default:
        DbgPrint("Nal Windows DriverDeviceControl: Invalid IOCTL code 0x%0x\n", ioctl);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}
```

## 六、主分发器 fcn_113c0（IOCTL 0x80862007）— 59 个 case

`fcn_113c0` 是一个 switch 分发器，`[inBuf]`（第一个 qword）作为 case 号：

```c
NTSTATUS NalDispatch(PVOID p)   // p = SystemBuffer
{
    ULONG64 caseNumber = *(ULONG64*)p;
    if (caseNumber < 1 || caseNumber > 59) return STATUS_INVALID_PARAMETER;
    switch (caseNumber) {
        case 0x33:  // 51 = MemCopy（任意内核读写核心）
            // memcpy(dest=[p+0x18], src=[p+0x10], len=[p+0x20])
            NalMemcpy(*(ULONG64*)(p+0x18), *(ULONG64*)(p+0x10), *(ULONG64*)(p+0x20));
            break;
        case 0x25:  // 37 = GetPhysicalAddress（虚拟→物理）
            // 返回物理地址到 [p+0x10]
            *(ULONG64*)(p+0x10) = MmGetPhysicalAddress(*(PVOID*)(p+0x18));
            break;
        // ... 其余 57 个 case 为 PCI 设备管理（读/写 PCI 配置空间、枚举设备等）
    }
}
```

### MemCopy 的 memcpy 语义确认（fcn_142b0）

```c
// 标准 memcpy(dest=rcx, src=rdx, len=r8)，逐字节/逐字/逐双字/逐qword 复制
// 证据：mov al,[rdx+rcx]; mov [rcx],al  ← 从 src 读，写 dest
```

### 请求结构体真实布局（对齐 C# COPY_MEMORY_BUFFER_INFO）

```
offset 0x00: ULONG64 case_number      = 0x33
offset 0x08: ULONG64 reserved
offset 0x10: ULONG64 source           → 驱动读作 src（rdx）
offset 0x18: ULONG64 destination      → 驱动读作 dest（rcx）
offset 0x20: ULONG64 length           → 驱动读作 len（r8）
```

**结论**：C# 端 `COPY_MEMORY_BUFFER_INFO` 的 source/destination/length 偏移**完全正确**，MemCopy 协议一致。

## 七、GetPhysicalAddress 确认

case 0x25 (37) → `fcn_12010`：
```c
ULONG64 fcn_12010(PVOID vaddr) {
    if (!vaddr) return 0;
    return MmGetPhysicalAddress(vaddr).QuadPart;  // 直接 jmp MmGetPhysicalAddress
}
```
输入虚址在 `[p+0x18]`，输出物理地址到 `[p+0x10]`。

C# 端 `GetPhysicalAddress`（case 0x25，address_to_translate 在 offset 0x18，返回 return_physical_address 在 offset 0x10）**一致**。

## 八、MapIoSpace / UnmapIoSpace 的 case 号

- `MmMapIoSpace` 被 `fcn_129c0` 和 `fcn_12ac0` 调用。
- `fcn_12ac0` 是 **case 25 (0x19)** 调用的。
- case 25 (0x19) = MapIoSpace（带 PCI BAR 处理），case 26 (0x1A) = UnmapIoSpace。

C# 端 `MapIoSpace` case=0x19、`UnmapIoSpace` case=0x1A，**一致**。

> 注：这两个 case 的实际函数 `fcn_12ac0`/`fcn_121c0` 逻辑较复杂，带 PCI 配置空间校验（特征值 0xc86a8004），非简单"物理→映射"包装。但 case 号本身与 C# 端一致，协议可工作。

## 九、总结

| 项目 | 结论 |
|------|------|
| 设备名 | `\\.\Nal` 匹配 ✅ |
| DriverUnload 蓝屏 | 已判空，不蓝屏 ✅ |
| MemCopy 协议 | 一致 ✅ |
| GetPhysicalAddress | 一致 ✅ |
| MapIoSpace/UnmapIoSpace case | 一致 ✅ |

**IntelDriver 本身无 bug，C# 端协议完全正确。** 唯一要注意的是卸载语义（卸载会删设备，破坏能力链），已在 `KernelRwProviderBase.Unload()` 里用"不碰服务"规避。
