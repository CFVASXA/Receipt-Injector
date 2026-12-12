# Receipt — Windows 进程注入与内核驱动工具

Receipt 是一个 Windows x64 进程注入与内核驱动研究工具，由 C#（WPF GUI）+ C（内核驱动）组成。提供 26 种 DLL 注入方法、完整的隐藏/混淆/痕迹抹除能力，以及基于 BYOVD 漏洞驱动的内核级注入与驱动手动映射。

## 架构

```
Receipt.exe / Receipt.dll     — C# WPF 图形界面（net8.0-windows）
ReceiptDriver.sys             — C 内核驱动（WDK 编译，反射式手动映射加载）
```

驱动加载走 **BYOVD（Bring Your Own Vulnerable Driver）** 链：内嵌 3 个漏洞驱动（Intel iqvw64e.sys / RTCore64.sys / Dell dbutildrv2.sys），依次回退加载，任一成功即取得内核任意读写，再用 `KernelMapper` 手动映射 `ReceiptDriver.sys` 到内核（绕过签名验证，反射式加载不落盘、不入模块列表）。

## 功能清单

### 一、DLL 注入（26 种）

| 类别 | 方法 |
|------|------|
| 经典 | CreateRemoteThread + LoadLibraryW |
| 反射式 | ManualMap 手动映射 / RDI |
| 模块践踏 | Module Stomping / DLL Hollowing |
| APC 系 | APC Queue / Early Bird / AtomBombing / Gadget APC / 内核 APC |
| 线程劫持 | Thread Hijacking / Waiting Thread Hijacking |
| 映射注入 | Section Mapping |
| 钩子/通知 | SetWindowsHookEx / DLL Notification / 内核回调 |
| 执行流嫁接 | Entry Point Injection / LdrShuffle / DLL Blocking (Ruy-Lopez) |
| 进程操纵 | Process Hollowing / PPID Spoofing |
| 无线程/函数践踏 | Threadless Injection / Function Stomping |
| 前沿原语 | Direct Syscall 注入 / Indirect Syscall / 内核 APC Thunkless / wow64log 重解析 / KnownDlls 全局 Patch / Hook ZwMapView |
| 白利用加载 | Proxy DLL / 搜索顺序劫持 |

### 二、隐藏

- 反射式驱动加载（不落盘、不入模块列表）
- PEB 模块链表摘除（Module Unlinking）
- 模块践踏 / 代理 DLL / 侧加载（合法外壳）
- W→X 权限翻转（消除 RWX 页特征）
- 进程伪装（注入可信进程、PPID Spoofing）
- 驱动隐藏（只读探测 PsLoadedModuleList 可见性）

### 三、混淆

- API Hashing（djb2/ROR13/CRC32）、逐字符构造
- 字符串/常量加密、算术混淆
- Call Stack Spoofing（合成栈帧）
- Direct Syscall / Indirect Syscall（64 位 ntdll 直调）
- NTDLL Unhooking
- AMSI Patch / ETW Patch（遥测静默）
- Sleep Obfuscation

### 四、痕迹抹除

- 文件安全覆写删除、延迟删除（PendingFileRenameOperations）
- 时间戳抹除（Timestomping）
- 文件系统日志（USN Journal 删除/缩小、setZeroData）
- 事件日志（整体清除 / 单条 evtx 篡改）
- 执行痕迹（Prefetch 删除、Amcache/ShimCache 干扰、SRUM 清除）
- 注册表/Shell（RunMRU、TypedPaths、Recent、Shellbag 清理、禁用 LastAccess）
- ADS 清除/覆写
- 内存残留（RDI 自清理、PEB 条目摘除、FreeLibrary 卸载）

### 五、驱动层补充

**驱动注入**
- 内核 APC（KeInitializeApc + KeInsertQueueApc → LoadLibraryW）
- Early Bird（PsSetLoadImageNotifyRoutine 在 ntdll 加载早期注入）
- Thunk（Section 映射 W→X + 内核 APC）
- Thunkless（x64 直指 LdrLoadDll 绕过 CFG）
- wow64log.dll 重解析（IoReplaceFileObjectName）
- KnownDlls 全局 Patch（Inline Hook CreateThread → LoadLibrary）

**驱动隐藏**
- 反射式加载（不入 PsLoadedModuleList）
- CmRegisterCallback 回调式隐身（拦截自身服务键查询）

**驱动混淆**
- 字符串 XOR 加密 + 运行时解密
- 反射式加载避开文件落地与注册检测

**驱动抹除**
- 反射式内存擦除（擦 PE 头/加载器存根）
- 完成后自清理（CleanupAll 注销全部回调 + 恢复 inline hook）

## 构建

### 前置

- Windows 10/11 x64
- .NET 8 SDK
- Visual Studio（含 MSVC + Windows SDK/DDK）

### 驱动编译

```
cd driver
build_driver.bat        # 用 MSVC /kernel 编译 ReceiptDriver.sys（/GS- 适配手动映射）
```

`build_driver.bat` 里的 `MSVC` / `SDK` 路径按本机环境调整。

### GUI 编译

```
cd injector-gui
dotnet publish -c Release -r win-x64 --self-contained true -o bin/publish-final
```

## 运行

1. 以**管理员身份**运行 `Receipt.exe`。
2. 加载驱动（BYOVD 回退链自动尝试 Intel NAL → RTCore64 → Dell DBUtil）。
3. 选择目标进程与注入方法，加载 DLL。

> Win11 默认启用「Microsoft 易受攻击驱动阻止列表」，会拦截 BYOVD 漏洞驱动（错误码 1275）。需在关闭阻止列表的测试环境（或虚拟机）中运行。

## 目录结构

```
injector-gui/             C# WPF GUI
  Injection/              26 种注入方法实现（IInjectMethod 接口 + 注册表）
  KernelMapper.cs         内核手动映射器
  KernelRwChain.cs        BYOVD 回退链
  IntelNalProvider.cs     Intel iqvw64e.sys provider（内嵌）
  RTCore64Provider.cs     RTCore64.sys provider
  DellDBUtilProvider.cs   Dell dbutildrv2.sys provider
  Driver.cs               驱动通信（IOCTL）
  Evasion.cs / Cloak.cs / Forensics.cs   混淆/隐藏/抹除
  Logger.cs               双通道日志（UI + 文件落盘）
driver/                   C 内核驱动
  ReceiptDriver.c         驱动源码（16 个 IOCTL）
  build_driver.bat        驱动编译脚本
```

## License

MIT
