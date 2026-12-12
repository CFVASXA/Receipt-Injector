# verify-vtx-real.ps1 - Receipt VT-x 真机验证前置检查 + 引导
# 用法: powershell -NoProfile -ExecutionPolicy Bypass -File verify-vtx-real.ps1
# 目标: 验证 VMLAUNCH / EPT / MTF 全链路（当前驱动需在裸机、无 Hyper-V 环境运行）
$ErrorActionPreference = 'SilentlyContinue'

Write-Host "======================================================"
Write-Host " Receipt VT-x 真机验证脚本"
Write-Host " 目标: VMLAUNCH / EPT / MTF 全链路"
Write-Host "======================================================"
Write-Host ""

# 1. 管理员权限
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ("[1/5] 管理员权限 ......... " + $(if($isAdmin){"OK"}else{"FAIL - 请以管理员运行"}))

# 2. hypervisorlaunchtype
$hltLine = (bcdedit /enum {current} | Select-String "hypervisorlaunchtype").Line
$hltOff = ($null -eq $hltLine) -or ($hltLine -match "off")
Write-Host ("[2/5] Hyper-V hypervisor .. " + $(if($hltLine){$hltLine.Trim()}else{"(未设置=off)"}))

# 3. Hyper-V 服务
$vmms = (Get-Service vmms -EA SilentlyContinue).Status
$vmcompute = (Get-Service vmcompute -EA SilentlyContinue).Status
Write-Host ("[3/5] Hyper-V 服务 ........ vmms=$vmms vmcompute=$vmcompute")

# 4. HVCI / 内核隔离（会拦截 BYOVD 驱动加载）
$hvci = (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -EA SilentlyContinue).SecurityServicesRunning
Write-Host ("[4/5] HVCI(内核隔离) ...... " + $(if($hvci){"运行中(需关闭)"}else{"未运行 OK"}))

# 5. 结论
Write-Host ("[5/5] 结论")
Write-Host ""
if (-not $hltOff) {
    Write-Host ">>> 当前 Hyper-V hypervisor 已启用，VMX 被占用，无法执行 VMLAUNCH。"
    Write-Host ">>> 关闭 Hyper-V（任选其一，然后重启）："
    Write-Host "    方式A(推荐,可恢复): bcdedit /set hypervisorlaunchtype off"
    Write-Host "    方式B(彻底):        dism /online /disable-feature /featurename:Microsoft-Hyper-V-All /norestart"
    Write-Host "    然后: shutdown /r /t 0"
    Write-Host ""
    Write-Host ">>> 重启后重新运行本脚本。"
} else {
    Write-Host ">>> 环境就绪（Hyper-V 已关）。请按以下顺序验证："
    Write-Host "    1) 自检确认 VMX 可见: Receipt.exe --selftest"
    Write-Host "       预期 vT 探测: VMX=1 启用=1 已在VM=0 vendor=空"
    Write-Host "    2) Receipt GUI -> 硬件虚拟化 页:"
    Write-Host "       探测(VMX=1 启用=1 EPT=1) -> 启动(日志: N/N 核进入 VMX root)"
    Write-Host "       -> 状态(running=1 activeCores=N) -> 隐藏页 -> 停止(日志: 已停止)"
    Write-Host "    3) 蓝屏风险: VMLAUNCH 是内核态操作，驱动若有缺陷可能蓝屏。"
    Write-Host "       建议先在可嵌套虚拟化的测试机/VM 上验证。"
    Write-Host ""
    Write-Host ">>> 恢复 Hyper-V(如需): bcdedit /set hypervisorlaunchtype auto"
}
Write-Host ""
Write-Host "======================================================"
