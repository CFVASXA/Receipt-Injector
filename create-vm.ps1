# Create Windows 11 test VM for isolated driver testing
$ErrorActionPreference = "Stop"

$vmName   = "Win11Test"
$isoPath  = "E:\C++\minigameappbase\win11-ent.iso"
$vmRoot   = "E:\VM"
$vhdxPath = "$vmRoot\Win11Test.vhdx"

Write-Output "=== Create VM $vmName ==="
New-VM -Name $vmName -MemoryStartupBytes 4GB -BootDevice VHD -Path $vmRoot -Generation 2 -NewVHDPath $vhdxPath -NewVHDSizeBytes 60GB

Write-Output "=== Configure 2 vCPU + dynamic memory ==="
Set-VMProcessor -VMName $vmName -Count 2
Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $true -MinimumBytes 2GB -MaximumBytes 8GB

Write-Output "=== Mount ISO ==="
Add-VMDvdDrive -VMName $vmName -Path $isoPath

Write-Output "=== Set DVD as first boot device ==="
$dvd = Get-VMDvdDrive -VMName $vmName
Set-VMFirmware -VMName $vmName -FirstBootDevice $dvd

Write-Output "=== Disable Secure Boot (for unsigned driver testing) ==="
Set-VMFirmware -VMName $vmName -EnableSecureBoot Off

Write-Output "=== Start VM ==="
Start-VM -VMName $vmName

Write-Output "VM created and started."
Write-Output "Check status: Get-VM -Name $vmName"
Write-Output "Connect console: vmconnect.exe localhost $vmName"
