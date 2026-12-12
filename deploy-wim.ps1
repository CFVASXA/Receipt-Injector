# Deploy Windows 11 to VHD via DISM (bypass UEFI ISO boot issue)
$ErrorActionPreference = "Stop"

$vmName   = "Win11Test"
$vhdxPath = "E:\VM\Win11Test.vhdx"
$isoPath  = "E:\C++\minigameappbase\win11-ent.iso"

Write-Output "=== 1. Stop VM ==="
Stop-VM -Name $vmName -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Output "=== 2. Mount ISO ==="
$d = Mount-DiskImage -ImagePath $isoPath -PassThru
Start-Sleep -Seconds 2
$isoDrive = ($d | Get-Volume).DriveLetter
Write-Output "ISO drive: $isoDrive"

Write-Output "=== 3. Mount VHD ==="
Mount-VHD -Path $vhdxPath
Start-Sleep -Seconds 2

$disk = Get-Disk | Where-Object { $_.BusType -eq "File Backed Virtual" } | Sort-Object Number | Select-Object -Last 1
if (-not $disk) { throw "VHD disk not found" }
Write-Output ("VHD disk number: " + $disk.Number)

Write-Output "=== 4. Initialize GPT + partitions ==="
if ($disk.PartitionStyle -ne "GPT") {
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
}

# EFI partition (260MB FAT32)
$efi = New-Partition -DiskNumber $disk.Number -Size 260MB -AssignDriveLetter
Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel "System" -Confirm:$false | Out-Null
$efiLetter = ($efi | Get-Partition | Get-Volume).DriveLetter
Write-Output "EFI partition: $efiLetter"

# MSR partition (16MB, no letter)
New-Partition -DiskNumber $disk.Number -Size 16MB -GptType "{e3c9e316-0b5c-4db8-817d-f92df00215ae}" | Out-Null

# Primary partition (rest, NTFS)
$primary = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $primary -FileSystem NTFS -NewFileSystemLabel "Windows" -Confirm:$false | Out-Null
$primaryLetter = ($primary | Get-Partition | Get-Volume).DriveLetter
Write-Output "Primary partition: $primaryLetter"

Write-Output "=== 5. DISM apply install.wim (this takes 10-20 min) ==="
& "C:\Windows\System32\Dism.exe" /Apply-Image /ImageFile:"$isoDrive`:\sources\install.wim" /Index:1 /ApplyDir:"$primaryLetter`:\" /Compact
if ($LASTEXITCODE -ne 0) { throw "DISM apply failed: $LASTEXITCODE" }

Write-Output "=== 6. bcdboot (UEFI boot files) ==="
& "$primaryLetter`:\Windows\System32\bcdboot.exe" "$primaryLetter`:\Windows" /s "$efiLetter`:" /f UEFI
if ($LASTEXITCODE -ne 0) { throw "bcdboot failed: $LASTEXITCODE" }

Write-Output "=== 7. Dismount VHD + ISO ==="
Dismount-VHD -Path $vhdxPath
Dismount-DiskImage -ImagePath $isoPath -ErrorAction SilentlyContinue

Write-Output "=== 8. Remove DVD, boot from VHD ==="
Get-VMDvdDrive -VMName $vmName | Remove-VMDvdDrive -ErrorAction SilentlyContinue
Start-VM -VMName $vmName

Write-Output "=== DONE: VM deployed and started ==="
