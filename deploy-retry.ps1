# Clean retry: format J, DISM apply (no compact), bcdboot, boot VM
$ErrorActionPreference = "Stop"

Write-Output "=== Format J ==="
Format-Volume -DriveLetter J -FileSystem NTFS -NewFileSystemLabel "Windows" -Confirm:$false | Out-Null
Write-Output "J formatted"

Write-Output "=== DISM apply (G -> J, no compact) ==="
& "C:\Windows\System32\Dism.exe" /Apply-Image /ImageFile:"G:\sources\install.wim" /Index:1 /ApplyDir:"J:\"
if ($LASTEXITCODE -ne 0) { throw "DISM apply failed: $LASTEXITCODE" }

Write-Output "=== bcdboot ==="
& "J:\Windows\System32\bcdboot.exe" "J:\Windows" /s "I:" /f UEFI
if ($LASTEXITCODE -ne 0) { throw "bcdboot failed: $LASTEXITCODE" }

Write-Output "=== Dismount VHD + ISO ==="
Dismount-VHD -Path "E:\VM\Win11Test.vhdx"
Dismount-DiskImage -ImagePath "E:\C++\minigameappbase\win11-ent.iso" -ErrorAction SilentlyContinue

Write-Output "=== Start VM ==="
Start-VM -VMName "Win11Test"

Write-Output "=== DONE ==="
