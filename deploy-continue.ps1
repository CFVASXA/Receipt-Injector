# Continue: DISM apply without /Compact + bcdboot
$ErrorActionPreference = "Stop"

$vhdxPath = "E:\VM\Win11Test.vhdx"
$isoPath  = "E:\C++\minigameappbase\win11-ent.iso"

# ISO drive (should still be mounted as G)
$isoDrive = "G"

Write-Output "=== DISM apply (no compact) ==="
& "C:\Windows\System32\Dism.exe" /Apply-Image /ImageFile:"$isoDrive`:\sources\install.wim" /Index:1 /ApplyDir:"J:\"
if ($LASTEXITCODE -ne 0) { throw "DISM apply failed: $LASTEXITCODE" }

Write-Output "=== bcdboot ==="
& "J:\Windows\System32\bcdboot.exe" "J:\Windows" /s "I:" /f UEFI
if ($LASTEXITCODE -ne 0) { throw "bcdboot failed: $LASTEXITCODE" }

Write-Output "=== Dismount VHD + ISO ==="
Dismount-VHD -Path $vhdxPath
Dismount-DiskImage -ImagePath $isoPath -ErrorAction SilentlyContinue

Write-Output "=== Start VM ==="
Start-VM -VMName "Win11Test"

Write-Output "=== DONE ==="
