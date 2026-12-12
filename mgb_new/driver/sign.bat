@echo off
setlocal
set SDK=C:\Program Files (x86)\Windows Kits\10
set BIN=%SDK%\bin\10.0.19041.0\x64
set PATH=%BIN%;%PATH%
cd /d "E:\C++\minigameappbase\mgb_new\driver"

makecert -r -pe -ss My -n "CN=Receipt XEI-Studio" -a sha256 -len 2048 ReceiptDriver.cer
echo makecert exit=%errorlevel%

signtool sign /s My /n "Receipt XEI-Studio" /fd sha256 /v /t http://timestamp.digicert.com ReceiptDriver.sys
echo sign exit=%errorlevel%
