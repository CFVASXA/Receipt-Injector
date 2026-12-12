@echo off
cd /d C:\mgbase
echo [TEST] Starting > run-test-console.log
schtasks /create /f /tn mgtest /tr "C:\mgbase\Receipt.exe --selftest C:\mgbase\ReceiptDriver.sys" /sc once /rl highest >> run-test-console.log 2>&1
schtasks /run /tn mgtest >> run-test-console.log 2>&1
:wait
timeout /t 3 /nobreak > nul
if not exist test-result.log goto wait
echo [TEST] Done >> run-test-console.log
