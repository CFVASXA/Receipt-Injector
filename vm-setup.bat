@echo off
rem ============================================================
rem  Receipt VM Setup - run inside the VM as Administrator
rem  Purpose: make the VM permissive for unsigned/BYOVD driver testing
rem ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and "Run as administrator".
    pause
    exit /b 1
)

echo [1/5] Disable UAC...
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 0 /f >nul

echo [2/5] Enable test signing (testsigning on)...
bcdedit /set testsigning on

echo [3/5] Disable Microsoft vulnerable driver blocklist...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f >nul

echo [4/5] Disable Windows Defender real-time + tamper protection...
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows Defender\Features" /v TamperProtection /t REG_DWORD /d 0 /f >nul
powershell -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableBlockAtFirstSeen $true -DisableIOAVProtection $true -ErrorAction SilentlyContinue" >nul 2>&1

echo [5/5] Enable auto-login (admin / admin123)...
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d 1 /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d admin /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d admin123 /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName /t REG_SZ /d . /f >nul

echo.
echo ============================================================
echo  Done. A REBOOT IS REQUIRED for changes to take effect.
echo  After reboot: test signing ON, blocklist OFF, Defender OFF.
echo ============================================================
echo.
pause
