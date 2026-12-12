@echo off
rem ============================================================
rem  VM Optimize - reduce lag inside the VM (run as normal user)
rem  Disables visual effects / transparency / animations.
rem ============================================================

echo [1/4] Disable visual effects (best performance)...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" /v VisualFXSetting /t REG_DWORD /d 2 /f >nul

echo [2/4] Disable transparency...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v EnableTransparency /t REG_DWORD /d 0 /f >nul

echo [3/4] Disable taskbar animations...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarAnimations /t REG_DWORD /d 0 /f >nul

echo [4/4] Reduce background apps / disable Search indexing for speed (optional)...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Search" /v SearchboxTaskbarMode /t REG_DWORD /d 0 /f >nul

echo.
echo Done. Visual effects are now minimal.
echo You can also disable "Animations" from Settings - Accessibility - Visual effects.
pause
