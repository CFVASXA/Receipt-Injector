@echo off
setlocal
set MSVC=F:\Microsoft Visual Studio\VC\Tools\MSVC\14.52.37025
set SDK=C:\Program Files (x86)\Windows Kits\10
set SDKVER=10.0.26100.0
set PATH=%MSVC%\bin\Hostx64\x64;%PATH%
set INCLUDE=%MSVC%\include;%SDK%\Include\%SDKVER%\ucrt;%SDK%\Include\%SDKVER%\um;%SDK%\Include\%SDKVER%\shared
set LIB=%MSVC%\lib\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64
cd /d "E:\C++\minigameappbase\mgb_new"
cl /nologo /O2 /MT /LD /utf-8 /I:src /Fe:MiniGameAppBase.dll ^
   src\main.c src\log.c src\util.c src\crash.c src\patches.c src\exitlog.c src\hwid.c src\popup.c src\injector.cpp src\overlay.cpp src\release.c ^
   /link /DEF:MiniGameAppBase.def /SUBSYSTEM:WINDOWS psapi.lib advapi32.lib user32.lib comdlg32.lib gdi32.lib gdiplus.lib
echo exit=%errorlevel%
