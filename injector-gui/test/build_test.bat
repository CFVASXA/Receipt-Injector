@echo off
setlocal
set MSVC=F:\Microsoft Visual Studio\VC\Tools\MSVC\14.52.37025
set SDK=C:\Program Files (x86)\Windows Kits\10
set SDKVER=10.0.26100.0
set PATH=%MSVC%\bin\Hostx64\x64;%PATH%
set INCLUDE=%MSVC%\include;%SDK%\Include\%SDKVER%\ucrt;%SDK%\Include\%SDKVER%\um;%SDK%\Include\%SDKVER%\shared
set LIB=%MSVC%\lib\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64
cd /d "E:\C++\minigameappbase\injector-gui\test"
cl /nologo /LD /O2 /utf-8 test_inject.c
echo exit=%errorlevel%
