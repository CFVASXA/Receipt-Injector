@echo off
setlocal
set MSVC=F:\Microsoft Visual Studio\VC\Tools\MSVC\14.52.37025
set SDK=C:\Program Files (x86)\Windows Kits\10
set SDKVER=10.0.28000.0
set PATH=%MSVC%\bin\Hostx64\x64;%PATH%
set INCLUDE=%MSVC%\include;%SDK%\Include\%SDKVER%\km;%SDK%\Include\10.0.26100.0\shared;%SDK%\Include\10.0.26100.0\ucrt;%SDK%\Include\%SDKVER%\um
set LIB=%MSVC%\lib\x64;%SDK%\Lib\%SDKVER%\km\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64
cd /d "E:\C++\minigameappbase\mgb_new\driver"

rem Delete old .obj to avoid stale link artifacts
del /q *.obj 2>nul

rem Compile each module separately (multi-file split)
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ globals.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ ob_protect.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ apc_inject.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ earlybird.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ thunk.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ erase.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ hook.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ cm_hide.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ wow64log.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ kmanual.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ ksection.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ kstomp.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ khijack.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ vtx.c
if errorlevel 1 goto fail
cl /nologo /utf-8 /O2 /c /GS- /Gz /Zl /kernel /W3 /D_AMD64_ dispatch.c
if errorlevel 1 goto fail

rem Assemble vmexit.asm (x64 MASM)
ml64 /nologo /c vmexit.asm
if errorlevel 1 goto fail

rem Link all .obj together
link /nologo /SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry /OUT:ReceiptDriver.sys globals.obj ob_protect.obj apc_inject.obj earlybird.obj thunk.obj erase.obj hook.obj cm_hide.obj wow64log.obj kmanual.obj ksection.obj kstomp.obj khijack.obj vtx.obj vmexit.obj dispatch.obj ntoskrnl.lib
if errorlevel 1 goto fail

echo ===== Build OK =====
echo exit=0
goto end

:fail
echo ===== Build FAILED =====
echo exit=1

:end
endlocal
