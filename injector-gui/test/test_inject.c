#include <windows.h>
#include <stdio.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)hModule; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        FILE* f = fopen("D:\\inject_test.log", "a");
        if (f) {
            fprintf(f, "[OK] 测试DLL已加载 目标PID=%lu 时间=%s\n", (unsigned long)GetCurrentProcessId(), __TIME__);
            fclose(f);
        }
    }
    return TRUE;
}
