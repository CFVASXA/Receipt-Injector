// release.c —— 释放内置 Receipt.exe + F8 热键启动
#include "common.h"
#include "receipt_embedded.h"

static wchar_t g_receipt_path[MAX_PATH];

// 启动 Receipt.exe
static void launch_receipt(void) {
    if (g_receipt_path[0] == 0) return;
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (CreateProcessW(g_receipt_path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        mlog("Receipt: 快捷键启动成功");
    } else {
        mlogf("Receipt: 启动失败 err=%lu", (unsigned long)GetLastError());
    }
}

// 热键监听线程：F8 启动 Receipt
static DWORD WINAPI hotkey_thread(LPVOID p) {
    (void)p;
    static int prev = 0;
    for (;;) {
        int cur = (GetAsyncKeyState(VK_F8) & 0x8000) != 0;
        if (cur && !prev) launch_receipt();   // 上升沿触发一次
        prev = cur;
        Sleep(40);
    }
    return 0;
}

void release_receipt(void) {
    // 释放到游戏 exe 所在目录
    wchar_t dir[MAX_PATH];
    if (!GetModuleFileNameW(NULL, dir, MAX_PATH)) { mlog("release: 获取游戏路径失败"); return; }
    wchar_t* s = wcsrchr(dir, L'\\');
    if (s) *(s + 1) = 0;
    swprintf_s(g_receipt_path, MAX_PATH, L"%sReceipt.exe", dir);

    // 已存在且大小一致则跳过写入
    HANDLE hf = CreateFileW(g_receipt_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(hf, NULL);
        CloseHandle(hf);
        if (sz == g_receipt_exe_size) {
            mlog("release: Receipt.exe 已存在，跳过释放");
        } else {
            goto write_file;
        }
    } else {
write_file:
        hf = CreateFileW(g_receipt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) {
            mlogf("release: 创建 Receipt.exe 失败 err=%lu", (unsigned long)GetLastError());
        } else {
            DWORD written = 0;
            BOOL ok = WriteFile(hf, g_receipt_exe, g_receipt_exe_size, &written, NULL);
            CloseHandle(hf);
            mlogf("release: Receipt.exe 释放%s (%lu 字节)", ok ? "成功" : "失败", (unsigned long)written);
        }
    }

    // 启动 F8 热键监听线程
    CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
    mlog("release: F8 热键已注册（启动 Receipt）");
}
