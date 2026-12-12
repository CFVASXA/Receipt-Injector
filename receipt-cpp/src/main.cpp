// main.cpp - Receipt C++ 原生版入口
#include "common.h"
#include "Logger.h"
#include "SelfTest.h"
#include "gui/MainWindow.h"

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, PWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;

    receipt::Logger::instance().init();

    // 沙盒自动化自检模式：Receipt.exe --selftest
    if (lpCmdLine && wcsstr(lpCmdLine, L"--selftest") != nullptr) {
        return receipt::SelfTest::Run(0, nullptr);
    }

    // 检查管理员权限（注入/驱动加载需要）
    if (!receipt::ProcessManager::IsElevated()) {
        MessageBoxW(nullptr, L"Receipt 需要以管理员身份运行（注入与驱动加载需要提权）。\n请右键 → 以管理员身份运行。",
            L"Receipt", MB_ICONWARNING | MB_OK);
        // 不强制退出，允许只读浏览，但注入会失败
    }

    receipt::MainWindow app;
    return app.Run(hInstance, nCmdShow);
}
