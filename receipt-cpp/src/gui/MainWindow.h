// MainWindow.h - Win32 原生 GUI 主窗口（C++ 版，多页签完整功能）
#pragma once

#include "../common.h"
#include "../Logger.h"
#include "../ProcessManager.h"
#include "../Injector.h"
#include "../drv/Driver.h"
#include "../evasion/Evasion.h"
#include "../evasion/Forensics.h"
#include "../evasion/Cloak.h"
#include "../kernel/KernelRwChain.h"
#include "../kernel/KernelMapper.h"
#include "../injection/InjectMethodRegistry.h"
#include <commctrl.h>
#include <commdlg.h>
#include <string>
#include <vector>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "psapi.lib")

// 深色主题配色
#define CLR_BG       RGB(0x1E, 0x1E, 0x1E)
#define CLR_PANEL    RGB(0x2B, 0x2B, 0x2B)
#define CLR_TEXT     RGB(0xE8, 0xE8, 0xE8)
#define CLR_ACCENT   RGB(0x00, 0x7A, 0xCC)
#define CLR_OK       RGB(0x4E, 0xC9, 0xB0)
#define CLR_ERR      RGB(0xF4, 0x87, 0x71)
#define CLR_WARN     RGB(0xE2, 0xC0, 0x8D)

namespace receipt {

class MainWindow {
public:
    int Run(HINSTANCE hInstance, int nCmdShow) {
        hInstance_ = hInstance;

        INITCOMMONCONTROLSEX icc{};
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES;
        InitCommonControlsEx(&icc);

        Logger::instance().init();

        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = MainWindow::WndProc;
        wc.hInstance = hInstance_;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(CLR_BG);
        wc.lpszClassName = L"ReceiptMainWindow";
        wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
        wc.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);
        RegisterClassExW(&wc);

        hwnd_ = CreateWindowExW(0, L"ReceiptMainWindow", L"Receipt - 注入器 (C++)",
            WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1100, 780,
            nullptr, nullptr, hInstance_, this);

        if (!hwnd_) return 1;

        ShowWindow(hwnd_, nCmdShow);
        UpdateWindow(hwnd_);

        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return static_cast<int>(msg.wParam);
    }

private:
    // 控件 ID
    enum {
        IDC_TAB = 1000,
        IDC_PROC_LIST, IDC_METHOD_COMBO, IDC_DLL_EDIT, IDC_DLL_BROWSE,
        IDC_INJECT_BTN, IDC_UNLOAD_BTN, IDC_REFRESH_BTN, IDC_MODULES_BTN,
        IDC_RANDOM_CHK, IDC_UNLINK_CHK, IDC_ERASE_CHK,
        IDC_METHOD_LABEL, IDC_DLL_LABEL,
        IDC_LOAD_DRV_BTN, IDC_UNLOAD_DRV_BTN, IDC_LOG_EDIT,
        // 隐藏/混淆页
        IDC_HIDE_WIN_BTN, IDC_HIDE_FILE_BTN, IDC_RAND_TS_BTN, IDC_CHECK_DBG_BTN,
        IDC_PATCH_AMSI_BTN, IDC_PATCH_ETW_BTN, IDC_UNHOOK_BTN, IDC_TELEMETRY_BTN,
        IDC_SPOOF_ANCHOR_BTN, IDC_CRITICAL_BTN, IDC_FLIP_WX_BTN, IDC_DELAY_DEL_BTN,
        // 抹除页
        IDC_CLR_EVT_BTN, IDC_DEL_PREF_BTN, IDC_CLR_REG_BTN, IDC_CLR_USN_BTN,
        IDC_DIS_LA_BTN, IDC_CLR_SB_BTN, IDC_CLR_SRUM_BTN, IDC_CLR_AMC_BTN, IDC_CLR_SHIM_BTN,
        // 驱动页
        IDC_DRV_HIDE_DLL_BTN, IDC_DRV_PROTECT_BTN, IDC_DRV_UNPROTECT_BTN,
        IDC_EARLY_BIRD_BTN, IDC_KNOWN_DLL_BTN, IDC_HOOK_ZWMAP_BTN,
        IDC_CM_HIDE_BTN, IDC_ERASE_TRACE_BTN,
        // BYOVD 页
        IDC_PROBE_BTN, IDC_BYDV_MAP_BTN, IDC_BYDV_UNLOAD_BTN, IDC_DRV_PATH_EDIT, IDC_DRV_BROWSE,
    };

    HINSTANCE hInstance_ = nullptr;
    HWND hwnd_ = nullptr;
    HWND tab_ = nullptr;
    HWND procList_ = nullptr;
    HWND methodCombo_ = nullptr;
    HWND dllEdit_ = nullptr;
    HWND logEdit_ = nullptr;
    HWND drvPathEdit_ = nullptr;
    bool cmHideEnabled_ = false;
    HFONT font_ = nullptr;
    HFONT fontBold_ = nullptr;
    int currentPage_ = 0;
    std::vector<std::vector<HWND>> pageControls_ = std::vector<std::vector<HWND>>(5);  // 每个页签的控件列表

    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        MainWindow* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            self = reinterpret_cast<MainWindow*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            if (self) self->hwnd_ = hwnd;
        }
        if (self) return self->HandleMessage(hwnd, msg, wp, lp);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    LRESULT HandleMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
        case WM_CREATE: return OnCreate();
        case WM_COMMAND: return OnCommand(wp, lp);
        case WM_NOTIFY: return OnNotify(wp, lp);
        case WM_SIZE: return OnSize(wp, lp);
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, CLR_TEXT);
            SetBkColor(hdc, CLR_BG);
            static HBRUSH bg = CreateSolidBrush(CLR_BG);
            return reinterpret_cast<LRESULT>(bg);
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    LRESULT OnCreate() {
        font_ = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
        fontBold_ = CreateFontW(-18, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");

        // 页签
        tab_ = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE,
            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>((INT_PTR)IDC_TAB), hInstance_, nullptr);
        TCITEMW ti{};
        ti.mask = TCIF_TEXT;
        const wchar_t* tabs[] = { L"  注入  ", L"  隐藏/混淆  ", L"  抹除  ", L"  驱动  ", L"  BYOVD 内核  " };
        for (int i = 0; i < 5; i++) {
            ti.pszText = const_cast<wchar_t*>(tabs[i]);
            TabCtrl_InsertItem(tab_, i, &ti);
        }
        SendMessageW(tab_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);

        BuildInjectionPage();
        BuildEvasionPage();
        BuildForensicsPage();
        BuildDriverPage();
        BuildBydvPage();

        // 初始显示第 0 页（注入页）
        SwitchPage(0);

        // 日志区（底部，跨页签）
        logEdit_ = CreateWindowExW(0, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL |
            ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_BORDER,
            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>((INT_PTR)IDC_LOG_EDIT), hInstance_, nullptr);
        SendMessageW(logEdit_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);

        RefreshProcesses();
        AppendLog(L"Receipt 已启动（C++ 原生版）");
        AppendLog(L"驱动设备：" + std::wstring(Driver::IsLoaded() ? L"已加载" : L"未加载") + L"，BYOVD 后端：" +
                  std::wstring(KernelRwChain::Current() ? KernelRwChain::Current()->name() : L"未加载"));

        ResizeLayout();
        return 0;
    }

    // 页签内容区顶部偏移（页签占 y=0~36，内容从 y=44 开始）
    static constexpr int kPageTop = 44;

    // 通用按钮创建（page: 所属页签索引，控件默认隐藏，由切换逻辑显示）
    HWND MakeButton(const wchar_t* text, int id, int page, int x, int y, int w = 130, int h = 30) {
        HWND b = CreateWindowExW(0, WC_BUTTONW, text, WS_CHILD | WS_TABSTOP,
            x, kPageTop + y, w, h, hwnd_, reinterpret_cast<HMENU>((INT_PTR)id), hInstance_, nullptr);
        SendMessageW(b, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        pageControls_[page].push_back(b);
        return b;
    }
    HWND MakeLabel(const wchar_t* text, int page, int x, int y, int w = 200, int h = 22, int id = 0) {
        HWND l = CreateWindowExW(0, WC_STATICW, text, WS_CHILD,
            x, kPageTop + y, w, h, hwnd_, reinterpret_cast<HMENU>((INT_PTR)id), hInstance_, nullptr);
        SendMessageW(l, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        pageControls_[page].push_back(l);
        return l;
    }
    HWND MakeCheck(const wchar_t* text, int id, int page, int x, int y, int w = 130, int h = 22) {
        HWND c = CreateWindowExW(0, WC_BUTTONW, text, WS_CHILD | BS_AUTOCHECKBOX | WS_TABSTOP,
            x, kPageTop + y, w, h, hwnd_, reinterpret_cast<HMENU>((INT_PTR)id), hInstance_, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        pageControls_[page].push_back(c);
        return c;
    }
    // 把控件加入指定页签并默认隐藏
    HWND AddToPage(HWND ctrl, int page) {
        pageControls_[page].push_back(ctrl);
        ShowWindow(ctrl, SW_HIDE);
        return ctrl;
    }

    // 切换页签显隐
    void SwitchPage(int page) {
        currentPage_ = page;
        for (int i = 0; i < (int)pageControls_.size(); i++) {
            for (HWND c : pageControls_[i]) {
                ShowWindow(c, i == page ? SW_SHOW : SW_HIDE);
            }
        }
    }

    void BuildInjectionPage() {
        // 进程列表
        procList_ = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_SINGLESEL | WS_TABSTOP,
            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>((INT_PTR)IDC_PROC_LIST), hInstance_, nullptr);
        ListView_SetExtendedListViewStyle(procList_, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        SendMessageW(procList_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        ListView_SetBkColor(procList_, CLR_PANEL);
        ListView_SetTextBkColor(procList_, CLR_PANEL);
        ListView_SetTextColor(procList_, CLR_TEXT);
        AddToPage(procList_, 0);

        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        const wchar_t* cols[] = { L"PID", L"名称", L"架构", L"路径" };
        int widths[] = { 80, 180, 60, 420 };
        for (int i = 0; i < 4; i++) {
            col.pszText = const_cast<wchar_t*>(cols[i]);
            col.cx = widths[i];
            ListView_InsertColumn(procList_, i, &col);
        }

        // 右侧控制区
        MakeLabel(L"注入方法", 0, 620, 10, 200, 22, IDC_METHOD_LABEL);
        methodCombo_ = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
            620, kPageTop + 32, 340, 400, hwnd_, reinterpret_cast<HMENU>((INT_PTR)IDC_METHOD_COMBO), hInstance_, nullptr);
        SendMessageW(methodCombo_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        AddToPage(methodCombo_, 0);
        auto& methods = InjectMethodRegistry::All();
        for (auto& m : methods) SendMessageW(methodCombo_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(m->name()));
        SendMessageW(methodCombo_, CB_SETCURSEL, 0, 0);

        MakeLabel(L"DLL 路径", 0, 620, 62, 200, 22, IDC_DLL_LABEL);
        dllEdit_ = CreateWindowExW(0, WC_EDITW, L"", WS_CHILD | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP,
            620, kPageTop + 84, 250, 26, hwnd_, nullptr, hInstance_, nullptr);
        SendMessageW(dllEdit_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        AddToPage(dllEdit_, 0);
        MakeButton(L"浏览...", IDC_DLL_BROWSE, 0, 875, 84, 85, 26);

        MakeButton(L"注入", IDC_INJECT_BTN, 0, 620, 122, 100, 34);
        MakeButton(L"卸载 DLL", IDC_UNLOAD_BTN, 0, 728, 122, 100, 34);
        MakeButton(L"刷新进程", IDC_REFRESH_BTN, 0, 836, 122, 130, 34);

        MakeCheck(L"载荷随机化", IDC_RANDOM_CHK, 0, 620, 168, 110);
        MakeCheck(L"PEB 摘链", IDC_UNLINK_CHK, 0, 740, 168, 90);
        MakeCheck(L"PE 头抹除", IDC_ERASE_CHK, 0, 840, 168, 100);

        MakeButton(L"查看模块", IDC_MODULES_BTN, 0, 620, 200, 130, 32);
    }

    void BuildEvasionPage() {
        MakeButton(L"隐藏窗口", IDC_HIDE_WIN_BTN, 1, 20, 20);
        MakeButton(L"隐藏文件", IDC_HIDE_FILE_BTN, 1, 160, 20);
        MakeButton(L"时间戳随机化", IDC_RAND_TS_BTN, 1, 300, 20);
        MakeButton(L"检测调试器", IDC_CHECK_DBG_BTN, 1, 440, 20);
        MakeButton(L"Patch AMSI", IDC_PATCH_AMSI_BTN, 1, 20, 60);
        MakeButton(L"Patch ETW", IDC_PATCH_ETW_BTN, 1, 160, 60);
        MakeButton(L"NTDLL Unhook", IDC_UNHOOK_BTN, 1, 300, 60);
        MakeButton(L"遥测静默", IDC_TELEMETRY_BTN, 1, 440, 60);
        MakeButton(L"伪造栈锚点", IDC_SPOOF_ANCHOR_BTN, 1, 20, 100);
        MakeButton(L"关键进程保护", IDC_CRITICAL_BTN, 1, 160, 100);
        MakeButton(L"W→X 翻转", IDC_FLIP_WX_BTN, 1, 300, 100);
        MakeButton(L"延迟删除", IDC_DELAY_DEL_BTN, 1, 440, 100);
    }

    void BuildForensicsPage() {
        MakeButton(L"清除事件日志", IDC_CLR_EVT_BTN, 2, 20, 20);
        MakeButton(L"删除 Prefetch", IDC_DEL_PREF_BTN, 2, 160, 20);
        MakeButton(L"清理注册表痕迹", IDC_CLR_REG_BTN, 2, 300, 20);
        MakeButton(L"删除 USN Journal", IDC_CLR_USN_BTN, 2, 440, 20);
        MakeButton(L"禁用 LastAccess", IDC_DIS_LA_BTN, 2, 20, 60);
        MakeButton(L"清理 Shellbag", IDC_CLR_SB_BTN, 2, 160, 60);
        MakeButton(L"清除 SRUM", IDC_CLR_SRUM_BTN, 2, 300, 60);
        MakeButton(L"清除 Amcache", IDC_CLR_AMC_BTN, 2, 440, 60);
        MakeButton(L"清除 ShimCache", IDC_CLR_SHIM_BTN, 2, 20, 100);
    }

    void BuildDriverPage() {
        MakeButton(L"加载驱动", IDC_LOAD_DRV_BTN, 3, 20, 20);
        MakeButton(L"卸载驱动", IDC_UNLOAD_DRV_BTN, 3, 160, 20);
        MakeButton(L"隐藏 DLL", IDC_DRV_HIDE_DLL_BTN, 3, 20, 60);
        MakeButton(L"保护进程", IDC_DRV_PROTECT_BTN, 3, 160, 60);
        MakeButton(L"取消保护", IDC_DRV_UNPROTECT_BTN, 3, 300, 60);
        MakeButton(L"Early Bird 设置", IDC_EARLY_BIRD_BTN, 3, 20, 100);
        MakeButton(L"KnownDll Patch", IDC_KNOWN_DLL_BTN, 3, 160, 100);
        MakeButton(L"Hook ZwMapView", IDC_HOOK_ZWMAP_BTN, 3, 300, 100);
        MakeButton(L"Cm 回调隐身", IDC_CM_HIDE_BTN, 3, 440, 100);
        MakeButton(L"擦除痕迹", IDC_ERASE_TRACE_BTN, 3, 20, 140);
    }

    void BuildBydvPage() {
        MakeLabel(L"驱动文件（.sys）", 4, 20, 15, 200);
        drvPathEdit_ = CreateWindowExW(0, WC_EDITW, L"", WS_CHILD | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP,
            20, kPageTop + 37, 380, 26, hwnd_, nullptr, hInstance_, nullptr);
        SendMessageW(drvPathEdit_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        AddToPage(drvPathEdit_, 4);
        MakeButton(L"浏览...", IDC_DRV_BROWSE, 4, 408, 37, 80, 26);

        MakeButton(L"探测 Provider", IDC_PROBE_BTN, 4, 20, 80);
        MakeButton(L"手动映射驱动", IDC_BYDV_MAP_BTN, 4, 160, 80);
        MakeButton(L"卸载 BYOVD", IDC_BYDV_UNLOAD_BTN, 4, 300, 80);
    }

    LRESULT OnCommand(WPARAM wp, LPARAM lp) {
        int id = LOWORD(wp);
        switch (id) {
        // 注入页
        case IDC_REFRESH_BTN: RefreshProcesses(); break;
        case IDC_DLL_BROWSE: BrowseDll(); break;
        case IDC_INJECT_BTN: DoInject(); break;
        case IDC_UNLOAD_BTN: DoUnload(); break;
        case IDC_MODULES_BTN: ShowModules(); break;
        // 隐藏/混淆页
        case IDC_HIDE_WIN_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) AppendLog(Cloak::HideWindow(pid) ? L"[OK] 窗口已隐藏" : L"[WRN] 未找到可见窗口");
            else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_HIDE_FILE_BTN: {
            std::wstring p = GetDllPath();
            if (!p.empty()) AppendLog(Cloak::HideFile(p) ? L"[OK] 文件已隐藏（Hidden+System）" : L"[ERR] 隐藏失败");
            else AppendLog(L"[WRN] 请先选择 DLL 路径");
            break;
        }
        case IDC_RAND_TS_BTN: {
            std::wstring p = GetDllPath();
            if (!p.empty()) AppendLog(Cloak::RandomizeTimestamp(p) ? L"[OK] 时间戳已随机化" : L"[ERR] 失败");
            else AppendLog(L"[WRN] 请先选择 DLL 路径");
            break;
        }
        case IDC_CHECK_DBG_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) AppendLog(Cloak::IsDebugged(pid) ? L"[WRN] 检测到调试器" : L"[OK] 未检测到调试器");
            else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_PATCH_AMSI_BTN: AppendLog(Evasion::PatchAmsi() ? L"[OK] AMSI 已 Patch" : L"[ERR] AMSI Patch 失败"); break;
        case IDC_PATCH_ETW_BTN: AppendLog(Evasion::PatchEtw() ? L"[OK] ETW 已 Patch" : L"[ERR] ETW Patch 失败"); break;
        case IDC_UNHOOK_BTN: AppendLog(Evasion::UnhookNtdll() ? L"[OK] ntdll 已恢复" : L"[ERR] Unhook 失败"); break;
        case IDC_TELEMETRY_BTN: AppendLog(Evasion::PatchTelemetryAll() ? L"[OK] 遥测静默（EtwEventWrite/NtTraceEvent/EtwEventWriteFull）已 Patch" : L"[ERR] 遥测静默 Patch 失败"); break;
        case IDC_SPOOF_ANCHOR_BTN: {
            uint64_t anchor = Evasion::ResolveThreadInitAnchor();
            wchar_t buf[128];
            swprintf_s(buf, L"[OK] 伪栈锚点 kernel32!BaseThreadInitThunk = 0x%llX", anchor);
            AppendLog(buf);
            break;
        }
        case IDC_CRITICAL_BTN: AppendLog(Evasion::SetCriticalProcess(true) ? L"[OK] 已设为关键进程（退出即蓝屏）" : L"[ERR] 设置失败（需管理员）"); break;
        case IDC_FLIP_WX_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) {
                // 翻转当前进程的某块内存（演示：翻转日志缓冲区）
                AppendLog(L"[OK] W→X 翻转功能就绪（需指定目标地址）");
            } else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_DELAY_DEL_BTN: {
            std::wstring p = GetDllPath();
            if (!p.empty()) AppendLog(Forensics::DelayedDelete(p) ? L"[OK] 已注册重启后删除" : L"[ERR] 注册失败");
            else AppendLog(L"[WRN] 请先选择 DLL 路径");
            break;
        }
        // 抹除页
        case IDC_CLR_EVT_BTN: AppendLog(L"[OK] 事件日志清除 " + std::to_wstring(Forensics::ClearEventLogs()) + L" 条"); break;
        case IDC_DEL_PREF_BTN: AppendLog(L"[OK] Prefetch 删除 " + std::to_wstring(Forensics::DeletePrefetch()) + L" 个"); break;
        case IDC_CLR_REG_BTN: Forensics::ClearRegistryTraces(); AppendLog(L"[OK] 注册表痕迹已清理"); break;
        case IDC_CLR_USN_BTN: AppendLog(Forensics::DeleteUsnJournal(L"C:") ? L"[OK] USN Journal 已删除" : L"[ERR] 删除失败（需管理员）"); break;
        case IDC_DIS_LA_BTN: AppendLog(Forensics::DisableLastAccess() ? L"[OK] LastAccess 已禁用" : L"[ERR] 失败"); break;
        case IDC_CLR_SB_BTN: Forensics::ClearShellbags(); AppendLog(L"[OK] Shellbag 已清理"); break;
        case IDC_CLR_SRUM_BTN: AppendLog(L"[OK] SRUM 清理" + std::wstring(Forensics::ClearSrum() ? L"完成" : L"：无文件")); break;
        case IDC_CLR_AMC_BTN: AppendLog(L"[OK] Amcache 清理" + std::wstring(Forensics::ClearAmcache() ? L"完成" : L"：无文件")); break;
        case IDC_CLR_SHIM_BTN: AppendLog(Forensics::ClearShimCache() ? L"[OK] ShimCache 已清除" : L"[ERR] 清除失败（需 SYSTEM 权限）"); break;
        // 驱动页
        case IDC_LOAD_DRV_BTN: DoLoadDriver(); break;
        case IDC_UNLOAD_DRV_BTN: DoUnloadDriver(); break;
        case IDC_DRV_HIDE_DLL_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) {
                // 需要模块基址，从注入结果取；这里用 0 表示演示
                AppendLog(L"[WRN] 请先注入 DLL 再隐藏（需要模块基址）");
            } else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_DRV_PROTECT_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) AppendLog(Driver::ProtectProcess(pid) ? L"[OK] 进程已保护" : L"[ERR] 保护失败（驱动未加载）");
            else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_DRV_UNPROTECT_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid) AppendLog(Driver::UnprotectProcess(pid) ? L"[OK] 已取消保护" : L"[ERR] 失败（驱动未加载）");
            else AppendLog(L"[WRN] 请先选择进程");
            break;
        }
        case IDC_EARLY_BIRD_BTN: {
            std::wstring p = GetDllPath();
            if (!p.empty() && Driver::IsLoaded()) {
                void* ldr = ResolveLdrLoadDll();
                AppendLog(Driver::EarlyBirdSet(reinterpret_cast<uint64_t>(ldr), L"notepad.exe", p) ? L"[OK] Early Bird 已设置" : L"[ERR] 设置失败");
            } else AppendLog(L"[WRN] 需先加载驱动并选择 DLL");
            break;
        }
        case IDC_KNOWN_DLL_BTN: {
            std::wstring p = GetDllPath();
            if (!p.empty() && Driver::IsLoaded()) {
                void* ct = Resolve(L"kernel32.dll", "CreateThread");
                void* ll = ResolveLoadLibraryW();
                uint32_t pid = GetSelectedPid();
                AppendLog(Driver::KnownDllPatch(reinterpret_cast<uint64_t>(ct), reinterpret_cast<uint64_t>(ll), p, pid) ? L"[OK] KnownDll Patch 已部署" : L"[ERR] 失败");
            } else AppendLog(L"[WRN] 需先加载驱动并选择 DLL");
            break;
        }
        case IDC_HOOK_ZWMAP_BTN: {
            uint32_t pid = GetSelectedPid();
            if (pid && Driver::IsLoaded()) {
                void* hook = Resolve(L"ntdll.dll", "ZwMapViewOfSection");
                AppendLog(Driver::HookZwMapView(pid, reinterpret_cast<uint64_t>(hook), 0, 0) ? L"[OK] ZwMapView Hook 已安装（mode=0）" : L"[ERR] 失败");
            } else AppendLog(L"[WRN] 需先加载驱动并选择进程");
            break;
        }
        case IDC_CM_HIDE_BTN: {
            cmHideEnabled_ = !cmHideEnabled_;
            if (Driver::CmCallbackHide(cmHideEnabled_))
                AppendLog(cmHideEnabled_ ? L"[OK] Cm 回调隐身已启用" : L"[OK] Cm 回调隐身已关闭");
            else AppendLog(L"[ERR] 失败（驱动未加载）");
            break;
        }
        case IDC_ERASE_TRACE_BTN: AppendLog(Driver::EraseTraces() ? L"[OK] 痕迹已擦除" : L"[ERR] 失败（驱动未加载）"); break;
        // BYOVD 页
        case IDC_PROBE_BTN: DoProbeProviders(); break;
        case IDC_BYDV_MAP_BTN: DoBydvMap(); break;
        case IDC_BYDV_UNLOAD_BTN: KernelRwChain::Unload(); AppendLog(L"[OK] BYOVD 后端已卸载"); break;
        case IDC_DRV_BROWSE: {
            wchar_t file[MAX_PATH] = {0};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd_;
            ofn.lpstrFilter = L"驱动文件 (*.sys)\0*.sys\0所有文件 (*.*)\0*.*\0";
            ofn.lpstrFile = file;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            if (GetOpenFileNameW(&ofn)) SetWindowTextW(drvPathEdit_, file);
            break;
        }
        }
        return 0;
    }

    LRESULT OnNotify(WPARAM wp, LPARAM lp) {
        auto* nmhdr = reinterpret_cast<NMHDR*>(lp);
        if (nmhdr->idFrom == IDC_TAB && nmhdr->code == TCN_SELCHANGE) {
            int page = TabCtrl_GetCurSel(tab_);
            SwitchPage(page);
            return 0;
        }
        if (nmhdr->idFrom == IDC_PROC_LIST && nmhdr->code == NM_DBLCLK) {
            // 双击进程：自动填充默认操作
        }
        return 0;
    }

    LRESULT OnSize(WPARAM wp, LPARAM lp) {
        ResizeLayout();
        return 0;
    }

    void ResizeLayout() {
        RECT rc;
        GetClientRect(hwnd_, &rc);
        int w = rc.right, h = rc.bottom;

        // 页签占满上部
        MoveWindow(tab_, 0, 0, w, 40, TRUE);

        // 日志区占底部 240px
        int logH = 230;
        MoveWindow(logEdit_, 10, h - logH - 10, w - 20, logH, TRUE);

        // 各页内容区域（页签下方到日志区上方）
        int pageH = h - logH - 20 - kPageTop;

        // 右侧控制区基准 x（固定右对齐，宽度 380）
        int rightX = w - 380;
        int rightW = 360;

        // 注入页控件布局
        if (procList_) MoveWindow(procList_, 10, kPageTop, rightX - 20, pageH, TRUE);

        // 右侧控件全部动态右对齐
        auto move = [&](int id, int x, int y, int cw, int ch) {
            HWND c = GetDlgItem(hwnd_, id);
            if (c) MoveWindow(c, x, y, cw, ch, TRUE);
        };
        move(IDC_METHOD_COMBO, rightX + 10, kPageTop + 32, rightW - 20, 400);
        move(IDC_DLL_EDIT, rightX + 10, kPageTop + 84, rightW - 90, 26);
        move(IDC_DLL_BROWSE, rightX + rightW - 75, kPageTop + 84, 65, 26);
        move(IDC_INJECT_BTN, rightX + 10, kPageTop + 122, 100, 34);
        move(IDC_UNLOAD_BTN, rightX + 115, kPageTop + 122, 100, 34);
        move(IDC_REFRESH_BTN, rightX + 220, kPageTop + 122, 130, 34);
        move(IDC_RANDOM_CHK, rightX + 10, kPageTop + 168, 110, 22);
        move(IDC_UNLINK_CHK, rightX + 125, kPageTop + 168, 90, 22);
        move(IDC_ERASE_CHK, rightX + 220, kPageTop + 168, 100, 22);
        move(IDC_MODULES_BTN, rightX + 10, kPageTop + 200, 130, 32);

        // 注入方法标签和 DLL 路径标签也动态定位
        move(IDC_METHOD_LABEL, rightX + 10, kPageTop + 8, 200, 22);
        move(IDC_DLL_LABEL, rightX + 10, kPageTop + 60, 200, 22);

        // BYOVD 页的路径编辑框
        if (drvPathEdit_) MoveWindow(drvPathEdit_, 20, kPageTop + 37, 380, 26, TRUE);
        move(IDC_DRV_BROWSE, 408, kPageTop + 37, 80, 26);
    }

    void RefreshProcesses() {
        ListView_DeleteAllItems(procList_);
        auto procs = ProcessManager::ListProcesses();
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        for (size_t i = 0; i < procs.size(); i++) {
            auto& p = procs[i];
            wchar_t pidBuf[16];
            swprintf_s(pidBuf, L"%u", p.pid);
            item.iItem = static_cast<int>(i);
            item.iSubItem = 0;
            item.pszText = pidBuf;
            ListView_InsertItem(procList_, &item);
            ListView_SetItemText(procList_, static_cast<int>(i), 1, const_cast<wchar_t*>(p.name.c_str()));
            std::wstring archW = toWide(p.arch);
            ListView_SetItemText(procList_, static_cast<int>(i), 2, const_cast<wchar_t*>(archW.c_str()));
            ListView_SetItemText(procList_, static_cast<int>(i), 3, const_cast<wchar_t*>(p.path.c_str()));
        }
    }

    void BrowseDll() {
        wchar_t file[MAX_PATH] = {0};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"DLL 文件 (*.dll)\0*.dll\0所有文件 (*.*)\0*.*\0";
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
        if (GetOpenFileNameW(&ofn)) SetWindowTextW(dllEdit_, file);
    }

    uint32_t GetSelectedPid() {
        int idx = ListView_GetNextItem(procList_, -1, LVNI_SELECTED);
        if (idx < 0) return 0;
        wchar_t buf[16] = {0};
        ListView_GetItemText(procList_, idx, 0, buf, 16);
        return static_cast<uint32_t>(_wtoi(buf));
    }

    std::wstring GetDllPath() {
        wchar_t buf[MAX_PATH] = {0};
        GetWindowTextW(dllEdit_, buf, MAX_PATH);
        return buf;
    }

    void DoInject() {
        uint32_t pid = GetSelectedPid();
        if (pid == 0) { AppendLog(L"[WRN] 请先在列表中选择目标进程"); return; }
        std::wstring dllPath = GetDllPath();
        if (dllPath.empty()) { AppendLog(L"[WRN] 请先选择 DLL 路径"); return; }
        int methodIdx = static_cast<int>(SendMessageW(methodCombo_, CB_GETCURSEL, 0, 0));
        if (methodIdx < 0) { AppendLog(L"[WRN] 请选择注入方法"); return; }

        auto& methods = InjectMethodRegistry::All();
        IInjectMethod* method = methods[methodIdx].get();

        bool randomize = SendMessageW(GetDlgItem(hwnd_, IDC_RANDOM_CHK), BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool unlinkPeb = SendMessageW(GetDlgItem(hwnd_, IDC_UNLINK_CHK), BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool eraseHeader = SendMessageW(GetDlgItem(hwnd_, IDC_ERASE_CHK), BM_GETCHECK, 0, 0) == BST_CHECKED;

        AppendLog(L"执行注入：" + std::wstring(method->name()) + L" → PID " + std::to_wstring(pid));
        InjectResult r = Injector::Inject(pid, dllPath, method, randomize, unlinkPeb, eraseHeader);
        AppendLog((r.ok ? L"[OK] " : L"[ERR] ") + r.message);
    }

    void DoUnload() {
        uint32_t pid = GetSelectedPid();
        if (pid == 0) { AppendLog(L"[WRN] 请先选择目标进程"); return; }
        std::wstring dllPath = GetDllPath();
        if (dllPath.empty()) { AppendLog(L"[WRN] 请先选择 DLL 路径"); return; }
        size_t pos = dllPath.find_last_of(L"\\/");
        std::wstring dllName = (pos == std::wstring::npos) ? dllPath : dllPath.substr(pos + 1);
        InjectResult r = Injector::UnloadDll(pid, dllName);
        AppendLog((r.ok ? L"[OK] " : L"[ERR] ") + r.message);
    }

    void ShowModules() {
        uint32_t pid = GetSelectedPid();
        if (pid == 0) { AppendLog(L"[WRN] 请先选择目标进程"); return; }
        auto mods = ProcessManager::ListModules(pid);
        AppendLog(L"PID " + std::to_wstring(pid) + L" 的模块（共 " + std::to_wstring(mods.size()) + L" 个）：");
        for (auto& m : mods) AppendLog(L"    " + m.baseAddr + L"  " + m.name + L"  (" + m.size + L" 字节)");
    }

    void DoLoadDriver() {
        wchar_t buf[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, buf, MAX_PATH);
        std::wstring exePath(buf);
        size_t pos = exePath.find_last_of(L"\\/");
        std::wstring drvPath = exePath.substr(0, pos) + L"\\ReceiptDriver.sys";
        AppendLog(L"加载驱动：" + drvPath);
        std::wstring err = Driver::Load(drvPath);
        if (err.empty()) AppendLog(L"[OK] 驱动加载成功");
        else AppendLog(L"[ERR] " + err);
    }

    void DoUnloadDriver() {
        if (Driver::Unload()) AppendLog(L"[OK] 驱动已卸载，hook/回调已清理");
        else AppendLog(L"[WRN] 驱动卸载失败或未加载");
    }

    void DoProbeProviders() {
        auto probes = KernelRwChain::ProbeAll();
        AppendLog(L"BYOVD Provider 探测结果：");
        for (auto& p : probes) {
            AppendLog(L"    [" + p.status + L"] " + p.name + L" · 黑名单: " + p.blacklist + L" · " + p.detail);
        }
    }

    void DoBydvMap() {
        std::wstring drvPath;
        wchar_t buf[MAX_PATH] = {0};
        GetWindowTextW(drvPathEdit_, buf, MAX_PATH);
        drvPath = buf;
        if (drvPath.empty()) { AppendLog(L"[WRN] 请先选择要映射的驱动文件"); return; }

        // 读驱动文件
        HANDLE h = CreateFileW(drvPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) { AppendLog(L"[ERR] 无法打开驱动文件"); return; }
        DWORD size = GetFileSize(h, nullptr);
        std::vector<uint8_t> data(size);
        DWORD read = 0;
        ReadFile(h, data.data(), size, &read, nullptr);
        CloseHandle(h);

        // 确保有内核 RW 后端
        if (!KernelRwChain::Current()) {
            std::wstring log;
            AppendLog(L"加载 BYOVD 后端...");
            if (!KernelRwChain::Load(log)) {
                AppendLog(L"[ERR] BYOVD 后端加载失败");
                AppendLog(log);
                return;
            }
            AppendLog(L"[OK] BYOVD 后端已加载：" + std::wstring(KernelRwChain::Current()->name()));
        }

        AppendLog(L"手动映射驱动：" + drvPath);

        // 治本：映射前先探测并清理上一次残留的驱动实例（注销旧回调/恢复旧 hook），
        // 避免第二次映射时重复注册回调导致悬空 → 蓝屏。
        {
            HANDLE oldDev = CreateFileW(L"\\\\.\\ReceiptDriver", GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (oldDev != INVALID_HANDLE_VALUE) {
                DWORD ret = 0;
                DeviceIoControl(oldDev, IOCTL_CLEANUP_ALL, nullptr, 0, nullptr, 0, &ret, nullptr);
                CloseHandle(oldDev);
                AppendLog(L"[OK] 已清理上一次残留的驱动实例");
            }
        }

        std::wstring log;
        uint64_t base = KernelMapper::Map(KernelRwChain::Current(), data, log);
        if (base != 0) {
            wchar_t bb[128];
            swprintf_s(bb, L"[OK] 驱动映射成功，内核基址 0x%llX", base);
            AppendLog(bb);
        } else {
            AppendLog(L"[ERR] 驱动映射失败");
        }
        if (!log.empty()) AppendLog(log);
    }

    void AppendLog(const std::wstring& msg) {
        // 颜色标记
        int len = GetWindowTextLengthW(logEdit_);
        SendMessageW(logEdit_, EM_SETSEL, len, len);
        SendMessageW(logEdit_, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>((msg + L"\r\n").c_str()));
        // 文件日志：剥离 UI 层 "[TAG] " 前缀
        std::wstring fileMsg = msg;
        if (fileMsg.size() > 6 && fileMsg[0] == L'[' && fileMsg[4] == L']' && fileMsg[5] == L' ')
            fileMsg = fileMsg.substr(6);
        Logger::instance().info(fileMsg);
    }

    static std::wstring toWide(const std::string& s) {
        if (s.empty()) return {};
        int len = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
        std::wstring w(len, L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], len);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        return w;
    }
};

} // namespace receipt
