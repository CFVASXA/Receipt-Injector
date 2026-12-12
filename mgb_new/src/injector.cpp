// injector.cpp —— END 键注入器（GDI+ 现代深色 UI v5）
// 特性：圆角窗口 + DWM 阴影、自绘深色滚动条(滚轮+拖拽)、ESC 关闭、按钮按下态、
//       卸载保护黑名单、关闭按钮独立命中区、卡片式列表、菱形光晕图标。
#include "common.h"
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#pragma comment(lib, "gdiplus.lib")

#define ID_LIST     100

// ================= 布局常量 =================
#define WIN_W       560
#define WIN_H       500
#define ITEM_H      38
#define TITLE_H     72                  // 标题区高度（可拖拽）
#define PANEL_X     16
#define PANEL_Y     80
#define PANEL_W     (WIN_W - 32)        // 528
#define PANEL_H     336
#define LIST_X      28
#define LIST_Y      92
#define LIST_W      496                 // 列表控件宽（右侧留 36px 给滚动条）
#define LIST_H      312
#define BTN_Y       430
#define BTN_H       38
#define STATUS_Y    478

static HWND g_wnd = NULL;
static volatile LONG g_open = 0;
static ULONG_PTR g_gdiplusToken = 0;
static volatile LONG g_hidden_count = 0;
static int g_hover = -1;               // 按钮 hover
static int g_list_hover = -1;          // 列表项 hover
static int g_title_hover_close = 0;    // 关闭按钮 hover
static int g_btn_pressed = -1;         // 按钮按下态
static int g_scroll_dragging = 0;      // 滚动条拖拽中
static int g_scroll_start_y = 0;
static int g_scroll_start_top = 0;
static WNDPROC g_origListProc = NULL;   // ListBox 原子类过程

// ================= 配色（Receipt 冰蓝 v6） =================
static const Gdiplus::Color C_BG_TOP(255, 244, 249, 255);
static const Gdiplus::Color C_BG_BOT(255, 207, 226, 243);
static const Gdiplus::Color C_PANEL(255, 250, 252, 255);
static const Gdiplus::Color C_ITEM_HOVER(255, 226, 238, 251);
static const Gdiplus::Color C_SEL_BG(255, 91, 143, 212);
static const Gdiplus::Color C_GOLD(255, 91, 143, 212);
static const Gdiplus::Color C_GOLD_LIGHT(255, 143, 184, 232);
static const Gdiplus::Color C_TEXT(255, 51, 70, 94);
static const Gdiplus::Color C_TEXT_ITEM(255, 51, 70, 94);
static const Gdiplus::Color C_DIM(255, 107, 127, 150);
static const Gdiplus::Color C_BTN(255, 143, 184, 232);
static const Gdiplus::Color C_BTN_HOVER(255, 122, 168, 222);
static const Gdiplus::Color C_BTN_PRESSED(255, 105, 154, 212);
static const Gdiplus::Color C_LINE_SOFT(255, 200, 218, 240);
static const Gdiplus::Color C_RED(255, 224, 92, 110);
static const Gdiplus::Color C_SCROLL_TRACK(255, 220, 232, 246);
static const Gdiplus::Color C_SCROLL_THUMB(255, 165, 195, 232);
static const Gdiplus::Color C_GREEN(255, 52, 181, 124);

// ================= 字符串混淆 =================
#define XORKEY 0x5A
static void w_xor(wchar_t* out, const unsigned short* in, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (wchar_t)(in[i] ^ XORKEY);
    out[n] = 0;
}
static void dec_title(wchar_t b[64]) {
    static const unsigned short e[] = { 0x0008,0x003f,0x0039,0x003f,0x0033,0x002a,0x002e,0x007a,0x6cb2,0x513f,0x5632 };
    w_xor(b, e, 11);
}
static void dec_btn(wchar_t b[64], int which) {
    static const unsigned short e0[] = { 0x52fa,0x8f27 };                 // 加载
    static const unsigned short e1[] = { 0x5322,0x8f27 };                 // 卸载
    static const unsigned short e2[] = { 0x96ca,0x8595,0x6a7b,0x570d };  // 隐藏模块
    static const unsigned short e3[] = { 0x526d,0x65ea };                 // 刷新
    static const unsigned short e4[] = { 0x5129,0x95b7 };                 // 关闭
    const unsigned short* E[] = { e0, e1, e2, e3, e4 };
    w_xor(b, E[which], which == 2 ? 4 : 2);
}

// ================= 模块隐藏（PEB 摘链） =================
static void hide_module(HMODULE h) {
    if (!h) return;
    uint8_t* peb = (uint8_t*)__readgsqword(0x60);
    if (!peb) return;
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    if (!ldr) return;
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);
    LIST_ENTRY* cur = head->Flink;
    while (cur && cur != head) {
        uint8_t* entry = (uint8_t*)cur;
        if (*(HMODULE*)(entry + 0x30) == h) {
            if (cur->Blink) cur->Blink->Flink = cur->Flink;
            if (cur->Flink) cur->Flink->Blink = cur->Blink;
            LIST_ENTRY* mem = (LIST_ENTRY*)(entry + 0x10);
            if (mem->Blink) mem->Blink->Flink = mem->Flink;
            if (mem->Flink) mem->Flink->Blink = mem->Blink;
            LIST_ENTRY* init = (LIST_ENTRY*)(entry + 0x20);
            if (init->Blink) init->Blink->Flink = init->Flink;
            if (init->Flink) init->Flink->Blink = init->Blink;
            InterlockedIncrement(&g_hidden_count);
            return;
        }
        cur = cur->Flink;
    }
}

// ================= 模块枚举 =================
static void refresh_list(HWND list) {
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    g_list_hover = -1;
    HMODULE mods[512];
    DWORD need = 0;
    if (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need)) {
        int n = (int)(need / sizeof(HMODULE));
        for (int i = 0; i < n; ++i) {
            wchar_t name[MAX_PATH];
            GetModuleFileNameW(mods[i], name, MAX_PATH);
            SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)name);
        }
    }
}

static HMODULE get_selected(HWND list) {
    int idx = (int)SendMessageW(list, LB_GETCURSEL, 0, 0);
    if (idx < 0) return NULL;
    wchar_t name[MAX_PATH];
    SendMessageW(list, LB_GETTEXT, idx, (LPARAM)name);
    return GetModuleHandleW(name);
}

// 受保护模块：系统 DLL / 游戏核心 / 自身，禁止卸载
static int is_protected_module(const wchar_t* name) {
    const wchar_t* base = wcsrchr(name, L'\\');
    if (base) base = base + 1; else base = name;
    static const wchar_t* protect[] = {
        L"ntdll.dll", L"KERNEL32.DLL", L"KERNELBASE.dll", L"USER32.dll", L"GDI32.dll",
        L"win32u.dll", L"advapi32.dll", L"libiworld.dll", L"libEngine.dll",
        L"MiniGameAppBase.dll", L"sentry.dll", L"d3d9.dll", L"d3d11.dll", L"dxgi.dll",
        NULL
    };
    for (int i = 0; protect[i]; i++) {
        if (_wcsicmp(base, protect[i]) == 0) return 1;
    }
    return 0;
}

static void load_dll_dialog(HWND hwnd) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"DLL (*.dll)\0*.dll\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        HMODULE h = LoadLibraryW(file);
        if (h) add_plugin_module(h);   // 登记为可修复模块（崩溃时 crash_veh 会修复而非让游戏退出）
        refresh_list(GetDlgItem(hwnd, ID_LIST));
    }
}

// ================= GDI+ 绘制辅助 =================
static void fill_round_rect(Gdiplus::Graphics& g, const Gdiplus::Color& c, int x, int y, int w, int h, int r) {
    Gdiplus::GraphicsPath path;
    path.AddArc(x, y, r * 2, r * 2, 180, 90);
    path.AddArc(x + w - r * 2, y, r * 2, r * 2, 270, 90);
    path.AddArc(x + w - r * 2, y + h - r * 2, r * 2, r * 2, 0, 90);
    path.AddArc(x, y + h - r * 2, r * 2, r * 2, 90, 90);
    path.CloseFigure();
    Gdiplus::SolidBrush br(c);
    g.FillPath(&br, &path);
}

static void stroke_round_rect(Gdiplus::Graphics& g, const Gdiplus::Color& c, int x, int y, int w, int h, int r, float pw) {
    Gdiplus::GraphicsPath path;
    path.AddArc(x, y, r * 2, r * 2, 180, 90);
    path.AddArc(x + w - r * 2, y, r * 2, r * 2, 270, 90);
    path.AddArc(x + w - r * 2, y + h - r * 2, r * 2, r * 2, 0, 90);
    path.AddArc(x, y + h - r * 2, r * 2, r * 2, 90, 90);
    path.CloseFigure();
    Gdiplus::Pen pen(c, pw);
    g.DrawPath(&pen, &path);
}

static void draw_text(Gdiplus::Graphics& g, const wchar_t* s, float x, float y, float size,
    const Gdiplus::Color& c, int bold, Gdiplus::StringAlignment align) {
    Gdiplus::FontFamily ff(L"微软雅黑");
    Gdiplus::Font font(&ff, size, bold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    Gdiplus::SolidBrush br(c);
    Gdiplus::StringFormat sf;
    sf.SetAlignment(align);
    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
    g.DrawString(s, -1, &font, Gdiplus::PointF(x, y), &sf, &br);
}

static void draw_text_rect(Gdiplus::Graphics& g, const wchar_t* s, float x, float y, float w, float h, float size,
    const Gdiplus::Color& c, int bold, Gdiplus::StringAlignment align) {
    Gdiplus::FontFamily ff(L"微软雅黑");
    Gdiplus::Font font(&ff, size, bold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    Gdiplus::SolidBrush br(c);
    Gdiplus::StringFormat sf;
    sf.SetAlignment(align);
    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
    Gdiplus::RectF rc(x, y, w, h);
    g.DrawString(s, -1, &font, rc, &sf, &br);
}

// ================= 几何计算 =================
static RECT btn_rect(int i) {
    static const int wd[5] = { 72, 72, 100, 64, 64 };
    RECT r;
    r.left = 74;
    for (int j = 0; j < i; ++j) r.left += wd[j] + 10;
    r.right = r.left + wd[i];
    r.top = BTN_Y;
    r.bottom = BTN_Y + BTN_H;
    return r;
}
static int hit_btn(POINT pt) {
    for (int i = 0; i < 5; ++i) {
        RECT r = btn_rect(i);
        if (pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom) return i;
    }
    return -1;
}
static RECT list_area(void) {
    RECT r = { LIST_X, LIST_Y, LIST_X + LIST_W, LIST_Y + LIST_H };
    return r;
}
// 关闭按钮命中区
static int in_close_btn(POINT pt, RECT* cr) {
    return pt.x >= cr->right - 38 && pt.x < cr->right - 10 && pt.y >= 12 && pt.y < 40;
}
// 滚动条区域（列表面板右侧）
static RECT scroll_track_rect(void) {
    RECT r = { WIN_W - 28, LIST_Y + 6, WIN_W - 24, LIST_Y + LIST_H - 6 };
    return r;
}

// ================= 滚动条 =================
static void do_scroll(HWND hwnd, int newtop) {
    HWND list = GetDlgItem(hwnd, ID_LIST);
    int total = (int)SendMessageW(list, LB_GETCOUNT, 0, 0);
    int visible = LIST_H / ITEM_H;
    int maxtop = total - visible;
    if (maxtop < 0) maxtop = 0;
    if (newtop < 0) newtop = 0;
    if (newtop > maxtop) newtop = maxtop;
    SendMessageW(list, LB_SETTOPINDEX, newtop, 0);
    InvalidateRect(hwnd, NULL, FALSE);
}

static int scroll_thumb_rect(RECT* out) {
    HWND list = GetDlgItem(g_wnd, ID_LIST);
    if (!list) return 0;
    int total = (int)SendMessageW(list, LB_GETCOUNT, 0, 0);
    int visible = LIST_H / ITEM_H;
    if (total <= visible) return 0;
    int top = (int)SendMessageW(list, LB_GETTOPINDEX, 0, 0);
    RECT tr = scroll_track_rect();
    int track_h = tr.bottom - tr.top;
    int thumb_h = track_h * visible / total;
    if (thumb_h < 24) thumb_h = 24;
    int maxtop = total - visible;
    int thumb_y = tr.top + (int)((long long)top * (track_h - thumb_h) / maxtop);
    out->left = tr.left - 1;
    out->right = tr.right + 1;
    out->top = thumb_y;
    out->bottom = thumb_y + thumb_h;
    return 1;
}

// ================= 主绘制 =================
static void do_paint(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT cr; GetClientRect(hwnd, &cr);
    int W = cr.right, H = cr.bottom;

    Gdiplus::Bitmap bmp(W, H, PixelFormat32bppARGB);
    Gdiplus::Graphics g(&bmp);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);

    // 背景渐变
    Gdiplus::LinearGradientBrush bg(Gdiplus::Point(0, 0), Gdiplus::Point(0, H), C_BG_TOP, C_BG_BOT);
    g.FillRectangle(&bg, 0, 0, W, H);

    // 顶部雾蓝渐变线（两端渐隐）
    {
        Gdiplus::Color cols[3] = {
            Gdiplus::Color(0, 91, 143, 212), Gdiplus::Color(255, 91, 143, 212), Gdiplus::Color(0, 91, 143, 212) };
        float pos[3] = { 0.0f, 0.5f, 1.0f };
        Gdiplus::LinearGradientBrush lg(Gdiplus::Point(0, 0), Gdiplus::Point(W, 0),
            Gdiplus::Color(255, 255, 255), Gdiplus::Color(255, 255, 255));
        lg.SetInterpolationColors(cols, pos, 3);
        g.FillRectangle(&lg, 0, 0, W, 2);
    }

    // ===== 标题区 =====
    wchar_t title[64]; dec_title(title);
    {
        // 菱形图标（光晕 + 主体）
        Gdiplus::SolidBrush glow(Gdiplus::Color(60, 91, 143, 212));
        Gdiplus::Point dg[4] = { Gdiplus::Point(26, 22), Gdiplus::Point(40, 36), Gdiplus::Point(26, 50), Gdiplus::Point(12, 36) };
        g.FillPolygon(&glow, dg, 4);
        Gdiplus::SolidBrush gold(C_GOLD);
        Gdiplus::Point dia[4] = { Gdiplus::Point(26, 28), Gdiplus::Point(36, 36), Gdiplus::Point(26, 44), Gdiplus::Point(16, 36) };
        g.FillPolygon(&gold, dia, 4);
    }
    draw_text(g, title, 46, 36, 20, C_TEXT, 1, Gdiplus::StringAlignmentNear);
    draw_text(g, L"Receipt \x6CE8\x5165\x5668  \x00B7  v2.0", 48, 58, 12, C_DIM, 0, Gdiplus::StringAlignmentNear);

    // 状态点（标题区右侧，关闭按钮左边）
    {
        Gdiplus::SolidBrush sd(C_GREEN);
        g.FillEllipse(&sd, W - 78, 22, 7, 7);
    }

    // 关闭按钮
    int cxs = W - 38, cys = 12, cws = 28, chs = 28;
    fill_round_rect(g, g_title_hover_close ? C_RED : C_BTN, cxs, cys, cws, chs, 7);
    draw_text_rect(g, L"\x2715", (float)cxs, (float)cys, (float)cws, (float)chs, 13, Gdiplus::Color(255, 255, 255, 255), 1, Gdiplus::StringAlignmentCenter);

    // 标题区分隔线
    Gdiplus::Pen pline(C_LINE_SOFT, 1.0f);
    g.DrawLine(&pline, 16, TITLE_H, W - 16, TITLE_H);

    // ===== 列表面板 =====
    fill_round_rect(g, C_PANEL, PANEL_X, PANEL_Y, PANEL_W, PANEL_H, 10);
    stroke_round_rect(g, C_LINE_SOFT, PANEL_X, PANEL_Y, PANEL_W, PANEL_H, 10, 1.0f);

    // 列表空状态提示
    HWND list = GetDlgItem(hwnd, ID_LIST);
    int total = list ? (int)SendMessageW(list, LB_GETCOUNT, 0, 0) : 0;
    if (total == 0) {
        draw_text(g, L"\x6682\x65E0\x6A21\x5757", (float)(W / 2), (float)(PANEL_Y + PANEL_H / 2), 14, C_DIM, 0, Gdiplus::StringAlignmentCenter);
    }

    // 自绘滚动条
    if (total > LIST_H / ITEM_H) {
        RECT tr = scroll_track_rect();
        // 轨道
        Gdiplus::SolidBrush tb(C_SCROLL_TRACK);
        g.FillRectangle(&tb, tr.left, tr.top, tr.right - tr.left, tr.bottom - tr.top);
        // 滑块
        RECT thumb;
        if (scroll_thumb_rect(&thumb)) {
            Gdiplus::Color thumbc = g_scroll_dragging ? C_GOLD : C_SCROLL_THUMB;
            fill_round_rect(g, thumbc, thumb.left, thumb.top, thumb.right - thumb.left, thumb.bottom - thumb.top, 3);
        }
    }

    // ===== 按钮 =====
    for (int i = 0; i < 5; ++i) {
        RECT r = btn_rect(i);
        wchar_t b[64]; dec_btn(b, i);
        Gdiplus::Color bc = (g_btn_pressed == i) ? C_BTN_PRESSED : (g_hover == i ? C_BTN_HOVER : C_BTN);
        fill_round_rect(g, bc, r.left, r.top, r.right - r.left, r.bottom - r.top, 9);
        if (g_hover == i) stroke_round_rect(g, C_GOLD, r.left, r.top, r.right - r.left, r.bottom - r.top, 9, 1.2f);
        draw_text_rect(g, b, (float)r.left, (float)r.top, (float)(r.right - r.left), (float)(r.bottom - r.top),
            13, g_hover == i ? Gdiplus::Color(255, 255, 255, 255) : C_TEXT, 0, Gdiplus::StringAlignmentCenter);
    }

    // ===== 状态栏 =====
    Gdiplus::Pen pen2(C_LINE_SOFT, 1.0f);
    g.DrawLine(&pen2, 16, STATUS_Y, W - 16, STATUS_Y);
    {
        // 左侧运行状态点（绿）
        Gdiplus::SolidBrush sd(C_GREEN);
        g.FillEllipse(&sd, 18, STATUS_Y + 10, 6, 6);
        wchar_t status[128];
        swprintf_s(status, 128, L"\x5171 %d \x4E2A\x6A21\x5757  \x00B7  \x5DF2\x9690\x85CF %d", total, (int)g_hidden_count);
        draw_text(g, status, 30, STATUS_Y + 12, 11, C_DIM, 0, Gdiplus::StringAlignmentNear);
        draw_text(g, L"Receipt", (float)(W - 18), STATUS_Y + 12, 11, C_GOLD, 0, Gdiplus::StringAlignmentFar);
    }

    Gdiplus::Graphics g2(dc);
    g2.DrawImage(&bmp, 0, 0);
    EndPaint(hwnd, &ps);
}

// ListBox 子类：滚动（滚轮/滚动条/键盘）后通知父窗口重绘，同步自绘滚动条
static LRESULT CALLBACK ListSubProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    LRESULT r = CallWindowProcW(g_origListProc, hwnd, msg, wp, lp);
    if (msg == WM_MOUSEWHEEL || msg == WM_VSCROLL || msg == WM_KEYDOWN) {
        HWND parent = GetParent(hwnd);
        if (parent) InvalidateRect(parent, NULL, FALSE);
    }
    return r;
}

// ================= 窗口过程 =================
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HWND list = CreateWindowExW(0, L"LISTBOX", NULL,
            WS_CHILD | WS_VISIBLE | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
            LIST_X, LIST_Y, LIST_W, LIST_H, hwnd, (HMENU)(INT_PTR)ID_LIST, NULL, NULL);
        SendMessageW(list, LB_SETITEMHEIGHT, 0, ITEM_H);
        g_origListProc = (WNDPROC)SetWindowLongPtrW(list, GWLP_WNDPROC, (LONG_PTR)ListSubProc);
        refresh_list(list);
        return 0;
    }
    case WM_MOUSEMOVE: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        // 滚动条拖拽
        if (g_scroll_dragging) {
            int total = (int)SendMessageW(GetDlgItem(hwnd, ID_LIST), LB_GETCOUNT, 0, 0);
            int visible = LIST_H / ITEM_H;
            int maxtop = total - visible;
            if (maxtop > 0) {
                RECT tr = scroll_track_rect();
                int track_h = tr.bottom - tr.top;
                int thumb_h = track_h * visible / total;
                if (thumb_h < 24) thumb_h = 24;
                int dy = pt.y - g_scroll_start_y;
                int newtop = g_scroll_start_top + (int)((long long)dy * maxtop / (track_h - thumb_h));
                do_scroll(hwnd, newtop);
            }
            return 0;
        }
        int h = hit_btn(pt);
        int cx = 0;
        RECT cr; GetClientRect(hwnd, &cr);
        if (in_close_btn(pt, &cr)) cx = 1;
        int lh = -1;
        RECT la = list_area();
        if (pt.x >= la.left && pt.x < la.right && pt.y >= la.top && pt.y < la.bottom) {
            HWND list = GetDlgItem(hwnd, ID_LIST);
            int top = (int)SendMessageW(list, LB_GETTOPINDEX, 0, 0);
            int cnt = (int)SendMessageW(list, LB_GETCOUNT, 0, 0);
            int idx = top + (pt.y - la.top) / ITEM_H;
            if (idx >= 0 && idx < cnt) lh = idx;
        }
        if (h != g_hover || cx != g_title_hover_close || lh != g_list_hover) {
            g_hover = h; g_title_hover_close = cx; g_list_hover = lh;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hover != -1 || g_title_hover_close || g_list_hover != -1) {
            g_hover = -1; g_title_hover_close = 0; g_list_hover = -1;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        int lines = delta / WHEEL_DELTA * 3;
        int top = (int)SendMessageW(GetDlgItem(hwnd, ID_LIST), LB_GETTOPINDEX, 0, 0);
        do_scroll(hwnd, top - lines);
        return 0;
    }
    case WM_LBUTTONDOWN: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        // 滚动条滑块按下 → 开始拖拽
        RECT thumb;
        if (scroll_thumb_rect(&thumb) && pt.x >= thumb.left && pt.x < thumb.right && pt.y >= thumb.top && pt.y < thumb.bottom) {
            g_scroll_dragging = 1;
            g_scroll_start_y = pt.y;
            g_scroll_start_top = (int)SendMessageW(GetDlgItem(hwnd, ID_LIST), LB_GETTOPINDEX, 0, 0);
            SetCapture(hwnd);
            return 0;
        }
        int b = hit_btn(pt);
        if (b >= 0) { g_btn_pressed = b; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    }
    case WM_LBUTTONUP: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        if (g_scroll_dragging) {
            g_scroll_dragging = 0;
            ReleaseCapture();
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        RECT cr; GetClientRect(hwnd, &cr);
        if (g_btn_pressed != -1) { g_btn_pressed = -1; InvalidateRect(hwnd, NULL, FALSE); }
        if (in_close_btn(pt, &cr)) { DestroyWindow(hwnd); return 0; }
        int b = hit_btn(pt);
        switch (b) {
        case 0: load_dll_dialog(hwnd); break;
        case 1: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                  if (h) {
                      wchar_t nm[MAX_PATH];
                      GetModuleFileNameW(h, nm, MAX_PATH);
                      if (is_protected_module(nm)) {
                          MessageBoxW(hwnd, L"\x53D7\x4FDD\x62A4\x6A21\x5757\xFF0C\x7981\x6B62\x5378\x8F7D",
                              L"\x63D0\x793A", MB_OK | MB_ICONWARNING);
                      } else {
                          FreeLibrary(h);
                      }
                  }
                  refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case 2: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                  if (h) hide_module(h); refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case 3: refresh_list(GetDlgItem(hwnd, ID_LIST)); break;
        case 4: DestroyWindow(hwnd); break;
        }
        return 0;
    }
    case WM_NCHITTEST: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        ScreenToClient(hwnd, &pt);
        RECT cr; GetClientRect(hwnd, &cr);
        if (in_close_btn(pt, &cr)) return HTCLIENT;
        if (pt.y >= 0 && pt.y <= TITLE_H) return HTCAPTION;
        break;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT di = (LPDRAWITEMSTRUCT)lp;
        if (di->CtlID == ID_LIST) {
            Gdiplus::Graphics g(di->hDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
            int w = di->rcItem.right - di->rcItem.left;
            int h = di->rcItem.bottom - di->rcItem.top;
            int sel = (di->itemID != (UINT)-1) && (di->itemState & ODS_SELECTED);
            int hov = ((int)di->itemID == g_list_hover) && !sel;

            int cxl = di->rcItem.left + 6, cy = di->rcItem.top + 3, cw = w - 12, chh = h - 6;
            Gdiplus::Color bgc = sel ? C_SEL_BG : (hov ? C_ITEM_HOVER : C_PANEL);
            fill_round_rect(g, bgc, cxl, cy, cw, chh, 7);

            if (sel || hov) {
                Gdiplus::SolidBrush bar(sel ? Gdiplus::Color(255, 255, 255, 255) : C_GOLD);
                g.FillRectangle(&bar, cxl, cy + 6, 3, chh - 12);
            }

            if (di->itemID != (UINT)-1) {
                int len = (int)SendMessageW(di->hwndItem, LB_GETTEXTLEN, di->itemID, 0);
                wchar_t name[MAX_PATH];
                if (len >= MAX_PATH) len = MAX_PATH - 1;
                if (len > 0) SendMessageW(di->hwndItem, LB_GETTEXT, di->itemID, (LPARAM)name);
                name[len] = 0;
                const wchar_t* base = wcsrchr(name, L'\\');
                if (base) base = base + 1; else base = name;

                Gdiplus::Color dotc = sel ? Gdiplus::Color(255, 255, 255, 255) : (hov ? C_GOLD : Gdiplus::Color(255, 91, 143, 212));
                Gdiplus::SolidBrush dot(dotc);
                int dsz = (sel || hov) ? 9 : 7;
                g.FillEllipse(&dot, cxl + 14, cy + (chh - dsz) / 2, dsz, dsz);

                wchar_t disp[MAX_PATH + 8];
                swprintf_s(disp, MAX_PATH + 8, L"%02d  %s", (int)di->itemID + 1, base);
                Gdiplus::Color tc = sel ? Gdiplus::Color(255, 255, 255, 255) : (hov ? C_TEXT : C_TEXT_ITEM);
                draw_text(g, disp, (float)(cxl + 30), (float)(cy + chh / 2 + 1), 14, tc, sel ? 1 : 0, Gdiplus::StringAlignmentNear);
            }
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLORLISTBOX: {
        static HBRUSH bg = NULL;
        if (!bg) bg = CreateSolidBrush(RGB(25, 26, 38));
        SetTextColor((HDC)wp, RGB(236, 236, 244));
        SetBkColor((HDC)wp, RGB(25, 26, 38));
        return (LRESULT)bg;
    }
    case WM_PAINT:
        do_paint(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        g_wnd = NULL;
        InterlockedExchange(&g_open, 0);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void open_injector(void) {
    if (InterlockedCompareExchange(&g_open, 1, 0) != 0) return;
    if (!g_gdiplusToken) {
        Gdiplus::GdiplusStartupInput input;
        Gdiplus::GdiplusStartup(&g_gdiplusToken, &input, NULL);
    }
    // 重置交互状态（避免上次关闭残留）
    g_hover = -1; g_list_hover = -1; g_title_hover_close = 0;
    g_btn_pressed = -1; g_scroll_dragging = 0;
    wchar_t title[64]; dec_title(title);
    // 清空线程消息队列残留（避免上次关闭遗留的 WM_QUIT 导致窗口秒关）
    MSG tmp;
    while (PeekMessageW(&tmp, NULL, 0, 0, PM_REMOVE)) { }
    WNDCLASSW wc = { 0 };
    wc.style = CS_DROPSHADOW;   // DWM 阴影
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBInjectorWnd";
    wc.hbrBackground = NULL;
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    int sx = GetSystemMetrics(SM_CXSCREEN), sy = GetSystemMetrics(SM_CYSCREEN);
    int wx = (sx - WIN_W) / 2, wy = (sy - WIN_H) / 3;

    g_wnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, title,
        WS_POPUP, wx, wy, WIN_W, WIN_H, NULL, NULL, wc.hInstance, NULL);
    if (!g_wnd) { InterlockedExchange(&g_open, 0); return; }

    // 圆角窗口
    HRGN rgn = CreateRoundRectRgn(0, 0, WIN_W + 1, WIN_H + 1, 20, 20);
    SetWindowRgn(g_wnd, rgn, TRUE);
    // 淡入显示
    AnimateWindow(g_wnd, 180, AW_BLEND);

    // 消息循环：ESC 关闭 + 事件分发
    MSG m;
    for (;;) {
        if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) { DestroyWindow(g_wnd); }
        if (!IsWindow(g_wnd)) break;
        if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) break;
            TranslateMessage(&m);
            DispatchMessageW(&m);
        } else {
            Sleep(10);
        }
    }
}

static DWORD WINAPI hotkey_thread(LPVOID lp) {
    (void)lp;
    int prev = 0;
    for (;;) {
        int cur = (GetAsyncKeyState(VK_END) & 0x8000) != 0;
        if (cur && !prev) open_injector();
        prev = cur;
        Sleep(50);
    }
    return 0;
}

void install_injector(void) {
    CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
    mlog("注入器: END 键呼出窗口已就绪");
}
