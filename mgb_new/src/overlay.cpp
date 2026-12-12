// overlay.cpp —— 游戏内欢迎语 Overlay（两阶段，抄 cka 结构）
// 阶段1 开场欢迎语：屏幕居中大字（欢迎使用 CK 独家 ACE），淡入→保持→淡出
// 阶段2 卡片欢迎语：右下角滑入半透明卡片（主=CK 独家 ACE / 副=请遵守游戏规则，共享公平竞技）
// 方案：透明分层窗口(WS_EX_LAYERED) + GDI+ + UpdateLayeredWindow + 跟随游戏窗口
#include "common.h"
#include <objidl.h>
#include <gdiplus.h>
#pragma comment(lib, "gdiplus.lib")

// ================= 欢迎语 XOR 混淆 =================
#define XORKEY 0x5A
static void w_xor(wchar_t* out, const unsigned short* in, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (wchar_t)(in[i] ^ XORKEY);
    out[n] = 0;
}
// 开场：「欢迎使用 Receipt」
static void dec_open(wchar_t b[64]) {
    static const unsigned short e[] = { 0x6b78,0x8f94,0x4f25,0x7572,0x007a,0x0008,0x003f,0x0039,0x003f,0x0033,0x002a,0x002e };
    w_xor(b, e, 12);
}
// 卡片主：「Receipt」
static void dec_card_main(wchar_t b[64]) {
    static const unsigned short e[] = { 0x0008,0x003f,0x0039,0x003f,0x0033,0x002a,0x002e };
    w_xor(b, e, 7);
}
// 卡片副：「请遵守游戏规则，共享公平竞技」
static void dec_card_sub(wchar_t b[64]) {
    static const unsigned short e[] = { 0x8bad,0x902f,0x5bd2,0x6e62,0x6255,0x899e,0x5243,0xff56,0x512b,0x4ef1,0x5136,0x5e29,0x7a84,0x62da };
    w_xor(b, e, 14);
}

// ================= 找游戏主窗口 =================
typedef struct { DWORD pid; HWND best; long area; } find_ctx;
static BOOL CALLBACK enum_windows_proc(HWND h, LPARAM lp) {
    find_ctx* c = (find_ctx*)lp;
    DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
    if (pid != c->pid) return TRUE;
    if (!IsWindowVisible(h)) return TRUE;
    wchar_t cls[64] = { 0 }; GetClassNameW(h, cls, 64);
    if (wcsstr(cls, L"MGB")) return TRUE;
    RECT r; GetWindowRect(h, &r);
    long a = (long)(r.right - r.left) * (long)(r.bottom - r.top);
    if (a > c->area) { c->area = a; c->best = h; }
    return TRUE;
}
static HWND find_game_window(void) {
    find_ctx c = { GetCurrentProcessId(), NULL, 0 };
    EnumWindows(enum_windows_proc, (LPARAM)&c);
    return c.best;
}

// 检测游戏是否进入主画面：只读 GameApp.log 中 start_off 之后的新增内容，看是否出现 LoadStage_Done / MainMenuStage
// start_off 传本次启动前的日志大小，避免历史记录里的标志误判
static int game_ready_by_log(const wchar_t* dir, LONGLONG start_off) {
    wchar_t path[MAX_PATH];
    swprintf_s(path, MAX_PATH, L"%sGameApp.log", dir);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return 0; }
    LONGLONG from = start_off < sz.QuadPart ? start_off : 0;
    LONGLONG avail = sz.QuadPart - from;
    if (avail <= 0) { CloseHandle(h); return 0; }
    DWORD toread = avail > 4096 ? 4096 : (DWORD)avail;
    SetFilePointer(h, -(LONG)toread, NULL, FILE_END);   // 读末尾新增部分
    char buf[4096] = { 0 };
    DWORD rd = 0;
    ReadFile(h, buf, toread, &rd, NULL);
    CloseHandle(h);
    if (strstr(buf, "LoadStage_Done") || strstr(buf, "MainMenuStage")) return 1;
    return 0;
}

// 取日志文件当前大小（用于记录本次启动前的偏移）
static LONGLONG log_current_size(const wchar_t* dir) {
    wchar_t path[MAX_PATH];
    swprintf_s(path, MAX_PATH, L"%sGameApp.log", dir);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz;
    LONGLONG r = (GetFileSizeEx(h, &sz)) ? sz.QuadPart : 0;
    CloseHandle(h);
    return r;
}

// ================= 绘制辅助 =================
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

static void draw_text(Gdiplus::Graphics& g, const wchar_t* s, float x, float y, float w, float h, float size,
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

// 创建 32bpp DIB + memDC，返回 HBITMAP（bits 由调用方通过 SelectObject 持有）
static HBITMAP make_canvas(int W, int H, HDC* mem_out) {
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = NULL;
    HBITMAP hbmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HDC mem = CreateCompatibleDC(NULL);
    SelectObject(mem, hbmp);
    if (mem_out) *mem_out = mem;
    return hbmp;
}

static int lerp_i(int a, int b, float t) { return (int)(a + (b - a) * t); }

// ================= 阶段1：开场欢迎语（居中大字） =================
static void stage_open(HWND game, ULONG_PTR token) {
    (void)token;
    RECT gr; GetWindowRect(game, &gr);
    int gw = (int)(gr.right - gr.left), gh = (int)(gr.bottom - gr.top);
    int W = 760, H = 110;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBOverlayOpenWnd";
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);
    HWND ov = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
        wc.lpszClassName, L"", WS_POPUP, 0, 0, W, H, NULL, NULL, wc.hInstance, NULL);
    if (!ov) return;

    HDC mem = NULL;
    HBITMAP hbmp = make_canvas(W, H, &mem);

    // 绘制：大字金色渐变 + 阴影 + 底部装饰线
    wchar_t txt[64]; dec_open(txt);
    {
        Gdiplus::Graphics g(mem);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));

        Gdiplus::FontFamily ff(L"微软雅黑");
        Gdiplus::StringFormat sf;
        sf.SetAlignment(Gdiplus::StringAlignmentCenter);
        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

        Gdiplus::Font f1(&ff, 46.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::SolidBrush shadow(Gdiplus::Color(130, 0, 0, 0));
        Gdiplus::RectF rs(0.0f, 5.0f, (float)W, 70.0f);
        g.DrawString(txt, -1, &f1, rs, &sf, &shadow);
        Gdiplus::RectF r1(0.0f, 0.0f, (float)W, 70.0f);
        Gdiplus::LinearGradientBrush gold(
            Gdiplus::Point(0, 4), Gdiplus::Point(0, 66),
            Gdiplus::Color(255, 143, 184, 232), Gdiplus::Color(255, 91, 143, 212));
        g.DrawString(txt, -1, &f1, r1, &sf, &gold);

        int lw = 300, cx = W / 2;
        Gdiplus::Color cols[3] = {
            Gdiplus::Color(0, 91, 143, 212), Gdiplus::Color(235, 91, 143, 212), Gdiplus::Color(0, 91, 143, 212) };
        float pos[3] = { 0.0f, 0.5f, 1.0f };
        Gdiplus::LinearGradientBrush line(Gdiplus::Point(cx - lw / 2, 0), Gdiplus::Point(cx + lw / 2, 0),
            Gdiplus::Color(255, 255, 255), Gdiplus::Color(255, 255, 255));
        line.SetInterpolationColors(cols, pos, 3);
        g.FillRectangle(&line, cx - lw / 2, H - 16, lw, 2);
    }

    SIZE size = { W, H };
    POINT src = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 0, AC_SRC_ALPHA };

    const DWORD FADE_IN = 400, HOLD = 1800, FADE_OUT = 500;
    const DWORD TOTAL = FADE_IN + HOLD + FADE_OUT;
    DWORD start = GetTickCount();

    ShowWindow(ov, SW_SHOWNOACTIVATE);
    while (1) {
        DWORD t = GetTickCount() - start;
        if (t >= TOTAL) break;
        if (!IsWindow(game) || !IsWindowVisible(game)) break;

        GetWindowRect(game, &gr);
        int gx = gr.left, gy = gr.top;
        int cw = (int)(gr.right - gr.left), ch = (int)(gr.bottom - gr.top);
        // 居中：水平居中，垂直约 1/3 处
        POINT dst = { gx + (cw - W) / 2, gy + ch / 3 - H / 2 };

        BYTE a;
        if (t < FADE_IN)            a = (BYTE)(255 * t / FADE_IN);
        else if (t < FADE_IN + HOLD) a = 255;
        else                        a = (BYTE)(255 * (TOTAL - t) / FADE_OUT);
        bf.SourceConstantAlpha = a;

        UpdateLayeredWindow(ov, NULL, &dst, &size, mem, &src, 0, &bf, ULW_ALPHA);
        Sleep(16);
    }
    DeleteObject(hbmp);
    DeleteDC(mem);
    DestroyWindow(ov);
    mlog("overlay: 开场欢迎语结束");
}

// ================= 阶段2：卡片欢迎语（右下角滑入） =================
static void stage_card(HWND game, ULONG_PTR token) {
    (void)token;
    RECT gr; GetWindowRect(game, &gr);
    int W = 440, H = 96;
    const int MARGIN = 28;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBOverlayCardWnd";
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);
    HWND ov = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
        wc.lpszClassName, L"", WS_POPUP, 0, 0, W, H, NULL, NULL, wc.hInstance, NULL);
    if (!ov) return;

    HDC mem = NULL;
    HBITMAP hbmp = make_canvas(W, H, &mem);

    // 绘制：半透明深色卡片 + 金色描边 + 顶部高光 + 主/副两行文字
    wchar_t main_txt[64]; dec_card_main(main_txt);
    wchar_t sub_txt[64];  dec_card_sub(sub_txt);
    {
        Gdiplus::Graphics g(mem);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));

        // 卡片背景（半透明浅色圆角，上浅下深渐变）
        {
            Gdiplus::GraphicsPath path;
            int r = 12;
            path.AddArc(0, 0, r * 2, r * 2, 180, 90);
            path.AddArc(W - r * 2, 0, r * 2, r * 2, 270, 90);
            path.AddArc(W - r * 2, H - r * 2, r * 2, r * 2, 0, 90);
            path.AddArc(0, H - r * 2, r * 2, r * 2, 90, 90);
            path.CloseFigure();
            Gdiplus::LinearGradientBrush bg(Gdiplus::Point(0, 0), Gdiplus::Point(0, H),
                Gdiplus::Color(235, 250, 252, 255), Gdiplus::Color(240, 207, 226, 243));
            g.FillPath(&bg, &path);
        }
        stroke_round_rect(g, Gdiplus::Color(130, 91, 143, 212), 0, 0, W, H, 12, 1.2f);

        // 顶部雾蓝高光线（卡片上边缘内侧）
        {
            Gdiplus::Color cols[3] = {
                Gdiplus::Color(0, 91, 143, 212), Gdiplus::Color(160, 91, 143, 212), Gdiplus::Color(0, 91, 143, 212) };
            float pos[3] = { 0.0f, 0.5f, 1.0f };
            Gdiplus::LinearGradientBrush hl(Gdiplus::Point(20, 0), Gdiplus::Point(W - 20, 0),
                Gdiplus::Color(255, 255, 255), Gdiplus::Color(255, 255, 255));
            hl.SetInterpolationColors(cols, pos, 3);
            g.FillRectangle(&hl, 20, 1, W - 40, 2);
        }

        // 左侧雾蓝竖条
        Gdiplus::SolidBrush bar(Gdiplus::Color(255, 91, 143, 212));
        g.FillRectangle(&bar, 14, 18, 3, H - 36);

        // 主文字（深蓝 + 阴影）
        {
            draw_text(g, main_txt, 30.0f, 10.0f, (float)(W - 56), 34.0f, 24.0f,
                Gdiplus::Color(110, 150, 175, 210), 1, Gdiplus::StringAlignmentNear);
            draw_text(g, main_txt, 28.0f, 8.0f, (float)(W - 56), 34.0f, 24.0f,
                Gdiplus::Color(255, 74, 111, 165), 1, Gdiplus::StringAlignmentNear);
        }
        // 副文字（深蓝灰）
        draw_text(g, sub_txt, 28.0f, 48.0f, (float)(W - 56), 26.0f, 14.0f,
            Gdiplus::Color(255, 51, 70, 94), 0, Gdiplus::StringAlignmentNear);
    }

    SIZE size = { W, H };
    POINT src = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };

    const DWORD SLIDE_IN = 400, HOLD = 4500, SLIDE_OUT = 400;
    const DWORD TOTAL = SLIDE_IN + HOLD + SLIDE_OUT;
    DWORD start = GetTickCount();

    ShowWindow(ov, SW_SHOWNOACTIVATE);
    while (1) {
        DWORD t = GetTickCount() - start;
        if (t >= TOTAL) break;
        if (!IsWindow(game) || !IsWindowVisible(game)) break;

        GetWindowRect(game, &gr);
        int gx = gr.left, gy = gr.top;
        int cw = (int)(gr.right - gr.left), ch = (int)(gr.bottom - gr.top);
        int dstx = gx + cw - W - MARGIN;   // 目标 x
        int dsty = gy + ch - H - MARGIN;   // 目标 y

        POINT dst;
        if (t < SLIDE_IN) {
            float k = (float)t / SLIDE_IN;
            k = k * k * (3 - 2 * k);   // smoothstep
            dst.x = lerp_i(gx + cw + 10, dstx, k);   // 从右侧屏外滑入
            dst.y = dsty;
        } else if (t < SLIDE_IN + HOLD) {
            dst.x = dstx; dst.y = dsty;
        } else {
            float k = (float)(t - SLIDE_IN - HOLD) / SLIDE_OUT;
            k = k * k * (3 - 2 * k);
            dst.x = lerp_i(dstx, gx + cw + 10, k);   // 滑出到右侧屏外
            dst.y = dsty;
        }

        UpdateLayeredWindow(ov, NULL, &dst, &size, mem, &src, 0, &bf, ULW_ALPHA);
        Sleep(16);
    }
    DeleteObject(hbmp);
    DeleteDC(mem);
    DestroyWindow(ov);
    mlog("overlay: 卡片欢迎语结束");
}

// ================= 主线程 =================
static volatile LONG g_overlay_running = 0;

static DWORD WINAPI overlay_thread(LPVOID lp) {
    (void)lp;

    HWND game = NULL;
    for (int i = 0; i < 600 && !game; i++) {
        game = find_game_window();
        if (!game) Sleep(50);
    }
    if (!game) { mlog("overlay: 未找到游戏窗口，跳过欢迎语"); return 0; }
    mlogf("overlay: 游戏窗口 @%p", (void*)game);

    // 游戏目录（用于读日志）
    wchar_t dir[MAX_PATH];
    GetModuleFileNameW(NULL, dir, MAX_PATH);
    wchar_t* s = wcsrchr(dir, L'\\');
    if (s) *(s + 1) = 0;

    // 记录本次启动前的日志大小，避免历史记录误判
    LONGLONG log_off = log_current_size(dir);

    // 等游戏真正进入主画面（加载/更新可能耗时几十秒），最多等 90 秒
    DWORD wait0 = GetTickCount();
    while (GetTickCount() - wait0 < 90000) {
        if (!IsWindow(game)) { mlog("overlay: 游戏窗口已关闭，放弃欢迎语"); return 0; }
        if (game_ready_by_log(dir, log_off)) break;
        Sleep(300);
    }
    mlogf("overlay: 已进入主画面（等待 %lu ms）", (unsigned long)(GetTickCount() - wait0));

    Gdiplus::GdiplusStartupInput input;
    ULONG_PTR token = 0;
    if (Gdiplus::GdiplusStartup(&token, &input, NULL) != Gdiplus::Ok) {
        mlog("overlay: GDI+ 启动失败"); return 0;
    }

    stage_open(game, token);    // 阶段1：开场
    Sleep(200);
    stage_card(game, token);    // 阶段2：卡片

    Gdiplus::GdiplusShutdown(token);
    mlog("overlay: 欢迎语全流程结束");
    return 0;
}

// ================= 安装 =================
void install_overlay(void) {
    if (InterlockedCompareExchange(&g_overlay_running, 1, 0) != 0) return;
    CreateThread(NULL, 0, overlay_thread, NULL, 0, NULL);
    mlog("overlay: 欢迎语 overlay 线程已启动");
}
