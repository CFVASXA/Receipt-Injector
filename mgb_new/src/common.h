// common.h —— 公共头：include、类型、全局变量、跨模块函数声明
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <intrin.h>
#pragma comment(lib, "psapi.lib")

#ifdef __cplusplus
extern "C" {
#endif

// ================= 日志（log.c） =================
void mlog(const char* msg);
void mlogf(const char* fmt, ...);

// ================= 工具（util.c） =================
// AOB 扫描：返回命中数，命中偏移写入 hits（最多 maxhits 个）
size_t aob_scan(const uint8_t* base, size_t size, const char* pattern, size_t* hits, size_t maxhits);
// 内存写补丁：自动 VirtualProtect + FlushInstructionCache
int mem_patch(uint8_t* addr, const uint8_t* patch, size_t len);
// x64 指令长度解码：找 >= min_len 的指令边界
size_t lde_boundary(const uint8_t* p, size_t min_len);
// 通用 inline-hook：target 开头跳 detour，trampoline 用 VirtualAlloc 分配（可执行）
// 成功返回 1，*tramp_out 指向可调用的 trampoline（= 原逻辑 + 跳回原函数）
int inline_hook(void* target_fn, void* detour_fn, void** tramp_out);

// ================= 崩溃处理（crash.c） =================
LONG CALLBACK crash_veh(EXCEPTION_POINTERS* ep);

// ================= 各模块安装函数 =================
void apply_bypass(uint8_t* base, size_t size);  // patches.c：6 补丁
void install_exitlog(void);                      // exitlog.c：退出日志 hook
void install_hwid_random(void);                  // hwid.c：HWID 随机化
void install_popup_block(void);                  // popup.c：弹窗拦截
void install_injector(void);                     // injector.c：END 键注入器
void install_overlay(void);                      // overlay.c：D3D11 游戏内 Overlay
void add_plugin_module(HMODULE h);               // crash.c：登记可修复的插件模块
void release_receipt(void);                      // release.c：释放内置 Receipt.exe

// ================= 全局状态 =================
extern int g_mode;   // MGB_MODE 位掩码

#ifdef __cplusplus
}
#endif
