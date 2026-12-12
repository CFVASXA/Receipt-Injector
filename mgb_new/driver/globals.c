// globals.c - 全局变量唯一定义处（多文件模块共享，避免重复定义）
#include "common.h"

// ============ 全局状态定义 ============
PDEVICE_OBJECT g_dev = NULL;
KSPIN_LOCK     g_lock = 0;
ULONG          g_protected[MAX_PROTECTED];
volatile INT   g_protectedCount = 0;
PVOID          g_obHandle = NULL;

WCHAR          g_devNameBuf[64] = { 0 };
WCHAR          g_linkNameBuf[64] = { 0 };
UNICODE_STRING g_devName  = { 0 };
UNICODE_STRING g_linkName = { 0 };

INLINE_HOOK    g_knownHook = { 0 };
INLINE_HOOK    g_zwmapHook = { 0 };
LARGE_INTEGER  g_cmCookie = { 0 };
UNICODE_STRING g_selfServicePath = { 0 };
WCHAR          g_selfServiceBuf[128] = { 0 };
BOOLEAN        g_cmRegistered = FALSE;
