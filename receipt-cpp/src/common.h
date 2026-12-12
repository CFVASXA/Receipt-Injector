// common.h - Receipt C++ 重写：公共类型、常量与工具
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <string>
#include <string_view>
#include <vector>
#include <cstdint>
#include <memory>
#include <cstring>

namespace receipt {

// ============ 注入结果 ============
struct InjectResult {
    bool ok = false;
    std::wstring message;
    uint64_t moduleBase = 0;   // 注入成功后 DLL 模块基址（0=未知/手动映射不进模块链表）

    static InjectResult success(const std::wstring& msg, uint64_t base = 0) {
        InjectResult r; r.ok = true; r.message = msg; r.moduleBase = base; return r;
    }
    static InjectResult failure(const std::wstring& msg) {
        InjectResult r; r.ok = false; r.message = msg; return r;
    }
};

// ============ 注入上下文 ============
struct InjectContext {
    uint32_t pid = 0;
    HANDLE processHandle = nullptr;   // 已打开的进程句柄（可复用）
    std::wstring dllPath;
    bool randomize = false;
    bool unlinkPeb = false;
    bool eraseHeader = false;
};

// ============ 进程/线程访问权限 ============
// 全部使用 Windows 头（winnt.h / winternl.h）提供的宏：
//   PROCESS_CREATE_THREAD / PROCESS_QUERY_INFORMATION / PROCESS_VM_OPERATION /
//   PROCESS_VM_WRITE / PROCESS_VM_READ / PROCESS_ALL_ACCESS /
//   THREAD_GET_CONTEXT / THREAD_SET_CONTEXT / THREAD_SUSPEND_RESUME /
//   THREAD_QUERY_INFORMATION / CONTEXT_CONTROL / CONTEXT_FULL /
//   MEM_COMMIT / MEM_RESERVE / MEM_RELEASE / PAGE_READWRITE /
//   PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_READ / SECTION_ALL_ACCESS / SEC_COMMIT /
//   TH32CS_SNAPTHREAD / TH32CS_SNAPPROCESS / EXTENDED_STARTUPINFO_PRESENT /
//   PROC_THREAD_ATTRIBUTE_PARENT_PROCESS / CREATE_SUSPENDED / CREATE_NO_WINDOW
// 无需重复定义。

// ============ 通用工具 ============

// 解析模块导出函数地址（等价 C# Native.Resolve）
inline void* Resolve(const wchar_t* module, const char* proc) {
    HMODULE m = GetModuleHandleW(module);
    if (!m) return nullptr;
    return reinterpret_cast<void*>(GetProcAddress(m, proc));
}

// 解析 ntdll!LdrLoadDll
inline void* ResolveLdrLoadDll() { return Resolve(L"ntdll.dll", "LdrLoadDll"); }
// 解析 kernel32!LoadLibraryW
inline void* ResolveLoadLibraryW() { return Resolve(L"kernel32.dll", "LoadLibraryW"); }

// 构造带 null 终止符的 UTF-16 路径字符串（等价 C# 的 dllPath + "\0"）。
// 注意：C++ 的 L"\0" 是空字符串，必须显式追加 1 个 L'\0'，否则目标进程的
// LoadLibraryW 会读到越界垃圾导致加载失败。
inline std::wstring MakeNullTerminated(const std::wstring& s) {
    std::wstring r = s;
    r.push_back(L'\0');
    return r;
}

// 从消息字符串提取 "0x..." 模块基址（兼容旧实现）
inline uint64_t ExtractModuleBase(const std::wstring& msg) {
    size_t idx = msg.find(L"0x");
    if (idx == std::wstring::npos) return 0;
    std::wstring hex;
    for (size_t i = idx; i < msg.size(); ++i) {
        wchar_t c = msg[i];
        if (c == L' ' || c == L',' || c == L')' || c == L'）') break;
        hex += c;
    }
    try {
        return std::stoull(hex, nullptr, 16);
    } catch (...) { return 0; }
}

// PE 架构解析
inline std::string CheckArchitecture(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "unknown";

    std::string result = "unknown";
    BYTE dos[64] = {0};
    DWORD read = 0;
    if (ReadFile(h, dos, sizeof(dos), &read, nullptr) && read >= 64) {
        uint32_t peOffset = *reinterpret_cast<uint32_t*>(&dos[0x3C]);
        if (SetFilePointer(h, peOffset, nullptr, FILE_BEGIN) != INVALID_SET_FILE_POINTER) {
            BYTE pe[6] = {0};
            if (ReadFile(h, pe, 6, &read, nullptr) && read >= 6) {
                uint16_t machine = *reinterpret_cast<uint16_t*>(&pe[4]);
                result = (machine == 0x8664) ? "x64" : ((machine == 0x14C) ? "x86" : "unknown");
            }
        }
    }
    CloseHandle(h);
    return result;
}

// 判断进程是否运行在 Wow64 环境（封装避免与 Windows API 同名冲突）
inline bool IsWow64ProcessEx(HANDLE hProc) {
    BOOL isWow64 = FALSE;
    using Fn = BOOL(WINAPI*)(HANDLE, BOOL*);
    static Fn fn = reinterpret_cast<Fn>(Resolve(L"kernel32.dll", "IsWow64Process"));
    if (fn && fn(hProc, &isWow64)) return isWow64 != FALSE;
    return false;
}

} // namespace receipt
