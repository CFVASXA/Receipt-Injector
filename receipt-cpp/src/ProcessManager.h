// ProcessManager.h - 进程/模块枚举 + 系统环境检测（C++ 版）
#pragma once

#include "common.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <vector>
#include <algorithm>

namespace receipt {

struct ProcessInfo {
    uint32_t pid = 0;
    std::wstring name;
    std::wstring title;
    std::string arch;
    std::wstring path;
};

struct ModuleInfo {
    std::wstring name;
    std::wstring path;
    std::wstring baseAddr;
    std::wstring size;
};

class ProcessManager {
public:
    // 枚举进程
    static std::vector<ProcessInfo> ListProcesses() {
        std::vector<ProcessInfo> result;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return result;

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                ProcessInfo info;
                info.pid = pe.th32ProcessID;
                // 对齐 .NET Process.ProcessName 语义：去掉 .exe 扩展名
                info.name = pe.szExeFile;
                {
                    size_t dot = info.name.find_last_of(L'.');
                    if (dot != std::wstring::npos)
                        info.name = info.name.substr(0, dot);
                }
                info.title = GetWindowTitle(info.pid);
                info.arch = DetectArch(info.pid);
                info.path = GetProcessExePath(info.pid);
                result.push_back(info);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);

        std::sort(result.begin(), result.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
        });
        return result;
    }

    // 枚举进程模块
    static std::vector<ModuleInfo> ListModules(uint32_t pid) {
        std::vector<ModuleInfo> result;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc) return result;

        HMODULE mods[2048] = {0};
        DWORD needed = 0;
        if (!EnumProcessModules(hProc, mods, sizeof(mods), &needed)) {
            CloseHandle(hProc);
            return result;
        }

        int count = needed / sizeof(HMODULE);
        if (count > 2048) count = 2048;
        for (int i = 0; i < count; i++) {
            wchar_t path[MAX_PATH] = {0};
            GetModuleFileNameExW(hProc, mods[i], path, MAX_PATH);
            MODULEINFO mi{};
            GetModuleInformation(hProc, mods[i], &mi, sizeof(mi));

            ModuleInfo info;
            info.path = path;
            size_t pos = info.path.find_last_of(L"\\/");
            info.name = (pos == std::wstring::npos) ? L"?" : info.path.substr(pos + 1);
            wchar_t buf[64];
            swprintf_s(buf, L"0x%llX", reinterpret_cast<uint64_t>(mi.lpBaseOfDll));
            info.baseAddr = buf;
            info.size = std::to_wstring(mi.SizeOfImage);
            result.push_back(info);
        }
        CloseHandle(hProc);
        return result;
    }

    static std::string GetArch(uint32_t pid) { return DetectArch(pid); }

    // 当前进程是否管理员
    static bool IsElevated() {
        HANDLE tok = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
        TOKEN_ELEVATION te{};
        DWORD sz = 0;
        bool elevated = false;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &sz))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
        return elevated;
    }

    // 测试签名模式
    static bool IsTestSigningEnabled() {
        FILE* p = _wpopen(L"bcdedit.exe /enum {current}", L"r");
        if (!p) return false;
        char line[512];
        bool hasTestSigning = false, hasYes = false;
        while (fgets(line, sizeof(line), p)) {
            if (strstr(line, "testsigning")) hasTestSigning = true;
            if (strstr(line, "Yes") && hasTestSigning) hasYes = true;
        }
        _pclose(p);
        return hasTestSigning && hasYes;
    }

    // 易受攻击驱动阻止列表
    static bool IsVulnerableDriverBlocklistEnabled() {
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", 0, KEY_READ, &key) == ERROR_SUCCESS) {
            DWORD val = 0, size = sizeof(val), type = 0;
            if (RegQueryValueExW(key, L"VulnerableDriverBlocklistEnable", nullptr, &type, reinterpret_cast<LPBYTE>(&val), &size) == ERROR_SUCCESS) {
                RegCloseKey(key);
                if (val == 0) return false;
            } else {
                RegCloseKey(key);
            }
        }
        return true;  // 值缺失视为启用（Windows 默认）
    }

    // HVCI 内存完整性检测
    static bool IsHvciEnabled() {
        // 简化：读注册表 MemoryIntegrity 状态
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", 0, KEY_READ, &key) == ERROR_SUCCESS) {
            DWORD enabled = 0, size = sizeof(enabled);
            RegQueryValueExW(key, L"Enabled", nullptr, nullptr, reinterpret_cast<LPBYTE>(&enabled), &size);
            RegCloseKey(key);
            return enabled != 0;
        }
        return false;
    }

    // Secure Boot 状态（读 UEFI SecureBoot 固件变量）
    // 返回值：-1=无法确定，0=关闭，1=开启
    static int IsSecureBootEnabled() {
        BYTE buf[8] = {0};
        DWORD sz = GetFirmwareEnvironmentVariableW(L"SecureBoot", L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}", buf, sizeof(buf));
        if (sz == 0) return -1;  // 变量不存在/读取失败（可能是 BIOS 模式，无 UEFI SecureBoot）
        return buf[0] ? 1 : 0;
    }

    // 2026 驱动策略（内核信任策略）是否已激活强制。
    // 读 CiTool 导出的策略状态：注册表 CI\Config 下是否有 Windows Driver Policy 强制标记。
    // 返回 true=已强制（交叉签名驱动被拒），false=评估模式或未激活（仍有窗口）。
    static bool IsWindowsDriverPolicyEnforced() {
        // Windows Driver Policy 的 GUID：{8F9CB695-5D48-48D6-A329-7202B44607E3}
        // 已激活强制时，CI 配置里会有对应策略条目。简化探测：读 CiTool 输出。
        FILE* p = _wpopen(L"CiTool.exe -lp", L"r");
        if (!p) return false;
        char line[1024];
        bool enforced = false;
        while (fgets(line, sizeof(line), p)) {
            // 找 Windows Driver Policy 且状态为 Enforced
            if (strstr(line, "8F9CB695-5D48-48D6-A329-7202B44607E3")) {
                // 该行是策略条目，状态在后续行；简化：同块内找 "Enforced"
                while (fgets(line, sizeof(line), p)) {
                    if (strstr(line, "Enforced")) { enforced = true; break; }
                    if (strstr(line, "Is Enforced")) { enforced = true; break; }
                    if (line[0] == '\r' || line[0] == '\n') break;
                }
                break;
            }
        }
        _pclose(p);
        return enforced;
    }

private:
    static std::string DetectArch(uint32_t pid) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (h) {
            BOOL wow64 = FALSE;
            IsWow64Process(h, &wow64);
            CloseHandle(h);
            return wow64 ? "x86" : "x64";
        }        return "x64";
    }

    static std::wstring GetWindowTitle(uint32_t pid) {
        struct Ctx { uint32_t pid; wchar_t title[512]; };
        Ctx ctx{pid, {0}};
        EnumWindows([](HWND h, LPARAM l) -> BOOL {
            auto* c = reinterpret_cast<Ctx*>(l);
            DWORD p = 0;
            GetWindowThreadProcessId(h, &p);
            if (p == c->pid && IsWindowVisible(h)) {
                GetWindowTextW(h, c->title, 512);
                return FALSE;
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
        return ctx.title;
    }

    static std::wstring GetProcessExePath(uint32_t pid) {
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!h) return {};
        wchar_t buf[MAX_PATH] = {0};
        DWORD sz = MAX_PATH;
        std::wstring path;
        if (QueryFullProcessImageNameW(h, 0, buf, &sz)) path = buf;
        CloseHandle(h);
        return path;
    }
};

} // namespace receipt
