// Syscall.h - Direct Syscall 基础设施（C++ 版）
// 从磁盘 ntdll 提取 SSN，生成 syscall shellcode，绕过被 hook 的内存 ntdll。
#pragma once

#include "../common.h"
#include <vector>
#include <cstring>

namespace receipt {

struct NtSection {
    uint32_t virtualAddress;
    uint32_t virtualSize;
    uint32_t rawAddress;
    uint32_t rawSize;
};

class Syscall {
public:
    // 从磁盘 ntdll 提取 Nt 函数的 syscall 号（SSN）。返回 0 表示失败。
    static uint32_t GetSyscallNumber(const char* functionName) {
        ensureLoaded();
        uint32_t funcRva = findExportRva(functionName);
        if (funcRva == 0) return 0;

        size_t funcOff = rvaToOffset(funcRva);
        if (funcOff == SIZE_MAX || funcOff + 32 > ntdll_.size()) return 0;

        // 扫描函数前 32 字节，找 mov eax, imm32 (B8 xx xx xx xx)。
        // 现代 ntdll 的 Nt 函数 stub 格式：mov r10,rcx; mov eax,SSN; [hook 检测桩]; syscall; ret。
        // SSN 即 B8 后的 4 字节立即数，不要求 B8 后紧跟 syscall（中间可能有 test/检测指令）。
        for (int i = 0; i < 32; i++) {
            size_t off = funcOff + i;
            if (off + 5 > ntdll_.size()) break;
            if (ntdll_[off] == 0xB8) {
                uint32_t ssn = *reinterpret_cast<uint32_t*>(&ntdll_[off + 1]);
                // 防御：SSN 应为合理范围（< 0x1000），避免误匹配到别的 B8 指令
                if (ssn != 0 && ssn < 0x1000)
                    return ssn;
            }
        }
        return 0;
    }

    // 找 syscall;ret (0F 05 C3) gadget 在内存 ntdll 的地址
    static uint64_t FindSyscallGadget() {
        ensureLoaded();
        HMODULE ntdllMod = GetModuleHandleW(L"ntdll.dll");
        if (!ntdllMod) return 0;
        uint64_t baseAddr = reinterpret_cast<uint64_t>(ntdllMod);

        for (auto& s : sections_) {
            size_t off = s.rawAddress;
            uint32_t scanLen = (s.rawSize < s.virtualSize) ? s.rawSize : s.virtualSize;
            size_t end = (off + scanLen < ntdll_.size()) ? (off + scanLen) : ntdll_.size();
            for (size_t i = off; i + 2 < end; i++) {
                if (ntdll_[i] == 0x0F && ntdll_[i + 1] == 0x05 && ntdll_[i + 2] == 0xC3) {
                    uint32_t rva = s.virtualAddress + static_cast<uint32_t>(i - off);
                    return baseAddr + rva;
                }
            }
        }
        return 0;
    }

private:
    static std::vector<uint8_t> ntdll_;
    static uint32_t exportRva_;
    static uint32_t exportSize_;
    static std::vector<NtSection> sections_;
    static bool loaded_;

    static void ensureLoaded() {
        if (loaded_) return;
        loaded_ = true;

        wchar_t winDir[MAX_PATH] = {0};
        GetWindowsDirectoryW(winDir, MAX_PATH);
        std::wstring path = std::wstring(winDir) + L"\\System32\\ntdll.dll";

        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return;
        DWORD size = GetFileSize(h, nullptr);
        ntdll_.resize(size);
        DWORD read = 0;
        ReadFile(h, ntdll_.data(), size, &read, nullptr);
        CloseHandle(h);

        if (ntdll_.size() < 0x40) return;
        uint32_t peOff = *reinterpret_cast<uint32_t*>(&ntdll_[0x3C]);
        if (peOff + 0x90 > ntdll_.size()) return;
        exportRva_ = *reinterpret_cast<uint32_t*>(&ntdll_[peOff + 0x88]);
        exportSize_ = *reinterpret_cast<uint32_t*>(&ntdll_[peOff + 0x8C]);

        uint16_t numSections = *reinterpret_cast<uint16_t*>(&ntdll_[peOff + 6]);
        uint32_t secOff = peOff + 0x108;
        sections_.clear();
        for (int i = 0; i < numSections; i++) {
            NtSection s{};
            s.virtualSize = *reinterpret_cast<uint32_t*>(&ntdll_[secOff + 8]);
            s.virtualAddress = *reinterpret_cast<uint32_t*>(&ntdll_[secOff + 12]);
            s.rawSize = *reinterpret_cast<uint32_t*>(&ntdll_[secOff + 16]);
            s.rawAddress = *reinterpret_cast<uint32_t*>(&ntdll_[secOff + 20]);
            sections_.push_back(s);
            secOff += 40;
        }
    }

    static size_t rvaToOffset(uint32_t rva) {
        for (auto& s : sections_) {
            if (rva >= s.virtualAddress && rva < s.virtualAddress + s.virtualSize)
                return static_cast<size_t>(s.rawAddress) + (rva - s.virtualAddress);
        }
        return rva;  // 头部区域
    }

    static uint32_t findExportRva(const char* name) {
        if (exportRva_ == 0 || exportSize_ == 0) return 0;
        size_t expOff = rvaToOffset(exportRva_);
        if (expOff == SIZE_MAX || expOff + 0x28 > ntdll_.size()) return 0;

        uint32_t numNames = *reinterpret_cast<uint32_t*>(&ntdll_[expOff + 0x18]);
        uint32_t addrNames = *reinterpret_cast<uint32_t*>(&ntdll_[expOff + 0x20]);
        uint32_t addrOrds = *reinterpret_cast<uint32_t*>(&ntdll_[expOff + 0x24]);
        uint32_t addrFuncs = *reinterpret_cast<uint32_t*>(&ntdll_[expOff + 0x1C]);

        size_t needleLen = strlen(name);
        for (uint32_t i = 0; i < numNames; i++) {
            size_t nameIdx = rvaToOffset(addrNames) + static_cast<size_t>(i) * 4;
            if (nameIdx + 4 > ntdll_.size()) continue;
            uint32_t nameRva = *reinterpret_cast<uint32_t*>(&ntdll_[nameIdx]);
            size_t nameOff = rvaToOffset(nameRva);
            if (nameOff + needleLen >= ntdll_.size()) continue;

            if (memcmp(&ntdll_[nameOff], name, needleLen) != 0) continue;

            size_t ordIdx = rvaToOffset(addrOrds) + static_cast<size_t>(i) * 2;
            if (ordIdx + 2 > ntdll_.size()) continue;
            uint16_t ord = *reinterpret_cast<uint16_t*>(&ntdll_[ordIdx]);

            size_t funcIdx = rvaToOffset(addrFuncs) + static_cast<size_t>(ord) * 4;
            if (funcIdx + 4 > ntdll_.size()) continue;
            return *reinterpret_cast<uint32_t*>(&ntdll_[funcIdx]);
        }
        return 0;
    }
};

// 静态成员定义
inline std::vector<uint8_t> Syscall::ntdll_;
inline uint32_t Syscall::exportRva_ = 0;
inline uint32_t Syscall::exportSize_ = 0;
inline std::vector<NtSection> Syscall::sections_;
inline bool Syscall::loaded_ = false;

} // namespace receipt
