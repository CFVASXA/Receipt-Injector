// ManualMapper.h - 手动映射（Manual Map）注入（C++ 版）
#pragma once

#include "../common.h"
#include <vector>
#include <fstream>

namespace receipt {

struct PeSection {
    uint32_t virtualAddress;
    uint32_t virtualSize;
    uint32_t sizeOfRawData;
    uint32_t pointerToRawData;
};

struct PeInfo {
    uint64_t imageBase;
    uint32_t sizeOfImage;
    uint32_t sizeOfHeaders;
    uint32_t addressOfEntryPoint;
    uint32_t importRva;
    uint32_t relocRva;
    uint32_t relocSize;
    std::vector<PeSection> sections;
};

class ManualMapper {
public:
    static InjectResult Inject(HANDLE hProc, uint32_t pid, const std::wstring& dllPath) {
        std::vector<uint8_t> file;
        if (!readFile(dllPath, file))
            return InjectResult::failure(L"读取 DLL 失败");

        PeInfo pe;
        if (!tryParsePe(file, pe))
            return InjectResult::failure(L"PE 解析失败");

        // 目标进程分配 SizeOfImage 内存
        void* remoteBase = VirtualAllocEx(hProc, nullptr, pe.sizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!remoteBase)
            return InjectResult::failure(L"VirtualAllocEx 失败：" + std::to_wstring(GetLastError()));
        uint64_t baseAddr = reinterpret_cast<uint64_t>(remoteBase);

        // 治本：中间失败路径统一释放 remoteBase，避免目标进程内整块 SizeOfImage 内存泄漏。
        auto failAndCleanup = [&](const std::wstring& msg) -> InjectResult {
            VirtualFreeEx(hProc, remoteBase, 0, MEM_RELEASE);
            return InjectResult::failure(msg);
        };

        SIZE_T written = 0;
        // 写 headers
        if (!WriteProcessMemory(hProc, remoteBase, file.data(), pe.sizeOfHeaders, &written))
            return failAndCleanup(L"写入 headers 失败");

        // 写各节
        for (auto& sec : pe.sections) {
            if (sec.sizeOfRawData == 0) continue;
            void* dest = reinterpret_cast<void*>(baseAddr + sec.virtualAddress);
            if (!WriteProcessMemory(hProc, dest, file.data() + sec.pointerToRawData, sec.sizeOfRawData, &written))
                return failAndCleanup(L"写入节失败");
        }

        // 重定位
        int64_t delta = static_cast<int64_t>(baseAddr - pe.imageBase);
        if (delta != 0 && !processRelocations(hProc, file, pe, baseAddr, delta))
            return failAndCleanup(L"重定位失败");

        // 解析导入表
        if (!resolveImports(hProc, file, pe, baseAddr))
            return failAndCleanup(L"导入表解析失败");

        // 写入口 shellcode 并执行
        uint64_t entryPoint = pe.addressOfEntryPoint != 0 ? baseAddr + pe.addressOfEntryPoint : 0;
        std::vector<uint8_t> shellcode = buildEntryShellcode(baseAddr, entryPoint);

        void* scAddr = VirtualAllocEx(hProc, nullptr, shellcode.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!scAddr)
            return failAndCleanup(L"分配 shellcode 失败");
        WriteProcessMemory(hProc, scAddr, shellcode.data(), shellcode.size(), &written);

        HANDLE thread = CreateRemoteThread(hProc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(scAddr), nullptr, 0, nullptr);
        if (!thread)
            return failAndCleanup(L"CreateRemoteThread 失败：" + std::to_wstring(GetLastError()));
        WaitForSingleObject(thread, 10000);
        CloseHandle(thread);

        wchar_t buf[128];
        swprintf_s(buf, L"手动映射注入成功 → PID %u，镜像基址 0x%llX（不在模块链表）", pid, baseAddr);
        return InjectResult::success(buf, baseAddr);
    }

private:
    static bool readFile(const std::wstring& path, std::vector<uint8_t>& out) {
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) return false;
        out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
        return !out.empty();
    }

    static bool tryParsePe(const std::vector<uint8_t>& f, PeInfo& pe) {
        if (f.size() < 0x40) return false;
        uint32_t eLfanew = *reinterpret_cast<const uint32_t*>(&f[0x3C]);
        if (eLfanew + 4 > f.size()) return false;
        if (f[eLfanew] != 'P' || f[eLfanew + 1] != 'E') return false;

        uint32_t fileHeader = eLfanew + 4;
        uint16_t numSections = *reinterpret_cast<const uint16_t*>(&f[fileHeader + 2]);
        uint16_t sizeOfOptional = *reinterpret_cast<const uint16_t*>(&f[fileHeader + 16]);

        uint32_t opt = fileHeader + 20;
        uint16_t magic = *reinterpret_cast<const uint16_t*>(&f[opt]);
        if (magic != 0x20B) return false;  // 仅 PE32+（x64）

        pe.imageBase = *reinterpret_cast<const uint64_t*>(&f[opt + 24]);
        pe.sizeOfImage = *reinterpret_cast<const uint32_t*>(&f[opt + 56]);
        pe.sizeOfHeaders = *reinterpret_cast<const uint32_t*>(&f[opt + 60]);
        pe.addressOfEntryPoint = *reinterpret_cast<const uint32_t*>(&f[opt + 16]);
        pe.importRva = *reinterpret_cast<const uint32_t*>(&f[opt + 120]);
        pe.relocRva = *reinterpret_cast<const uint32_t*>(&f[opt + 152]);
        pe.relocSize = *reinterpret_cast<const uint32_t*>(&f[opt + 156]);

        uint32_t secTable = opt + sizeOfOptional;
        if (secTable + static_cast<uint32_t>(numSections) * 40 > f.size()) return false;  // 节区表越界保护
        pe.sections.clear();
        for (int i = 0; i < numSections; i++) {
            uint32_t s = secTable + i * 40;
            PeSection sec{};
            sec.virtualSize = *reinterpret_cast<const uint32_t*>(&f[s + 8]);
            sec.virtualAddress = *reinterpret_cast<const uint32_t*>(&f[s + 12]);
            sec.sizeOfRawData = *reinterpret_cast<const uint32_t*>(&f[s + 16]);
            sec.pointerToRawData = *reinterpret_cast<const uint32_t*>(&f[s + 20]);
            pe.sections.push_back(sec);
        }
        return true;
    }

    static bool tryRvaToOffset(const PeInfo& pe, uint32_t rva, uint32_t& offset) {
        for (auto& sec : pe.sections) {
            uint32_t maxSize = (sec.virtualSize > sec.sizeOfRawData) ? sec.virtualSize : sec.sizeOfRawData;
            if (rva >= sec.virtualAddress && rva < sec.virtualAddress + maxSize) {
                offset = rva - sec.virtualAddress + sec.pointerToRawData;
                return true;
            }
        }
        offset = 0;
        return false;
    }

    static bool processRelocations(HANDLE hProc, const std::vector<uint8_t>& f, const PeInfo& pe, uint64_t baseAddr, int64_t delta) {
        if (pe.relocRva == 0 || pe.relocSize == 0) return true;

        uint32_t cur = 0;
        while (cur < pe.relocSize) {
            uint32_t blockOff;
            if (!tryRvaToOffset(pe, pe.relocRva + cur, blockOff)) return false;
            if (blockOff + 8 > f.size()) break;

            uint32_t pageRva = *reinterpret_cast<const uint32_t*>(&f[blockOff]);
            uint32_t blockSize = *reinterpret_cast<const uint32_t*>(&f[blockOff + 4]);
            if (blockSize == 0) break;

            int count = (blockSize - 8) / 2;
            for (int i = 0; i < count; i++) {
                uint16_t entry = *reinterpret_cast<const uint16_t*>(&f[blockOff + 8 + i * 2]);
                int type = entry >> 12;
                int off = entry & 0xFFF;
                if (type == 10) {  // IMAGE_REL_BASED_DIR64
                    uint64_t target = baseAddr + pageRva + off;
                    uint64_t val = 0;
                    SIZE_T read = 0;
                    if (ReadProcessMemory(hProc, reinterpret_cast<void*>(target), &val, 8, &read)) {
                        val += delta;
                        WriteProcessMemory(hProc, reinterpret_cast<void*>(target), &val, 8, nullptr);
                    }
                }
            }
            cur += blockSize;
        }
        return true;
    }

    static bool resolveImports(HANDLE hProc, const std::vector<uint8_t>& f, const PeInfo& pe, uint64_t baseAddr) {
        if (pe.importRva == 0) return true;

        uint32_t descRva = pe.importRva;
        while (true) {
            uint32_t descOff;
            if (!tryRvaToOffset(pe, descRva, descOff)) return true;
            if (descOff + 20 > f.size()) return true;

            uint32_t oft = *reinterpret_cast<const uint32_t*>(&f[descOff]);
            uint32_t nameRva = *reinterpret_cast<const uint32_t*>(&f[descOff + 12]);
            uint32_t ft = *reinterpret_cast<const uint32_t*>(&f[descOff + 16]);
            if (oft == 0 && nameRva == 0) break;

            uint32_t nameOff;
            if (!tryRvaToOffset(pe, nameRva, nameOff)) return false;
            std::string dllName = readCString(f, nameOff);

            HMODULE dllHandle = LoadLibraryA(dllName.c_str());
            if (!dllHandle)
                return false;

            uint32_t thunkRva = (oft != 0) ? oft : ft;
            for (int i = 0; ; i++) {
                uint32_t thunkOff;
                if (!tryRvaToOffset(pe, thunkRva + i * 8, thunkOff)) break;
                if (thunkOff + 8 > f.size()) break;
                uint64_t thunkVal = *reinterpret_cast<const uint64_t*>(&f[thunkOff]);
                if (thunkVal == 0) break;

                uint64_t funcAddr;
                if (thunkVal & 0x8000000000000000ULL) {
                    funcAddr = reinterpret_cast<uint64_t>(GetProcAddress(dllHandle, MAKEINTRESOURCEA(thunkVal & 0xFFFF)));
                } else {
                    uint32_t byNameOff;
                    if (!tryRvaToOffset(pe, static_cast<uint32_t>(thunkVal), byNameOff)) break;
                    std::string funcName = readCString(f, byNameOff + 2);
                    funcAddr = reinterpret_cast<uint64_t>(GetProcAddress(dllHandle, funcName.c_str()));
                }

                uint64_t iatAddr = baseAddr + ft + i * 8;
                WriteProcessMemory(hProc, reinterpret_cast<void*>(iatAddr), &funcAddr, 8, nullptr);
            }
            descRva += 20;
        }
        return true;
    }

    static std::string readCString(const std::vector<uint8_t>& f, uint32_t offset) {
        std::string s;
        for (uint32_t i = offset; i < f.size(); i++) {
            if (f[i] == 0) break;
            s += static_cast<char>(f[i]);
        }
        return s;
    }

    // 调用 DllMain(base, DLL_PROCESS_ATTACH, 0)
    static std::vector<uint8_t> buildEntryShellcode(uint64_t baseAddr, uint64_t entryPoint) {
        std::vector<uint8_t> b;
        b.push_back(0x48); b.push_back(0x83); b.push_back(0xEC); b.push_back(0x28);  // sub rsp,0x28
        b.push_back(0x48); b.push_back(0xB9);                                        // mov rcx, baseAddr
        for (int i = 0; i < 8; i++) b.push_back((baseAddr >> (i * 8)) & 0xFF);
        b.push_back(0xBA); b.push_back(0x01); b.push_back(0x00); b.push_back(0x00); b.push_back(0x00);  // mov edx,1
        b.push_back(0x45); b.push_back(0x31); b.push_back(0xC0);                      // xor r8d,r8d
        b.push_back(0x48); b.push_back(0xB8);                                        // mov rax, entryPoint
        for (int i = 0; i < 8; i++) b.push_back((entryPoint >> (i * 8)) & 0xFF);
        b.push_back(0xFF); b.push_back(0xD0);                                        // call rax
        b.push_back(0x48); b.push_back(0x83); b.push_back(0xC4); b.push_back(0x28);  // add rsp,0x28
        b.push_back(0xC3);                                                           // ret
        return b;
    }
};

} // namespace receipt
