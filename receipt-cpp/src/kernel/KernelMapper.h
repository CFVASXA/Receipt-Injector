// KernelMapper.h - 内核手动映射器（kdmapper）：把驱动 PE 手动映射到内核，绕过签名验证
#pragma once

#include "../common.h"
#include "KernelRw.h"
#include "KernelUtils.h"

namespace receipt {

class KernelMapper {
public:
    static uint64_t Map(IKernelRw* rw, const std::vector<uint8_t>& data, std::wstring& log) {
        log.clear();
        if (!rw) { log = L"内核读写后端为空"; return 0; }
        if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z') { log = L"不是有效 PE"; return 0; }

        uint32_t peOff = ReadU32(data, 0x3C);
        if (peOff < 0x40 || peOff + 0x100 > data.size()) { log = L"PE 头偏移无效"; return 0; }
        if (ReadU16(data, peOff + 24) != 0x20B) { log = L"不是 64 位驱动"; return 0; }

        uint16_t optSize = ReadU16(data, peOff + 20);
        if (optSize < 0xF0) { log = L"可选头大小异常"; return 0; }

        uint16_t numSections = ReadU16(data, peOff + 6);
        uint32_t sizeOfImage = ReadU32(data, peOff + 0x50);
        uint32_t sizeOfHeaders = ReadU32(data, peOff + 0x54);
        if (sizeOfImage < 0x1000 || sizeOfImage > 64 * 1024 * 1024) { log = L"SizeOfImage 异常"; return 0; }
        uint64_t imageBase = ReadU64(data, peOff + 0x30);
        uint32_t entryPoint = ReadU32(data, peOff + 0x28);

        std::vector<uint8_t> local(sizeOfImage, 0);
        size_t copyHeaders = (sizeOfHeaders < data.size()) ? sizeOfHeaders : data.size();
        memcpy(local.data(), data.data(), copyHeaders);

        // 内核分配池
        uint64_t kernelBase = KernelUtils::AllocatePool(rw, sizeOfImage);
        if (kernelBase == 0) { log = L"内核内存分配失败"; return 0; }

        wchar_t buf[128];
        swprintf_s(buf, L"内核基址 0x%llX\n", kernelBase);
        log += buf;

        // 拷贝节区
        for (int i = 0; i < numSections; i++) {
            uint32_t secOff = peOff + 24 + optSize + i * 40;
            if (secOff + 40 > data.size()) { log += L"节区表越界\n"; KernelUtils::FreePool(rw, kernelBase); return 0; }
            uint32_t virtAddr = ReadU32(data, secOff + 12);
            uint32_t rawSize = ReadU32(data, secOff + 16);
            uint32_t rawOff = ReadU32(data, secOff + 20);
            if (rawSize == 0) continue;
            if (rawOff + rawSize > data.size() || virtAddr + rawSize > local.size()) {
                log += L"节区数据越界\n"; KernelUtils::FreePool(rw, kernelBase); return 0;
            }
            memcpy(local.data() + virtAddr, data.data() + rawOff, rawSize);
        }

        // 重定位
        int64_t delta = static_cast<int64_t>(kernelBase - imageBase);
        ApplyRelocations(local, peOff, delta);

        // 修复 SecurityCookie
        FixSecurityCookie(data, local, peOff);

        // 解析导入
        if (!ResolveImports(rw, local, peOff)) { log += L"导入解析失败\n"; KernelUtils::FreePool(rw, kernelBase); return 0; }

        // 写内核
        if (!rw->writeMemory(kernelBase, local.data(), sizeOfImage)) {
            log += L"写内核失败\n"; KernelUtils::FreePool(rw, kernelBase); return 0;
        }

        // 调 DriverEntry
        uint64_t entry = kernelBase + entryPoint;
        uint64_t status = 0;
        if (!KernelUtils::CallKernelFunction(rw, entry, status, 0, 0)) {
            log += L"调用 DriverEntry 失败（映射已完成）\n";
            return kernelBase;
        }
        swprintf_s(buf, L"DriverEntry 返回 0x%llX\n", status);
        log += buf;
        return kernelBase;
    }

private:
    static uint32_t ReadU32(const std::vector<uint8_t>& b, size_t off) {
        return *reinterpret_cast<const uint32_t*>(b.data() + off);
    }
    static uint16_t ReadU16(const std::vector<uint8_t>& b, size_t off) {
        return *reinterpret_cast<const uint16_t*>(b.data() + off);
    }
    static uint64_t ReadU64(const std::vector<uint8_t>& b, size_t off) {
        return *reinterpret_cast<const uint64_t*>(b.data() + off);
    }

    static void ApplyRelocations(std::vector<uint8_t>& local, uint32_t peOff, int64_t delta) {
        uint32_t relocRva = ReadU32(local, peOff + 0xB0);
        uint32_t relocSize = ReadU32(local, peOff + 0xB4);
        if (relocRva == 0 || relocSize == 0) return;

        int off = static_cast<int>(relocRva);
        int end = off + static_cast<int>(relocSize);
        if (end > (int)local.size()) end = (int)local.size();  // 治本：reloc 表越界钳制
        while (off + 8 <= end) {
            uint32_t pageRva = ReadU32(local, off);
            uint32_t blockSize = ReadU32(local, off + 4);
            // 治本：blockSize 来自 PE 文件（恶意/损坏可注入），必须校验。
            // blockSize < 8 时 (blockSize-8)/2 下溢为巨大值导致 count 异常；
            // off + blockSize 越界导致读到节外内存。二者都显式拒绝。
            if (blockSize == 0 || blockSize < 8 || off + blockSize > end) break;
            int count = (blockSize - 8) / 2;
            for (int i = 0; i < count; i++) {
                uint16_t item = ReadU16(local, off + 8 + i * 2);
                uint16_t type = item >> 12;
                uint16_t relOff = item & 0xFFF;
                if (type == 10) {  // DIR64
                    int addr = pageRva + relOff;
                    if (addr + 8 <= (int)local.size()) {
                        uint64_t val = ReadU64(local, addr);
                        val = static_cast<uint64_t>(static_cast<int64_t>(val) + delta);
                        memcpy(local.data() + addr, &val, 8);
                    }
                }
            }
            off += blockSize;
        }
    }

    static void FixSecurityCookie(const std::vector<uint8_t>& data, std::vector<uint8_t>& local, uint32_t peOff) {
        uint32_t loadCfgRva = ReadU32(data, peOff + 0x88 + 8 * 10);
        if (loadCfgRva == 0) return;
        if (loadCfgRva + 0x58 > local.size()) return;

        uint64_t cookieVa = ReadU64(local, loadCfgRva + 0x58);
        if (cookieVa == 0) return;
        uint64_t imageBase = ReadU64(data, peOff + 0x30);
        int64_t cookieOffset = static_cast<int64_t>(cookieVa) - static_cast<int64_t>(imageBase);
        if (cookieOffset < 0 || cookieOffset + 8 > (int64_t)local.size()) return;

        uint64_t current = ReadU64(local, cookieOffset);
        uint64_t defaultCookie = 0x2B992DDFA232;
        if (current == defaultCookie) {
            uint64_t newCookie = defaultCookie ^ GetCurrentProcessId() ^ GetCurrentThreadId();
            if (newCookie == defaultCookie) newCookie++;
            memcpy(local.data() + cookieOffset, &newCookie, 8);
        }
    }

    static bool ResolveImports(IKernelRw* rw, std::vector<uint8_t>& local, uint32_t peOff) {
        uint32_t importRva = ReadU32(local, peOff + 0x90);
        if (importRva == 0) return true;

        int off = static_cast<int>(importRva);
        while (off + 20 <= (int)local.size()) {
            uint32_t origThunk = ReadU32(local, off);
            uint32_t nameRva = ReadU32(local, off + 12);
            uint32_t firstThunk = ReadU32(local, off + 16);
            if (origThunk == 0 && firstThunk == 0) break;

            std::string moduleName = ReadAscii(local, nameRva);
            if (moduleName.empty()) { off += 20; continue; }

            uint64_t moduleBase = (_strnicmp(moduleName.c_str(), "ntoskrnl", 8) == 0 ||
                                   _strnicmp(moduleName.c_str(), "ntkrnl", 6) == 0)
                ? rw->ntoskrnlBase() : 0;

            int thunkOff = static_cast<int>(origThunk != 0 ? origThunk : firstThunk);
            int iatOff = static_cast<int>(firstThunk);
            while (thunkOff + 8 <= (int)local.size() && iatOff + 8 <= (int)local.size()) {
                uint64_t thunkVal = ReadU64(local, thunkOff);
                if (thunkVal == 0) break;
                std::string funcName;
                if ((thunkVal & 0x8000000000000000ULL) == 0) {
                    int nameOff = static_cast<int>((thunkVal & 0x7FFFFFFF) + 2);
                    if (nameOff >= (int)local.size()) return false;
                    funcName = ReadAscii(local, nameOff);
                }

                uint64_t resolved = !funcName.empty()
                    ? KernelUtils::GetKernelExport(rw, moduleBase != 0 ? moduleBase : rw->ntoskrnlBase(), funcName.c_str())
                    : 0;
                if (resolved == 0) return false;
                memcpy(local.data() + iatOff, &resolved, 8);
                thunkOff += 8;
                iatOff += 8;
            }
            off += 20;
        }
        return true;
    }

    static std::string ReadAscii(const std::vector<uint8_t>& data, int off) {
        if (off < 0 || off >= (int)data.size()) return {};
        std::string s;
        for (int i = off; i < (int)data.size() && data[i] != 0; i++) s += static_cast<char>(data[i]);
        return s;
    }
};

} // namespace receipt
