// SelfTest.h - 沙盒自动化自检模式（--selftest）
#pragma once

#include "common.h"
#include "Logger.h"
#include "ProcessManager.h"
#include "evasion/Evasion.h"
#include "evasion/Cloak.h"
#include "injection/Syscall.h"
#include "HypervisorDetect.h"

namespace receipt {

class SelfTest {
public:
    // 返回退出码：0=全部通过，非 0=失败数量
    static int Run(int argc, wchar_t** argv) {
        int passed = 0, failed = 0;

        auto check = [&](const wchar_t* name, bool ok) {
            if (ok) { RLOG_INFO(std::wstring(L"[PASS] ") + name); passed++; }
            else { RLOG_ERROR(std::wstring(L"[FAIL] ") + name); failed++; }
        };

        RLOG_INFO(L"==== Receipt 自检开始 ====");

        // 1. 管理员权限
        check(L"管理员权限", ProcessManager::IsElevated());

        // 2. 环境检测
        bool blocklist = ProcessManager::IsVulnerableDriverBlocklistEnabled();
        bool hvci = ProcessManager::IsHvciEnabled();
        RLOG_INFO(std::wstring(L"[INFO] 阻止列表: ") + (blocklist ? L"启用" : L"关闭") +
                  L", HVCI: " + (hvci ? L"开启" : L"关闭"));
        check(L"HVCI 关闭（可加载 BYOVD 驱动）", !hvci);

        // 3. API 解析
        check(L"LoadLibraryW 解析", ResolveLoadLibraryW() != nullptr);
        check(L"LdrLoadDll 解析", ResolveLdrLoadDll() != nullptr);

        // 4. 哈希函数
        uint32_t h1 = Evasion::Ror13Hash("NtAllocateVirtualMemory");
        uint32_t h2 = Evasion::Ror13Hash("ntallocatevirtualmemory");
        check(L"ROR13 大小写不敏感", h1 == h2);

        // 5. 字符串加解密对称性
        std::vector<uint8_t> enc = Evasion::EncryptString("ReceiptSelfTest", 0x12345678);
        std::string dec = Evasion::DecryptString(enc, 0x12345678);
        check(L"字符串加解密对称", dec == "ReceiptSelfTest");

        // 6. syscall 号提取
        uint32_t ssn = Syscall::GetSyscallNumber("NtAllocateVirtualMemory");
        RLOG_INFO(std::wstring(L"[INFO] NtAllocateVirtualMemory SSN = 0x") + toHexW(ssn));
        check(L"SSN 提取（非 0）", ssn != 0);

        // 7. 虚拟化 / Hypervisor 检测（vT）—— 只做信息输出，不判定通过/失败
        {
            auto hv = HypervisorDetect::Detect();
            RLOG_INFO(std::wstring(L"[INFO] vT 虚拟化检测：") +
                (hv.isVirtual ? L"命中 " + hv.friendlyName : L"物理机") +
                L"，评分 " + std::to_wstring(hv.score));
            for (auto& c : hv.checks) {
                RLOG_INFO(std::wstring(c.detected ? L"  [命中] " : L"  [未中] ") + c.name + L"：" + c.detail);
            }
        }

        RLOG_INFO(std::wstring(L"==== 自检结束：通过 ") + std::to_wstring(passed) +
                  L" 项，失败 " + std::to_wstring(failed) + L" 项 ====");

        return failed == 0 ? 0 : failed;
    }

private:
    static std::wstring toHexW(uint32_t v) {
        wchar_t buf[32];
        swprintf_s(buf, L"%X", v);
        return buf;
    }
};

} // namespace receipt
