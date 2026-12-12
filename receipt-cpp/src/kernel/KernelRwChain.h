// KernelRwChain.h - 多 provider 回退链管理器
#pragma once

#include "../common.h"
#include "../ProcessManager.h"
#include "KernelRw.h"
#include "Providers.h"
#include "EneTechIo.h"
#include "AsIO.h"
#include "WinIoStandard.h"
#include "Inpoutx64.h"
#include "MapMem.h"

namespace receipt {

class KernelRwChain {
public:
    static const std::vector<std::unique_ptr<IKernelRw>>& Providers() {
        static std::vector<std::unique_ptr<IKernelRw>> providers = [] {
            std::vector<std::unique_ptr<IKernelRw>> p;
            // 按「封禁风险从低到高」排序：黑名单为空的排最前，Cert 级封禁（最危险）排最后。
            // 旧顺序 Intel→RTCore→Dell 是反的：Dell 黑名单为空却排最后，导致先试最危险的 Intel。
            p.emplace_back(std::make_unique<DellDBUtilProvider>());   // 黑名单为空（抗检测最优）
            p.emplace_back(std::make_unique<WnBios64Provider>());     // 无 CVE，物理映射，无保护，通用平台
            p.emplace_back(std::make_unique<PgrHostControlProvider>()); // 无 CVE，物理映射，无保护，通用平台
            p.emplace_back(std::make_unique<EneIo64Provider>());      // 无 CVE，物理映射，无保护，通用平台
            p.emplace_back(std::make_unique<GlckIo2Provider>());      // 无 CVE，物理映射，AES 注册解锁，通用平台
            p.emplace_back(std::make_unique<MsiWinIoProvider>());     // 无 CVE，物理映射，无保护（需 WinIo.sys）
            p.emplace_back(std::make_unique<Inpoutx64Provider>());    // 无 CVE，RedFox 结构，offset 处理，通用平台
            p.emplace_back(std::make_unique<CormemProvider>());       // 无 CVE，MAPMEM 物理映射，通用平台
            p.emplace_back(std::make_unique<GdrvProvider>());         // CVE-2018-19320，MAPMEM 物理映射，通用平台
            p.emplace_back(std::make_unique<SysDrv3SProvider>());     // CVE-2022-22516，MAPMEM 物理映射，通用平台
            p.emplace_back(std::make_unique<AsIO2Provider>());        // 物理映射，无保护，通用平台
            p.emplace_back(std::make_unique<AsIO3Provider>());        // 物理映射，trusted-caller 保护，通用平台
            p.emplace_back(std::make_unique<EneTechIoProvider>());    // CVE-2023-4273，物理映射，通用平台
            p.emplace_back(std::make_unique<AmdPdfwProvider>());      // CVE-2023-20598，仅 AMD 平台
            p.emplace_back(std::make_unique<RTCore64Provider>());     // Page hash 级封禁
            p.emplace_back(std::make_unique<IntelNalProvider>());     // Cert 级封禁（最危险）
            return p;
        }();
        return providers;
    }

    static IKernelRw* Current() { return current_; }

    static std::vector<ProviderProbe> ProbeAll() {
        std::vector<ProviderProbe> list;
        for (auto& p : Providers()) {
            if (auto* base = dynamic_cast<KernelRwProviderBase*>(p.get()))
                list.push_back(base->probe());
        }
        return list;
    }

    // 依次尝试所有 provider，返回第一个加载成功的
    static IKernelRw* Load(std::wstring& log, int preferredIndex = -1) {
        std::wstring sb = L"共 " + std::to_wstring(Providers().size()) + L" 个 provider，开始回退加载...\n";

        auto tryLoad = [&](IKernelRw* p) -> bool {
            if (p->isLoaded()) {
                current_ = p;
                sb += L"[SKIP] " + std::wstring(p->name()) + L" 已加载，直接复用\n";
                return true;
            }
            std::wstring err = p->load();
            if (err.empty()) {
                current_ = p;
                wchar_t buf[128];
                swprintf_s(buf, L"[OK] 使用 %s（ntoskrnl 0x%llX）\n", p->name(), p->ntoskrnlBase());
                sb += buf;
                return true;
            }
            sb += L"[FAIL] " + std::wstring(p->name()) + L": " + err + L"\n";
            p->unload();
            return false;
        };

        auto& providers = Providers();
        if (preferredIndex >= 0 && preferredIndex < (int)providers.size()) {
            if (tryLoad(providers[preferredIndex].get())) { log = sb; return current_; }
        }
        for (int i = 0; i < (int)providers.size(); i++) {
            if (i == preferredIndex) continue;
            if (tryLoad(providers[i].get())) { log = sb; return current_; }
        }

        current_ = nullptr;
        sb += L"[FAIL] 所有 provider 均加载失败\n";
        sb += L"[诊断] 当前环境检查结果：\n";
        sb += ProcessManager::IsElevated()
            ? L"  · 管理员权限：已提升\n"
            : L"  · 管理员权限：未提升（SCM 加载内核驱动必须管理员）\n";
        sb += ProcessManager::IsHvciEnabled()
            ? L"  · HVCI 内存完整性：已启用 → 会拦截 BYOVD 利用链，需关闭后重试\n"
            : L"  · HVCI 内存完整性：未启用\n";
        sb += ProcessManager::IsVulnerableDriverBlocklistEnabled()
            ? L"  · 易受攻击驱动阻止列表：已启用 → 可能封禁漏洞驱动（错误码 1275）\n"
            : L"  · 易受攻击驱动阻止列表：未启用\n";
        {
            int sbState = ProcessManager::IsSecureBootEnabled();
            if (sbState == 1)
                sb += L"  · Secure Boot：已启用（交叉签名驱动的评估模式窗口取决于 2026 驱动策略状态）\n";
            else if (sbState == 0)
                sb += L"  · Secure Boot：未启用（可用 EfiGuard 等引导链方案加载未签名驱动）\n";
            else
                sb += L"  · Secure Boot：无法确定（可能为 BIOS/Legacy 模式）\n";
        }
        sb += ProcessManager::IsWindowsDriverPolicyEnforced()
            ? L"  · 2026 Windows 驱动策略：已强制 → 交叉签名驱动被拒，仅 WHCP 签名可用\n"
            : L"  · 2026 Windows 驱动策略：评估/未激活 → 仍存在交叉签名驱动加载窗口\n";
        sb += L"[提示] 若阻止列表已启用，请关闭「内核隔离」或补充未被封禁的驱动；若 HVCI 已启用，需关闭后重试。\n";
        log = sb;
        return nullptr;
    }

    static void Unload() {
        if (current_) { current_->unload(); current_ = nullptr; }
    }

private:
    static inline IKernelRw* current_ = nullptr;
};

} // namespace receipt
