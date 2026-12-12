// HypervisorDetect.h - 虚拟化 / Hypervisor（VT-x）环境检测（C++ 版）
//
// 用途：识别当前是否运行在虚拟机 / 沙箱 / 分析环境中（Hyper-V、VMware、
//       VirtualBox、KVM、Xen、Parallels、bhyve 等）。
// 多维度交叉评分：单一维度易被绕过，综合评分提高置信度。全部为用户态检测，
// 无内核/蓝屏风险。
//
// 检测维度（借鉴 KDU Hamakaze 的 hvdetect.cpp 权威 vendor 分类 + 增强环境检测）：
//   1. CPUID 0x40000000  →  hypervisor vendor 字符串（最权威，12 字节）
//   2. CPUID leaf 1 ECX bit31  →  hypervisor present 位
//   3. NtQuerySystemInformation(SystemHypervisorDetailInformation)  →  内核接口（优先）
//   4. 固件信息（WMI Win32_ComputerSystem Manufacturer/Model）
//   5. MAC 地址前缀（VMware/VBox/Hyper-V/Xen/Parallels 的 OUI）
//   6. 注册表/设备痕迹（VMware Tools / VBox / Hyper-V guest 服务）
//   7. 硬件资源（CPU 核数 / 内存异常小）
//
#pragma once

#include "common.h"
#include <intrin.h>
#include <iphlpapi.h>
#include <wbemidl.h>
#include <vector>
#include <algorithm>
#include <cstdio>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")

namespace receipt {

class HypervisorDetect {
public:
    enum class Vendor {
        Unknown = 0,
        None,          // 物理机（未检测到 hypervisor）
        Microsoft,     // Hyper-V
        VMware,
        VirtualBox,
        KVM,
        Xen,
        Parallels,
        Qemu,
        Bhyve,
        Acrn,
    };

    struct CheckResult {
        std::wstring name;      // 检测项名称
        bool detected = false;  // 是否命中（判定为虚拟化痕迹）
        std::wstring detail;    // 命中细节
        int weight = 1;         // 评分权重
    };

    struct Report {
        bool isVirtual = false;         // 综合判定
        int score = 0;                  // 命中评分
        Vendor vendor = Vendor::None;   // 识别出的厂商
        std::wstring vendorName;        // CPUID/内核返回的原始 vendor 字符串
        std::wstring friendlyName;      // 厂商友好名
        std::vector<CheckResult> checks;
    };

    // 执行完整检测，返回综合报告。
    static Report Detect() {
        Report r;
        CheckResult c;

        // ---- 维度 1：CPUID leaf 1 ECX bit31（hypervisor present 位）----
        c = CheckCpuidHypervisorBit();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 2：CPUID 0x40000000 vendor 字符串 ----
        c = CheckCpuidVendorString(r.vendorName);
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 3：内核 SystemHypervisorDetailInformation ----
        c = CheckKernelHypervisorDetail();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 4：固件信息（WMI）----
        c = CheckFirmware();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 5：MAC 地址前缀 ----
        c = CheckMacPrefix();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 6：注册表/设备痕迹 ----
        c = CheckRegistryTraces();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 维度 7：硬件资源 ----
        c = CheckHardwareResources();
        if (c.detected) r.score += c.weight;
        r.checks.push_back(c);

        // ---- 综合判定 ----
        // vendor 字符串是决定性证据；其余维度作辅助佐证。
        if (!r.vendorName.empty()) {
            r.vendor = ClassifyVendor(r.vendorName);
            r.friendlyName = FriendlyNameOf(r.vendor, r.vendorName);
            r.isVirtual = true;
        } else if (r.score >= 3) {
            // 无 vendor 字符串但多个辅助维度命中 → 判定为虚拟化（可能被隐藏了 vendor）
            r.vendor = Vendor::Unknown;
            r.friendlyName = L"未知（多维度命中）";
            r.isVirtual = true;
        } else {
            r.vendor = Vendor::None;
            r.friendlyName = L"物理机";
            r.isVirtual = false;
        }

        return r;
    }

private:
    // ---- 辅助：执行 CPUID ----
    static void Cpuid(int leaf, int subleaf, int regs[4]) {
        __cpuidex(regs, leaf, subleaf);
    }

    // ---- 维度 1：CPUID leaf 1 ECX bit31 ----
    static CheckResult CheckCpuidHypervisorBit() {
        CheckResult r;
        r.name = L"CPUID.1:ECX[31] Hypervisor Present";
        r.weight = 3;
        int regs[4] = {0};
        Cpuid(1, 0, regs);
        r.detected = (regs[2] & 0x80000000) != 0;
        r.detail = r.detected ? L"ECX bit31=1（存在 hypervisor）" : L"ECX bit31=0（无 hypervisor）";
        return r;
    }

    // ---- 维度 2：CPUID 0x40000000 vendor 字符串 ----
    static CheckResult CheckCpuidVendorString(std::wstring& outVendor) {
        CheckResult r;
        r.name = L"CPUID.0x40000000 Vendor String";
        r.weight = 4;
        int regs[4] = {0};
        Cpuid(0x40000000, 0, regs);
        uint32_t maxLeaf = (uint32_t)regs[0];

        char vendor[13] = {0};
        memcpy(&vendor[0], &regs[1], 4);
        memcpy(&vendor[4], &regs[2], 4);
        memcpy(&vendor[8], &regs[3], 4);
        vendor[12] = '\0';

        bool printable = true;
        for (int i = 0; i < 12 && vendor[i]; i++) {
            if ((unsigned char)vendor[i] < 0x20 || (unsigned char)vendor[i] > 0x7E) {
                printable = false;
                break;
            }
        }

        if (printable && vendor[0] != '\0') {
            // 转宽字符
            int len = MultiByteToWideChar(CP_ACP, 0, vendor, -1, nullptr, 0);
            std::wstring w(len, L'\0');
            MultiByteToWideChar(CP_ACP, 0, vendor, -1, &w[0], len);
            while (!w.empty() && (w.back() == L'\0' || w.back() == L' ')) w.pop_back();
            outVendor = w;
            r.detected = true;
            r.detail = L"vendor=\"" + w + L"\" maxLeaf=0x" + ToHex(maxLeaf);
        } else {
            r.detected = false;
            r.detail = L"无可读 vendor 字符串（maxLeaf=0x" + ToHex(maxLeaf) + L"）";
        }
        return r;
    }

    // ---- 维度 3：内核 SystemHypervisorDetailInformation ----
    static CheckResult CheckKernelHypervisorDetail() {
        CheckResult r;
        r.name = L"NtQuerySystemInformation HypervisorDetail";
        r.weight = 4;

        using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(int, PVOID, ULONG, PULONG);
        auto ntQuery = reinterpret_cast<NtQuerySystemInformationFn>(
            Resolve(L"ntdll.dll", "NtQuerySystemInformation"));
        if (!ntQuery) {
            r.detected = false;
            r.detail = L"NtQuerySystemInformation 不可用";
            return r;
        }

        // SystemHypervisorDetailInformation = 158
        const int SystemHypervisorDetailInformation = 158;
        BYTE buf[64] = {0};
        ULONG retLen = 0;
        NTSTATUS st = ntQuery(SystemHypervisorDetailInformation, buf, sizeof(buf), &retLen);
        if (NT_SUCCESS(st)) {
            r.detected = true;
            r.detail = L"内核报告 hypervisor 存在";
        } else {
            r.detected = false;
            r.detail = L"内核未报告 hypervisor";
        }
        return r;
    }

    // ---- 维度 4：固件信息（WMI Win32_ComputerSystem）----
    static CheckResult CheckFirmware() {
        CheckResult r;
        r.name = L"固件信息（Manufacturer/Model）";
        r.weight = 2;
        r.detected = false;

        // 用 WMI 查询（若无 WMI 则跳过，不算命中）
        // 通过 COM 的 IWbemLocator 查询 Win32_ComputerSystem
        std::wstring manufacturer, model;
        QueryWmiComputerSystem(manufacturer, model);

        if (!manufacturer.empty() || !model.empty()) {
            std::wstring lower = ToLower(manufacturer + L" " + model);
            bool hit = ContainsAny(lower, {
                L"vmware", L"virtualbox", L"virtual box", L"qemu", L"kvm",
                L"xen", L"parallels", L"microsoft corporation", L"innotek",
                L"red hat", L"bochs", L"openstack"
            });
            if (hit) {
                r.detected = true;
                r.detail = L"Manufacturer=\"" + manufacturer + L"\" Model=\"" + model + L"\"";
            } else {
                r.detail = L"未命中（" + manufacturer + L" " + model + L"）";
            }
        } else {
            r.detail = L"WMI 查询失败，跳过";
        }
        return r;
    }

    // ---- 维度 5：MAC 地址前缀 ----
    static CheckResult CheckMacPrefix() {
        CheckResult r;
        r.name = L"MAC 地址 OUI 前缀";
        r.weight = 2;
        r.detected = false;

        // 常见虚拟机 MAC OUI 前缀（前 3 字节）
        static const char* kKnownOuis[][2] = {
            { "00:05:69", "VMware" },
            { "00:0C:29", "VMware" },
            { "00:50:56", "VMware" },
            { "00:1C:14", "VMware" },
            { "08:00:27", "VirtualBox" },
            { "00:15:5D", "Hyper-V" },
            { "00:16:3E", "Xen" },
            { "00:1C:42", "Parallels" },
            { "52:54:00", "QEMU/KVM" },
            { "0A:00:27", "VirtualBox" },
        };

        std::wstring mac = GetFirstMacAddress();
        if (!mac.empty()) {
            std::string macA = ToAnsi(mac);
            // 取前 8 字符（"xx:xx:xx"）
            std::string prefix = macA.size() >= 8 ? macA.substr(0, 8) : macA;
            for (auto& oui : kKnownOuis) {
                if (_strnicmp(prefix.c_str(), oui[0], 8) == 0) {
                    r.detected = true;
                    r.detail = L"MAC=" + mac + L" → " + ToWide(oui[1]);
                    return r;
                }
            }
            r.detail = L"MAC=" + mac + L"（未命中已知 OUI）";
        } else {
            r.detail = L"无可用网卡";
        }
        return r;
    }

    // ---- 维度 6：注册表/设备痕迹 ----
    static CheckResult CheckRegistryTraces() {
        CheckResult r;
        r.name = L"注册表/设备痕迹";
        r.weight = 2;
        r.detected = false;

        static const wchar_t* kRegistryKeys[] = {
            L"SOFTWARE\\VMware, Inc.\\VMware Tools",
            L"SOFTWARE\\Oracle\\VirtualBox Guest Additions",
            L"SOFTWARE\\Wine",
            L"HARDWARE\\ACPI\\DSDT\\VBOX__",
            L"SYSTEM\\CurrentControlSet\\Services\\vmhgfs",
            L"SYSTEM\\CurrentControlSet\\Services\\VBoxService",
            L"SYSTEM\\CurrentControlSet\\Services\\vmicheartbeat",
            L"SYSTEM\\CurrentControlSet\\Services\\vmicvss",
            L"SYSTEM\\CurrentControlSet\\Services\\vmicshutdown",
            L"SYSTEM\\CurrentControlSet\\Services\\vmicguestinterface",
        };

        std::wstring found;
        for (auto& key : kRegistryKeys) {
            HKEY h = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &h) == ERROR_SUCCESS) {
                RegCloseKey(h);
                if (found.empty()) found = key;
                else found += L", " + std::wstring(key);
            }
        }

        if (!found.empty()) {
            r.detected = true;
            r.detail = L"命中键：" + found;
        } else {
            r.detail = L"无已知 VM 注册表痕迹";
        }
        return r;
    }

    // ---- 维度 7：硬件资源 ----
    static CheckResult CheckHardwareResources() {
        CheckResult r;
        r.name = L"硬件资源（CPU 核数 / 内存）";
        r.weight = 1;
        r.detected = false;

        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);

        uint32_t cores = si.dwNumberOfProcessors;
        uint64_t memGB = ms.ullTotalPhys / (1024ull * 1024ull * 1024ull);

        // 极低核数（<2）或极低内存（<1GB）是 VM 的弱信号
        bool weak = cores < 2 || memGB < 1;
        if (weak) {
            r.detected = true;
            r.detail = L"CPU=" + std::to_wstring(cores) + L" 核, 内存=" + std::to_wstring(memGB) + L"GB（异常偏小）";
        } else {
            r.detail = L"CPU=" + std::to_wstring(cores) + L" 核, 内存=" + std::to_wstring(memGB) + L"GB（正常）";
        }
        return r;
    }

    // ---- vendor 分类（借鉴 KDU g_KduHypervisorVendors）----
    static Vendor ClassifyVendor(const std::wstring& vendor) {
        std::wstring v = ToLower(vendor);
        if (ContainsAny(v, { L"microsoft hv", L"hv#1" })) return Vendor::Microsoft;
        if (ContainsAny(v, { L"vmware" })) return Vendor::VMware;
        if (ContainsAny(v, { L"vbox" })) return Vendor::VirtualBox;
        if (ContainsAny(v, { L"kvm" })) return Vendor::KVM;
        if (ContainsAny(v, { L"xen" })) return Vendor::Xen;
        if (ContainsAny(v, { L"prl hyperv", L"parallels" })) return Vendor::Parallels;
        if (ContainsAny(v, { L"qemu" })) return Vendor::Qemu;
        if (ContainsAny(v, { L"bhyve" })) return Vendor::Bhyve;
        if (ContainsAny(v, { L"acrn" })) return Vendor::Acrn;
        return Vendor::Unknown;
    }

    static std::wstring FriendlyNameOf(Vendor v, const std::wstring& vendorName) {
        switch (v) {
        case Vendor::Microsoft: return L"Microsoft Hyper-V";
        case Vendor::VMware: return L"VMware";
        case Vendor::VirtualBox: return L"Oracle VirtualBox";
        case Vendor::KVM: return L"KVM";
        case Vendor::Xen: return L"Xen";
        case Vendor::Parallels: return L"Parallels";
        case Vendor::Qemu: return L"QEMU";
        case Vendor::Bhyve: return L"bhyve";
        case Vendor::Acrn: return L"Project ACRN";
        case Vendor::Unknown: return vendorName.empty() ? L"未知" : vendorName;
        case Vendor::None: return L"物理机";
        }
        return L"物理机";
    }

    // ---- 辅助工具 ----
    static std::wstring ToHex(uint32_t v) {
        wchar_t buf[16];
        swprintf_s(buf, L"%X", v);
        return buf;
    }

    static std::wstring ToLower(std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
            return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c;
        });
        return s;
    }

    static std::string ToAnsi(const std::wstring& s) {
        if (s.empty()) return {};
        int len = WideCharToMultiByte(CP_ACP, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string a(len, '\0');
        WideCharToMultiByte(CP_ACP, 0, s.c_str(), -1, &a[0], len, nullptr, nullptr);
        while (!a.empty() && a.back() == '\0') a.pop_back();
        return a;
    }

    static std::wstring ToWide(const std::string& s) {
        if (s.empty()) return {};
        int len = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
        std::wstring w(len, L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], len);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        return w;
    }

    static bool ContainsAny(const std::wstring& haystack, std::initializer_list<std::wstring> needles) {
        for (const auto& n : needles) {
            if (haystack.find(n) != std::wstring::npos) return true;
        }
        return false;
    }

    // 获取第一个网卡的 MAC 地址字符串
    static std::wstring GetFirstMacAddress() {
        std::wstring mac;
        DWORD size = 0;
        if (GetAdaptersInfo(nullptr, &size) != ERROR_BUFFER_OVERFLOW || size == 0)
            return mac;
        std::vector<BYTE> buf(size);
        auto* adapters = reinterpret_cast<IP_ADAPTER_INFO*>(buf.data());
        if (GetAdaptersInfo(adapters, &size) != ERROR_SUCCESS)
            return mac;
        for (auto* a = adapters; a; a = a->Next) {
            wchar_t tmp[32];
            swprintf_s(tmp, L"%02X:%02X:%02X:%02X:%02X:%02X",
                a->Address[0], a->Address[1], a->Address[2],
                a->Address[3], a->Address[4], a->Address[5]);
            mac = tmp;
            break;
        }
        return mac;
    }

    // WMI 查询 Win32_ComputerSystem 的 Manufacturer/Model
    static void QueryWmiComputerSystem(std::wstring& manufacturer, std::wstring& model) {
        manufacturer.clear();
        model.clear();

        // 使用 IWbemLocator + IWbemServices 查询（需要 CoInitializeEx 已在调用方完成）
        HRESULT hr;
        IWbemLocator* locator = nullptr;
        hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, reinterpret_cast<void**>(&locator));
        if (FAILED(hr) || !locator) return;

        IWbemServices* services = nullptr;
        hr = locator->ConnectServer(
            const_cast<BSTR>(L"root\\cimv2"), nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
        if (FAILED(hr) || !services) { locator->Release(); return; }

        // 设置代理安全
        CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

        IEnumWbemClassObject* enumerator = nullptr;
        hr = services->ExecQuery(
            const_cast<BSTR>(L"WQL"),
            const_cast<BSTR>(L"SELECT Manufacturer, Model FROM Win32_ComputerSystem"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr, &enumerator);
        if (FAILED(hr) || !enumerator) { services->Release(); locator->Release(); return; }

        IWbemClassObject* obj = nullptr;
        ULONG returned = 0;
        hr = enumerator->Next(WBEM_INFINITE, 1, &obj, &returned);
        if (SUCCEEDED(hr) && obj && returned > 0) {
            VARIANT v;
            VariantInit(&v);
            if (SUCCEEDED(obj->Get(L"Manufacturer", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR)
                manufacturer = v.bstrVal;
            VariantClear(&v);
            VariantInit(&v);
            if (SUCCEEDED(obj->Get(L"Model", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR)
                model = v.bstrVal;
            VariantClear(&v);
            obj->Release();
        }
        enumerator->Release();
        services->Release();
        locator->Release();
    }
};

} // namespace receipt
