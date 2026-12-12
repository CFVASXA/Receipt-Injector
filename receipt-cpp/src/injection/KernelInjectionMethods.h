// KernelInjectionMethods.h - 驱动级注入方法（requiresDriver=true，集中放置）
#pragma once

#include "IInjectMethod.h"
#include "InjectUtils.h"
#include "../drv/Driver.h"
#include "../kernel/KernelRwChain.h"
#include "../kernel/KernelMapper.h"

namespace receipt {

// ============ 驱动级手动映射注入 DLL（内核手动映射，不调 LoadLibrary） ============
// 驱动 attach 到目标进程，内核态解析 DLL PE（节映射+重定位+导入表解析），
// 手动映射进目标进程，不调 LoadLibrary，DLL 不进模块链表，隐蔽性最高。
struct KernelManualMapDllMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动手动映射 DLL（内核）"; }
    const wchar_t* description() const override { return L"驱动内核态手动映射 DLL（节映射+重定位+导入解析），不调 LoadLibrary、不进模块链表，隐蔽性最高。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");

        // 读 DLL 文件字节
        HANDLE h = CreateFileW(ctx.dllPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return InjectResult::failure(L"无法打开 DLL：" + ctx.dllPath);
        DWORD size = GetFileSize(h, nullptr);
        if (size == 0 || size == INVALID_FILE_SIZE) { CloseHandle(h); return InjectResult::failure(L"DLL 大小异常"); }
        std::vector<uint8_t> data(size);
        DWORD read = 0;
        ReadFile(h, data.data(), size, &read, nullptr);
        CloseHandle(h);

        uint64_t mappedBase = 0;
        bool ok = Driver::KernelManualMapDll(ctx.pid, data, mappedBase);
        if (ok) {
            wchar_t buf[128];
            swprintf_s(buf, L"驱动手动映射 DLL 成功 → PID %u", ctx.pid);
            return InjectResult::success(buf);
        }
        return InjectResult::failure(L"驱动手动映射 DLL 失败");
    }
};

// ============ 驱动级 Section 映射注入 DLL（增强版映射注入） ============
// 驱动创建 section，把完整 DLL 文件映射进目标进程，内核 APC 执行 DllMain。
// 与 Thunk（只映射 shellcode）区别：映射完整 DLL，DllMain 正常初始化。
struct KernelSectionInjectMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动 Section 映射 DLL（内核）"; }
    const wchar_t* description() const override { return L"驱动创建 section 映射完整 DLL 进目标进程，内核 APC 执行 DllMain（增强版映射注入的驱动级版本）。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");

        HANDLE h = CreateFileW(ctx.dllPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return InjectResult::failure(L"无法打开 DLL：" + ctx.dllPath);
        DWORD size = GetFileSize(h, nullptr);
        if (size == 0 || size == INVALID_FILE_SIZE) { CloseHandle(h); return InjectResult::failure(L"DLL 大小异常"); }
        std::vector<uint8_t> data(size);
        DWORD read = 0;
        ReadFile(h, data.data(), size, &read, nullptr);
        CloseHandle(h);

        uint32_t tid = InjectUtils::FindThread(ctx.pid);
        if (tid == 0)
            return InjectResult::failure(L"未找到目标线程");

        bool ok = Driver::KernelSectionInjectDll(ctx.pid, tid, data);
        if (ok) {
            wchar_t buf[128];
            swprintf_s(buf, L"驱动 Section 映射 DLL 成功 → PID %u", ctx.pid);
            return InjectResult::success(buf);
        }
        return InjectResult::failure(L"驱动 Section 映射 DLL 失败");
    }
};

// ============ 驱动级线程劫持注入（复用目标线程执行流，不创建新线程） ============
struct KernelThreadHijackMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动线程劫持（内核）"; }
    const wchar_t* description() const override { return L"驱动改写目标线程 RIP 指向 shellcode（调 LdrLoadDll），执行完恢复原 RIP，不创建新线程，规避远程线程检测。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");

        uint32_t tid = InjectUtils::FindThread(ctx.pid);
        if (tid == 0)
            return InjectResult::failure(L"未找到目标线程");

        void* ldrLoadDll = ResolveLdrLoadDll();
        if (!ldrLoadDll)
            return InjectResult::failure(L"LdrLoadDll 地址解析失败");

        bool ok = Driver::KernelThreadHijack(ctx.pid, tid, reinterpret_cast<uint64_t>(ldrLoadDll), ctx.dllPath);
        if (ok) {
            wchar_t buf[128];
            swprintf_s(buf, L"驱动线程劫持成功 → PID %u TID %u", ctx.pid, tid);
            return InjectResult::success(buf);
        }
        return InjectResult::failure(L"驱动线程劫持失败");
    }
};

// ============ 驱动级模块践踏注入（覆写合法 DLL 入口点，APC 触发，执行完恢复） ============
// 驱动 attach 到目标进程，找合法签名 DLL（user32/gdi32 等），备份其入口点字节，
// 覆写为 LoadLibraryW shellcode + 路径，内核 APC 触发入口点执行，完成后恢复原字节。
// 载荷躲藏在合法模块映像内，规避内存扫描与 RWX 检测。
struct KernelModuleStompMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动模块践踏（内核）"; }
    const wchar_t* description() const override { return L"驱动覆写目标进程内合法 DLL 入口点为 LoadLibraryW shellcode，APC 触发执行后恢复原字节，载荷躲藏在合法模块映像内规避扫描。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");

        void* loadLibraryW = ResolveLoadLibraryW();
        if (!loadLibraryW)
            return InjectResult::failure(L"LoadLibraryW 地址解析失败");

        uint32_t tid = InjectUtils::FindThread(ctx.pid);
        if (tid == 0)
            return InjectResult::failure(L"未找到目标线程");

        bool ok = Driver::KernelModuleStomp(ctx.pid, tid, reinterpret_cast<uint64_t>(loadLibraryW), ctx.dllPath);
        if (ok) {
            wchar_t buf[128];
            swprintf_s(buf, L"驱动模块践踏成功 → PID %u TID %u", ctx.pid, tid);
            return InjectResult::success(buf);
        }
        return InjectResult::failure(L"驱动模块践踏失败");
    }
};

// ============ 驱动级手动映射注入（BYOVD + kdmapper） ============
// 通过漏洞驱动（BYOVD）取得内核任意写，手动映射 unsigned 驱动到内核（反射式驱动加载）。
// 这是"驱动直接映射"的注入方法体现：把目标 .sys 手动映射进内核，绕过签名验证。
struct KernelManualMapMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动手动映射（BYOVD + kdmapper）"; }
    const wchar_t* description() const override { return L"通过漏洞驱动取得内核任意写，手动映射 unsigned 驱动到内核（反射式驱动加载），绕过签名验证。"; }
    bool requiresDriver() const override { return false; }  // 不依赖 ReceiptDriver，用 BYOVD 后端
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        // 目标文件是 .sys 驱动（而非 DLL）
        std::wstring drvPath = ctx.dllPath;
        if (drvPath.empty())
            return InjectResult::failure(L"请指定要映射的驱动文件（.sys）");

        // 读驱动文件
        HANDLE h = CreateFileW(drvPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return InjectResult::failure(L"无法打开驱动文件：" + drvPath);
        DWORD size = GetFileSize(h, nullptr);
        if (size == 0 || size == INVALID_FILE_SIZE) { CloseHandle(h); return InjectResult::failure(L"驱动文件大小异常"); }
        std::vector<uint8_t> data(size);
        DWORD read = 0;
        ReadFile(h, data.data(), size, &read, nullptr);
        CloseHandle(h);

        // 确保 BYOVD 后端加载
        if (!KernelRwChain::Current()) {
            std::wstring log;
            if (!KernelRwChain::Load(log)) {
                return InjectResult::failure(L"BYOVD 后端加载失败：\n" + log);
            }
        }

        std::wstring log;
        uint64_t base = KernelMapper::Map(KernelRwChain::Current(), data, log);
        if (base != 0) {
            wchar_t buf[256];
            swprintf_s(buf, L"驱动手动映射成功，内核基址 0x%llX", base);
            return InjectResult::success(buf, base);
        }
        return InjectResult::failure(L"驱动手动映射失败：\n" + log);
    }
};

// ============ 驱动级进程保护注入 ============
struct KernelProtectMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动保护进程（Ob 回调）"; }
    const wchar_t* description() const override { return L"通过驱动 Ob 回调保护目标进程，剥离句柄敏感权限，阻止其他进程读取/终止。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");
        return Driver::ProtectProcess(ctx.pid)
            ? InjectResult::success(L"驱动进程保护已启用（Ob 回调）")
            : InjectResult::failure(L"驱动进程保护失败");
    }
};

// ============ 驱动级痕迹擦除 ============
struct KernelEraseMethod : IInjectMethod {
    const wchar_t* name() const override { return L"驱动擦除痕迹（映像头）"; }
    const wchar_t* description() const override { return L"通过驱动擦除驱动自身映像头（PE 头/加载器存根），对抗内存取证重建。"; }
    bool requiresDriver() const override { return true; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        (void)ctx;
        if (!Driver::IsLoaded())
            return InjectResult::failure(L"需要驱动（驱动设置页加载）");
        return Driver::EraseTraces()
            ? InjectResult::success(L"驱动映像头已擦除")
            : InjectResult::failure(L"驱动擦除失败");
    }
};

} // namespace receipt
