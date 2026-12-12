// InjectMethodRegistry.h - 注入方法注册表（C++ 版）：26 种方法
#pragma once

#include "IInjectMethod.h"
#include "ManualMapper.h"
#include "LoadLibraryMethods.h"
#include "HijackMethods.h"
#include "MappingMethods.h"
#include "AdvancedInjectionMethods.h"
#include "HijackAdvancedMethods.h"
#include "SyscallInjectionMethods.h"
#include "ThreadlessMethods.h"
#include "LdrShuffleMethods.h"
#include "ProcessManipulationMethods.h"
#include "ReflectiveMethods.h"
#include "ModernInjectionMethods.h"
#include "KernelInjectionMethods.h"

namespace receipt {

// 手动映射方法适配器
struct ManualMapMethod : IInjectMethod {
    const wchar_t* name() const override { return L"手动映射（Manual Map）"; }
    const wchar_t* description() const override { return L"在目标进程内手动模拟加载器映射 DLL（解析导入表/重定位），不调 LoadLibrary，DLL 不注册进模块链表，隐蔽性最高。"; }
    bool requiresDriver() const override { return false; }
    bool wow64Only() const override { return false; }

    InjectResult execute(const InjectContext& ctx) override {
        return ManualMapper::Inject(ctx.processHandle, ctx.pid, ctx.dllPath);
    }
};

// 注入方法注册表：集中定义全部 26 种注入方法
class InjectMethodRegistry {
public:
    static const std::vector<std::unique_ptr<IInjectMethod>>& All() {
        static std::vector<std::unique_ptr<IInjectMethod>> methods = build();
        return methods;
    }

private:
    static std::vector<std::unique_ptr<IInjectMethod>> build() {
        std::vector<std::unique_ptr<IInjectMethod>> m;
        // ============ 用户态方法（requiresDriver=false） ============
        m.emplace_back(std::make_unique<LoadLibraryMethod>());
        m.emplace_back(std::make_unique<ThreadHijackMethod>());
        m.emplace_back(std::make_unique<NtCreateThreadExMethod>());
        m.emplace_back(std::make_unique<ManualMapMethod>());
        m.emplace_back(std::make_unique<ApcMethod>());
        m.emplace_back(std::make_unique<RtlCreateUserThreadMethod>());
        m.emplace_back(std::make_unique<SetWindowsHookExMethod>());
        m.emplace_back(std::make_unique<ProcessHollowMethod>());
        m.emplace_back(std::make_unique<EarlyBirdMethod>());
        m.emplace_back(std::make_unique<SectionMapMethod>());
        m.emplace_back(std::make_unique<ModuleStompMethod>());
        m.emplace_back(std::make_unique<AtomBombingMethod>());
        m.emplace_back(std::make_unique<GadgetApcMethod>());
        m.emplace_back(std::make_unique<PpidSpoofMethod>());
        m.emplace_back(std::make_unique<ProxyDllMethod>());
        m.emplace_back(std::make_unique<SyscallInjectionMethod>());
        m.emplace_back(std::make_unique<WaitingThreadHijackMethod>());
        m.emplace_back(std::make_unique<EntryPointMethod>());
        m.emplace_back(std::make_unique<ThreadlessMethod>());
        m.emplace_back(std::make_unique<FunctionStompingMethod>());
        m.emplace_back(std::make_unique<LdrShuffleMethod>());
        m.emplace_back(std::make_unique<DllBlockingMethod>());
        // 进程操纵类（用户态）
        m.emplace_back(std::make_unique<ProcessDoppelgangingMethod>());
        m.emplace_back(std::make_unique<ProcessHerpaderpingMethod>());
        m.emplace_back(std::make_unique<ProcessGhostingMethod>());
        m.emplace_back(std::make_unique<DirtyVanityMethod>());
        m.emplace_back(std::make_unique<HandleDupMethod>());
        m.emplace_back(std::make_unique<NaturalProxyMethod>());
        // 反射式 / DLL Hollowing / Instrumentation（用户态）
        m.emplace_back(std::make_unique<RdiMethod>());
        m.emplace_back(std::make_unique<DllHollowingMethod>());
        m.emplace_back(std::make_unique<ProcessInstrumentationMethod>());
        // 前沿原语仿写（用户态，规避 EDR）
        m.emplace_back(std::make_unique<MockingjayMethod>());
        m.emplace_back(std::make_unique<StackBombingMethod>());
        m.emplace_back(std::make_unique<GhostInjectorMethod>());
        m.emplace_back(std::make_unique<ThreadNameCallingMethod>());
        m.emplace_back(std::make_unique<CaroKannMethod>());
        m.emplace_back(std::make_unique<PoolPartyMethod>());
        m.emplace_back(std::make_unique<PowerLoaderExMethod>());

        // ============ 驱动级方法（requiresDriver=true 或 BYOVD），集中放最下方 ============
        m.emplace_back(std::make_unique<KernelApcMethod>());
        m.emplace_back(std::make_unique<KernelApcLdrMethod>());
        m.emplace_back(std::make_unique<ThunkMethod>());
        m.emplace_back(std::make_unique<KernelManualMapDllMethod>());
        m.emplace_back(std::make_unique<KernelSectionInjectMethod>());
        m.emplace_back(std::make_unique<KernelThreadHijackMethod>());
        m.emplace_back(std::make_unique<KernelModuleStompMethod>());
        m.emplace_back(std::make_unique<Wow64logMethod>());
        m.emplace_back(std::make_unique<EarlyCascadeMethod>());
        m.emplace_back(std::make_unique<KernelManualMapMethod>());
        m.emplace_back(std::make_unique<KernelProtectMethod>());
        m.emplace_back(std::make_unique<KernelEraseMethod>());
        return m;
    }
};

} // namespace receipt
