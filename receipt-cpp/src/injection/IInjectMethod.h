// IInjectMethod.h - 注入方法统一接口（C++ 版）
#pragma once

#include "../common.h"

namespace receipt {

// 注入方法统一接口。每种注入方法一个实现类，取代 switch 分发。
struct IInjectMethod {
    virtual ~IInjectMethod() = default;

    // UI 展示名称
    virtual const wchar_t* name() const = 0;
    // 方法简要说明
    virtual const wchar_t* description() const = 0;
    // 是否依赖内核驱动已加载
    virtual bool requiresDriver() const = 0;
    // 是否仅对 32 位（Wow64）目标进程有效
    virtual bool wow64Only() const = 0;
    // 执行注入
    virtual InjectResult execute(const InjectContext& ctx) = 0;
};

} // namespace receipt
