# Receipt C++ 原生版 - CMake 构建
# 支持 MSVC 与 Clang-cl（为 AxProtector CTP 编译期保护铺路）
cmake_minimum_required(VERSION 3.20)
project(Receipt LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 生成 UTF-8 源码支持
if(MSVC)
    add_compile_options(/utf-8)
    add_compile_options(/W3)
    # 静态 CRT 便于单文件分发（无需 VC++ 运行库）
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# 关闭 Clang-cl 的 MSVC 兼容告警噪音
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(-Wno-unused-value)
endif()

add_executable(Receipt WIN32
    src/main.cpp
)

target_include_directories(Receipt PRIVATE src)

# Unicode 编译（ListView 等通用控件宏需要）
target_compile_definitions(Receipt PRIVATE UNICODE _UNICODE)

# 链接库
target_link_libraries(Receipt PRIVATE
    user32
    gdi32
    advapi32
    psapi
    shlwapi
    shell32
    ole32
    comctl32
    comdlg32
)

# Windows 子系统
set_target_properties(Receipt PROPERTIES
    WIN32_EXECUTABLE TRUE
)

# ============ ReceiptCore.dll：核心逻辑（供 C# P/Invoke + 加壳） ============
add_library(ReceiptCore SHARED
    src/core_api.cpp
    src/kernel/hde/hde64.c
)

target_include_directories(ReceiptCore PRIVATE src)

target_compile_definitions(ReceiptCore PRIVATE
    RECEIPT_CORE_EXPORTS
    UNICODE
    _UNICODE
)

target_link_libraries(ReceiptCore PRIVATE
    user32
    advapi32
    psapi
    shlwapi
    shell32
    iphlpapi
    ole32
    oleaut32
    wbemuuid
)

# 构建后把驱动文件拷贝到可执行文件目录（驱动加载需要 exe 同目录的 ReceiptDriver.sys）
add_custom_command(TARGET Receipt POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/ReceiptDriver.sys"
        "$<TARGET_FILE_DIR:Receipt>/ReceiptDriver.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/IntelDriver.sys"
        "$<TARGET_FILE_DIR:Receipt>/IntelDriver.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/DellDBUtil.sys"
        "$<TARGET_FILE_DIR:Receipt>/DellDBUtil.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/RTCore64.sys"
        "$<TARGET_FILE_DIR:Receipt>/RTCore64.sys"
    COMMENT "Copying BYOVD driver payloads to output directory"
)

# ReceiptCore.dll 也拷贝驱动（独立运行时需要）
add_custom_command(TARGET ReceiptCore POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/ReceiptDriver.sys"
        "$<TARGET_FILE_DIR:ReceiptCore>/ReceiptDriver.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/IntelDriver.sys"
        "$<TARGET_FILE_DIR:ReceiptCore>/IntelDriver.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/DellDBUtil.sys"
        "$<TARGET_FILE_DIR:ReceiptCore>/DellDBUtil.sys"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/resources/RTCore64.sys"
        "$<TARGET_FILE_DIR:ReceiptCore>/RTCore64.sys"
    COMMENT "Copying BYOVD driver payloads to ReceiptCore output directory"
)

# AMD PDFW (PdFwKrnl.sys) 为可选 provider：驱动文件由用户放入 resources/ 后自动启用复制。
# 用 EXISTS 判断避免源文件缺失导致 copy_if_different 报错中断构建。
if(EXISTS "${CMAKE_SOURCE_DIR}/resources/PdFwKrnl.sys")
    add_custom_command(TARGET Receipt POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/resources/PdFwKrnl.sys"
            "$<TARGET_FILE_DIR:Receipt>/PdFwKrnl.sys"
        COMMENT "Copying AMD PDFW driver payload (optional)"
    )
    add_custom_command(TARGET ReceiptCore POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/resources/PdFwKrnl.sys"
            "$<TARGET_FILE_DIR:ReceiptCore>/PdFwKrnl.sys"
        COMMENT "Copying AMD PDFW driver payload (optional)"
    )
endif()

# EneTechIo64 (ene.sys) 为可选 provider：驱动文件由用户放入 resources/ 后自动启用复制。
if(EXISTS "${CMAKE_SOURCE_DIR}/resources/EneTechIo64.sys")
    add_custom_command(TARGET Receipt POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/resources/EneTechIo64.sys"
            "$<TARGET_FILE_DIR:Receipt>/EneTechIo64.sys"
        COMMENT "Copying EneTechIo64 driver payload (optional)"
    )
    add_custom_command(TARGET ReceiptCore POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/resources/EneTechIo64.sys"
            "$<TARGET_FILE_DIR:ReceiptCore>/EneTechIo64.sys"
        COMMENT "Copying EneTechIo64 driver payload (optional)"
    )
endif()

# AsIO2 / AsIO3（ASUS GPU Tweak 一/二代）为可选 provider：驱动文件由用户放入
# resources/ 后自动启用复制。
foreach(_asio_drv AsIO2.sys AsIO3.sys AsusCertService.exe Taigei32.u.dll)
    if(EXISTS "${CMAKE_SOURCE_DIR}/resources/${_asio_drv}")
        add_custom_command(TARGET Receipt POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_asio_drv}"
                "$<TARGET_FILE_DIR:Receipt>/${_asio_drv}"
            COMMENT "Copying ${_asio_drv} payload (optional)"
        )
        add_custom_command(TARGET ReceiptCore POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_asio_drv}"
                "$<TARGET_FILE_DIR:ReceiptCore>/${_asio_drv}"
            COMMENT "Copying ${_asio_drv} payload (optional)"
        )
    endif()
endforeach()

# MAPMEM 系（Gdrv / SysDrv3S / Cormem）为可选 provider。
foreach(_mapmem_drv Gdrv.sys SysDrv3S.sys Cormem.sys)
    if(EXISTS "${CMAKE_SOURCE_DIR}/resources/${_mapmem_drv}")
        add_custom_command(TARGET Receipt POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_mapmem_drv}"
                "$<TARGET_FILE_DIR:Receipt>/${_mapmem_drv}"
            COMMENT "Copying ${_mapmem_drv} payload (optional)"
        )
        add_custom_command(TARGET ReceiptCore POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_mapmem_drv}"
                "$<TARGET_FILE_DIR:ReceiptCore>/${_mapmem_drv}"
            COMMENT "Copying ${_mapmem_drv} payload (optional)"
        )
    endif()
endforeach()

# 标准 WinIo 系（wnBios64 / PGRHostControl / EneIo64 / GLCKIO2 / WinIo / inpoutx64）为可选 provider。
foreach(_winio_drv wnBios64.sys PGRHostControl.sys EneIo64.sys GLCKIO2.sys WinIo.sys inpoutx64.sys)
    if(EXISTS "${CMAKE_SOURCE_DIR}/resources/${_winio_drv}")
        add_custom_command(TARGET Receipt POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_winio_drv}"
                "$<TARGET_FILE_DIR:Receipt>/${_winio_drv}"
            COMMENT "Copying ${_winio_drv} payload (optional)"
        )
        add_custom_command(TARGET ReceiptCore POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/resources/${_winio_drv}"
                "$<TARGET_FILE_DIR:ReceiptCore>/${_winio_drv}"
            COMMENT "Copying ${_winio_drv} payload (optional)"
        )
    endif()
endforeach()

# 若使用 Clang 构建，可用 AxProtector CTP 插件（编译期保护）。
# 用法：将 AxProtector CTP 的 clang 插件通过 -Xclang -load 接入。
# 见 docs/CTP.md 的接入说明。

# ============ Amice 混淆插件接入（LLVM + Amice + Themida + VM 组合） ============
# Amice 是 LLVM 编译期混淆插件（字符串加密/控制流平坦化/VMP/间接调用），
# Windows 下构建产物为 amice.dll，通过 -fpass-plugin 加载给 Clang。
# 接入方式：设置环境变量后，用 Clang 编译时加载插件。
#   $env:AMICE_STRING_ENCRYPTION = 'true'          # 字符串加密
#   $env:AMICE_INDIRECT_CALL = 'true'              # 间接调用
#   $env:AMICE_CONTROL_FLOW_FLATTENING = 'true'    # 控制流平坦化
#   $env:AMICE_VMP = 'true'                        # VMP 虚拟化
#   clang -fpass-plugin="C:\path\to\amice.dll" ...
#
# 本项目的 Clang 编译配置（供 Amice 接入）：
# 用 clang-cl 编译 ReceiptCore.dll，加 -Xclang -fpass-plugin=<amice.dll> 即可。
# 示例（PowerShell）：
#   cmake -G Ninja -DCMAKE_CXX_COMPILER=E:/LLVM/bin/clang-cl.exe -B build-clang
#   cmake --build build-clang
# 插件加载：在 CMAKE_CXX_FLAGS 加 /Xclang -fpass-plugin=... 或环境变量控制。
option(RECEIPT_ENABLE_AMICE "启用 Amice 混淆插件（需已构建 amice.dll）" OFF)
if(RECEIPT_ENABLE_AMICE)
    if(NOT DEFINED AMICE_PLUGIN_PATH)
        set(AMICE_PLUGIN_PATH "amice.dll" CACHE FILEPATH "Amice 插件路径")
    endif()
    # 通过 -Xclang -fpass-plugin 加载 Amice
    add_compile_options(/Xclang -fpass-plugin=${AMICE_PLUGIN_PATH})
    message(STATUS "Amice 混淆插件已启用：${AMICE_PLUGIN_PATH}")
endif()
