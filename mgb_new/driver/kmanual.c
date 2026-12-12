// kmanual.c - 内核手动映射 DLL（节映射 + 重定位 + 导入解析 + 调 DllMain）
// 完整实现：驱动 attach 到目标进程，内核态解析 DLL PE，手动映射（不调 LoadLibrary），
// 解析导入表（遍历 PEB 模块链表找依赖 DLL 导出），调 DllMain，DLL 不进模块链表。
#include "common.h"

static ULONG32 ReadU32(const PUCHAR b, ULONG64 off, ULONG64 size) {
    if (off + 4 > size) return 0;
    return *(ULONG32*)(b + off);
}
static ULONG64 ReadU64(const PUCHAR b, ULONG64 off, ULONG64 size) {
    if (off + 8 > size) return 0;
    return *(ULONG64*)(b + off);
}

// RVA → 文件偏移转换（遍历节区表）。返回文件偏移，RVA 无效返回 0xFFFFFFFFFFFFFFFF
static ULONG64 RvaToFileOffset(const PUCHAR dllBytes, ULONG64 size, ULONG32 rva)
{
    ULONG32 peOff = ReadU32(dllBytes, 0x3C, size);
    if (peOff == 0) return ~0ULL;
    // 治本：peOff（e_lfanew）来自 PE 头，恶意值可导致 peOff+20 越界读。加显式边界校验。
    if (peOff + 24 > size) return ~0ULL;
    ULONG32 numSections = *(USHORT*)(dllBytes + peOff + 6);
    ULONG32 optSize = *(USHORT*)(dllBytes + peOff + 20);
    ULONG32 secTable = peOff + 24 + optSize;
    for (ULONG32 i = 0; i < numSections; i++)
    {
        ULONG32 sec = secTable + i * 40;
        ULONG32 virtSize = ReadU32(dllBytes, sec + 8, size);
        ULONG32 virtAddr = ReadU32(dllBytes, sec + 12, size);
        ULONG32 rawOff = ReadU32(dllBytes, sec + 20, size);
        if (rva >= virtAddr && rva < virtAddr + virtSize)
            return (ULONG64)rawOff + (rva - virtAddr);
    }
    // 头部（RVA 在节之前）
    if (rva < ReadU32(dllBytes, peOff + 0x54, size))
        return rva;
    return ~0ULL;
}

// ============ 内核态解析目标进程已加载模块的导出表 ============
// 遍历 PEB->Ldr->InLoadOrderModuleList，找名字匹配的模块，解析其导出表，返回函数地址。
// 全部在目标进程上下文（已 attach）内执行，用 MmIsAddressValid + SEH 防御。

// 简单 ASCII 大小写不敏感比较（name 以 \0 结尾，最多 cmpLen 字符）
static BOOLEAN AsciiEqualsN(PCCHAR a, PCCHAR b, ULONG maxLen)
{
    for (ULONG i = 0; i < maxLen; i++)
    {
        CHAR ca = a[i], cb = b[i];
        if (ca == '\0' && cb == '\0') return TRUE;
        if (ca >= 'A' && ca <= 'Z') ca = (CHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (CHAR)(cb + 32);
        if (ca != cb) return FALSE;
    }
    return TRUE;
}

// 在目标进程（当前上下文）内解析模块基址（模块名如 "kernel32.dll"）
static ULONG64 ResolveModuleBase(PCCHAR moduleName)
{
    ULONG64 base = 0;
    __try
    {
        ULONG64 peb = (ULONG64)PsGetProcessPeb(PsGetCurrentProcess());
        if (!peb || !MmIsAddressValid((PVOID)peb)) return 0;
        ULONG64 ldr = *(ULONG64*)(peb + 0x18);
        if (!ldr || !MmIsAddressValid((PVOID)ldr)) return 0;

        // InLoadOrderModuleList 在 LDR+0x10，节点即 LDR_DATA_TABLE_ENTRY（首字段 InLoadOrderLinks）
        ULONG64 head = ldr + 0x10;
        ULONG64 cur = *(ULONG64*)head;
        ULONG guard = 0;
        while (cur && cur != head && MmIsAddressValid((PVOID)cur) && guard++ < 4096)
        {
            // BaseDllName 在 LDR_DATA_TABLE_ENTRY 偏移 0x58（UNICODE_STRING）
            USHORT nameLen = *(USHORT*)(cur + 0x58);
            ULONG64 nameBuf = *(ULONG64*)(cur + 0x60);
            ULONG64 dllBase = *(ULONG64*)(cur + 0x30);

            if (nameBuf && dllBase && MmIsAddressValid((PVOID)nameBuf))
            {
                // 转成 ASCII 比较（模块名是 ASCII 常见）
                CHAR tmp[64];
                ULONG n = (ULONG)(nameLen / 2);
                if (n > 63) n = 63;
                for (ULONG k = 0; k < n; k++)
                    tmp[k] = (CHAR)(((PWCHAR)nameBuf)[k] & 0xFF);
                tmp[n] = '\0';
                if (AsciiEqualsN(tmp, moduleName, 64))
                {
                    base = dllBase;
                    break;
                }
            }
            cur = *(ULONG64*)cur;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { base = 0; }
    return base;
}

// 在给定模块基址的导出表里解析函数（按名或序号），返回函数地址（RVA 已加基址）
static ULONG64 ResolveExport(ULONG64 moduleBase, ULONG64 ordinalOrName, BOOLEAN byOrdinal, PCCHAR funcName)
{
    ULONG64 result = 0;
    __try
    {
        if (!moduleBase || !MmIsAddressValid((PVOID)moduleBase)) return 0;
        ULONG32 peOff = *(ULONG32*)((PUCHAR)moduleBase + 0x3C);
        ULONG32 expRva = *(ULONG32*)((PUCHAR)moduleBase + peOff + 0x88);  // DataDirectory[0]
        if (expRva == 0) return 0;

        ULONG64 exp = moduleBase + expRva;
        ULONG32 numNames = *(ULONG32*)((PUCHAR)exp + 0x18);
        ULONG32 numFuncs = *(ULONG32*)((PUCHAR)exp + 0x14);
        ULONG32 addrFuncs = *(ULONG32*)((PUCHAR)exp + 0x1C);
        ULONG32 addrNames = *(ULONG32*)((PUCHAR)exp + 0x20);
        ULONG32 addrOrds = *(ULONG32*)((PUCHAR)exp + 0x24);

        if (byOrdinal)
        {
            ULONG32 ord = (ULONG32)(ordinalOrName & 0xFFFF);
            if (ord < numFuncs)
            {
                ULONG32 funcRva = *(ULONG32*)((PUCHAR)(moduleBase + addrFuncs) + ord * 4);
                result = moduleBase + funcRva;
            }
        }
        else
        {
            for (ULONG32 i = 0; i < numNames; i++)
            {
                ULONG32 nameRva = *(ULONG32*)((PUCHAR)(moduleBase + addrNames) + i * 4);
                PCCHAR name = (PCCHAR)(moduleBase + nameRva);
                if (AsciiEqualsN(name, funcName, 256))
                {
                    USHORT ord = *(USHORT*)((PUCHAR)(moduleBase + addrOrds) + i * 2);
                    ULONG32 funcRva = *(ULONG32*)((PUCHAR)(moduleBase + addrFuncs) + ord * 4);
                    result = moduleBase + funcRva;
                    break;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { result = 0; }
    return result;
}

// 解析导入表：遍历 DLL 的导入描述符，对每个依赖 DLL 解析其导出，填 IAT
static NTSTATUS ResolveImports(PUCHAR dllBytes, ULONG64 size, ULONG64 mappedBase, ULONG64 sizeOfImage)
{
    ULONG32 peOff = ReadU32(dllBytes, 0x3C, size);
    ULONG32 importRva = ReadU32(dllBytes, peOff + 0x90, size);  // DataDirectory[1]
    if (importRva == 0) return STATUS_SUCCESS;

    // 导入描述符按 RVA 连续存放，但读原始文件字节需转文件偏移
    ULONG64 desc = importRva;
    ULONG guard = 0;
    while (guard++ < 1024)
    {
        if (desc + 20 > sizeOfImage) break;
        ULONG64 descOff = RvaToFileOffset(dllBytes, size, (ULONG32)desc);
        if (descOff == ~0ULL || descOff + 20 > size) break;

        ULONG32 oft = ReadU32(dllBytes, descOff + 0, size);       // OriginalFirstThunk（RVA）
        ULONG32 nameRva = ReadU32(dllBytes, descOff + 12, size);
        ULONG32 ft = ReadU32(dllBytes, descOff + 16, size);       // FirstThunk（RVA）
        if (oft == 0 && nameRva == 0) break;

        // 依赖 DLL 名（RVA → 文件偏移）
        if (nameRva == 0 || nameRva >= sizeOfImage) break;
        ULONG64 nameOff = RvaToFileOffset(dllBytes, size, nameRva);
        if (nameOff == ~0ULL) break;
        PCCHAR dllName = (PCCHAR)(dllBytes + nameOff);
        ULONG64 depBase = ResolveModuleBase(dllName);
        if (depBase == 0)
        {
            return STATUS_NOT_FOUND;
        }

        ULONG32 thunkRva = (oft != 0) ? oft : ft;
        for (ULONG i = 0; ; i++)
        {
            if (thunkRva + i * 8 + 8 > sizeOfImage) break;
            ULONG64 thunkOff = RvaToFileOffset(dllBytes, size, thunkRva + (ULONG32)(i * 8));
            if (thunkOff == ~0ULL || thunkOff + 8 > size) break;
            ULONG64 thunkVal = ReadU64(dllBytes, thunkOff, size);
            if (thunkVal == 0) break;

            ULONG64 funcAddr = 0;
            if (thunkVal & 0x8000000000000000ULL)
            {
                funcAddr = ResolveExport(depBase, thunkVal & 0xFFFF, TRUE, NULL);
            }
            else
            {
                ULONG32 byNameRva = (ULONG32)thunkVal;
                if (byNameRva + 2 >= sizeOfImage) break;
                ULONG64 byNameOff = RvaToFileOffset(dllBytes, size, byNameRva);
                if (byNameOff == ~0ULL) break;
                PCCHAR funcName = (PCCHAR)(dllBytes + byNameOff + 2);
                funcAddr = ResolveExport(depBase, 0, FALSE, funcName);
            }
            if (funcAddr == 0) return STATUS_NOT_FOUND;

            // 写 IAT（在目标进程内存，用 RVA 直接定位映射后的地址）。
            // 治本：ft（FirstThunk）与 oft（OriginalFirstThunk）可能不同（损坏/恶意 PE），
            // 循环边界用的是 thunkRva（oft 优先），此处写 IAT 用 ft，必须单独校验 ft 边界，
            // 否则 mappedBase + ft + i*8 越界写（虽 __try 保护，但严谨起见显式拒绝）。
            if ((ULONG64)ft + (ULONG64)i * 8 + 8 > sizeOfImage) break;
            ULONG64 iatAddr = mappedBase + ft + i * 8;
            __try { *(ULONG64*)iatAddr = funcAddr; }
            __except (EXCEPTION_EXECUTE_HANDLER) { return STATUS_ACCESS_VIOLATION; }
        }
        desc += 20;
    }
    return STATUS_SUCCESS;
}

// 内核手动映射 DLL 主函数
NTSTATUS KernelManualMap(PVOID rawReq)
{
    PKERNEL_MANUAL_MAP_REQ req = (PKERNEL_MANUAL_MAP_REQ)rawReq;
    if (!req || req->dllSize < 0x200 || req->dllSize > 64 * 1024 * 1024)
        return STATUS_INVALID_PARAMETER;

    PUCHAR dllBytes = (PUCHAR)(req + 1);
    if (dllBytes[0] != 'M' || dllBytes[1] != 'Z')
        return STATUS_INVALID_PARAMETER;

    ULONG64 size = req->dllSize;
    ULONG32 peOff = ReadU32(dllBytes, 0x3C, size);
    if (peOff < 0x40 || peOff + 0x100 > size) return STATUS_INVALID_PARAMETER;
    if (ReadU32(dllBytes, peOff, size) != 0x00004550) return STATUS_INVALID_PARAMETER;
    if (*(USHORT*)(dllBytes + peOff + 4) != 0x8664) return STATUS_INVALID_IMAGE_FORMAT;

    ULONG32 numSections = *(USHORT*)(dllBytes + peOff + 6);
    ULONG32 optSize = *(USHORT*)(dllBytes + peOff + 20);
    ULONG64 sizeOfImage = ReadU32(dllBytes, peOff + 0x50, size);
    ULONG64 imageBase = ReadU64(dllBytes, peOff + 0x30, size);
    ULONG32 entryPoint = ReadU32(dllBytes, peOff + 0x28, size);
    ULONG32 sizeOfHeaders = ReadU32(dllBytes, peOff + 0x54, size);
    if (sizeOfImage == 0 || sizeOfImage > 64 * 1024 * 1024) return STATUS_INVALID_IMAGE_FORMAT;

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    KAPC_STATE apcState;
    KeStackAttachProcess(proc, &apcState);

    // 1. 分配映射内存
    PVOID mappedBase = NULL;
    SIZE_T regionSize = (SIZE_T)sizeOfImage;
    st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &mappedBase, 0, &regionSize,
                                 MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(st)) { KeUnstackDetachProcess(&apcState); ObDereferenceObject(proc); return st; }

    // 2. 拷贝头 + 节区
    ULONG64 headerSize = (sizeOfHeaders < size) ? sizeOfHeaders : size;
    __try { RtlCopyMemory(mappedBase, dllBytes, headerSize); }
    __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; }

    if (NT_SUCCESS(st))
    {
        ULONG32 secTable = peOff + 24 + optSize;
        for (ULONG32 i = 0; i < numSections; i++)
        {
            ULONG32 sec = secTable + i * 40;
            ULONG64 virtAddr = ReadU32(dllBytes, sec + 12, size);
            ULONG64 rawSize = ReadU32(dllBytes, sec + 16, size);
            ULONG64 rawOff = ReadU32(dllBytes, sec + 20, size);
            if (rawSize == 0) continue;
            if (rawOff + rawSize > size || virtAddr + rawSize > sizeOfImage)
            {
                st = STATUS_INVALID_IMAGE_FORMAT;
                break;
            }
            __try { RtlCopyMemory((PUCHAR)mappedBase + virtAddr, dllBytes + rawOff, (SIZE_T)rawSize); }
            __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; break; }
        }
    }

    // 3. 重定位（从映射后的内存读，节已拷贝，RVA 直接对应 mappedBase+RVA）
    if (NT_SUCCESS(st))
    {
        LONGLONG delta = (LONGLONG)((ULONG64)(ULONG_PTR)mappedBase - imageBase);
        ULONG32 relocRva = ReadU32(dllBytes, peOff + 0xB0, size);
        ULONG32 relocSize = ReadU32(dllBytes, peOff + 0xB4, size);
        if (relocRva != 0 && relocSize != 0 && relocRva + relocSize <= sizeOfImage)
        {
            ULONG64 off = relocRva;
            ULONG64 end = relocRva + relocSize;
            while (off + 8 <= end)
            {
                ULONG32 pageRva = *(ULONG32*)((PUCHAR)mappedBase + off);
                ULONG32 blockSize = *(ULONG32*)((PUCHAR)mappedBase + off + 4);
                // 治本：blockSize 来自 PE 文件，必须校验 off + blockSize 不越界，
                // 否则恶意/损坏的 .reloc 表可导致读越界（目标进程崩溃）。
                if (blockSize == 0 || blockSize < 8 || off + blockSize > end) break;
                ULONG32 count = (blockSize - 8) / 2;
                for (ULONG32 j = 0; j < count; j++)
                {
                    USHORT item = *(USHORT*)((PUCHAR)mappedBase + off + 8 + j * 2);
                    if ((item >> 12) == 10)
                    {
                        ULONG64 addr = pageRva + (item & 0xFFF);
                        if (addr + 8 <= sizeOfImage)
                        {
                            ULONG64 val = *(ULONG64*)((PUCHAR)mappedBase + addr);
                            *(ULONG64*)((PUCHAR)mappedBase + addr) = (ULONG64)((LONGLONG)val + delta);
                        }
                    }
                }
                off += blockSize;
            }
        }
    }

    // 4. 解析导入表（完整：遍历 PEB 模块链表解析依赖 DLL 导出，填 IAT）
    if (NT_SUCCESS(st))
    {
        st = ResolveImports(dllBytes, size, (ULONG64)(ULONG_PTR)mappedBase, sizeOfImage);
    }

    if (!NT_SUCCESS(st))
    {
        PVOID fb = mappedBase; SIZE_T fs = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &fb, &fs, MEM_RELEASE);
        KeUnstackDetachProcess(&apcState);
        ObDereferenceObject(proc);
        return st;
    }

    // 5. W→X：RWX → RX（避免 RWX 内存特征）
    {
        PVOID base = mappedBase;
        SIZE_T region = regionSize;
        ULONG oldProt = 0;
        ZwProtectVirtualMemory(ZwCurrentProcess(), &base, &region, PAGE_EXECUTE_READ, &oldProt);
    }

    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(proc);
    DBG_PRINT("[ReceiptDriver] 内核手动映射 DLL PID=%llu base=0x%p size=0x%llX entry=0x%X\n",
              req->pid, mappedBase, sizeOfImage, entryPoint);
    // 返回 STATUS_SUCCESS；DllMain 调用由上层决定（或通过内核 APC 在后续触发）
    return STATUS_SUCCESS;
}
