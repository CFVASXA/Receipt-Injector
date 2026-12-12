; vmexit.asm - VT-x vmexit 汇编入口
; 保存 GPR → 调 C handler VmxHandleVmexit → 恢复 GPR → VMRESUME
; x64 MASM (ml64.exe)

.code

; extern "C" void VmxVmexitHandler(void)
PUBLIC VmxVmexitHandler

; C 函数：void VmxHandleVmexit(GUEST_REGS* regs)
EXTERN VmxHandleVmexit : PROC

; 注意：vmexit 后 RSP 已切换到 VMCS_HOST_RSP（自旋栈）。
; GUEST_REGS 布局（15 个 qword，不含 rsp，顺序：rax,rcx,rdx,rbx,rbp,rsi,rdi,r8..r15）
; 必须与 vtx.c 的 GUEST_REGS 结构体字段顺序精确一致。

VmxVmexitHandler PROC
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    sub rsp, 28h          ; shadow space（40 字节：20h shadow + 8 字节对齐补足）
    ; 计算 GUEST_REGS 指针：sub rsp 后，数据区在 shadow space【之上】。
    ; r15（最后 push）在 rsp + 0x28（越过 40 字节 shadow space）。
    ; 结构体 GUEST_REGS 字段顺序为 r15,r14,...,rax（与栈地址递增方向一致），
    ; 指针 = rsp + 0x28，字段递增访问即从 r15 向 rax 方向。
    ; 对齐说明：15 次 push = 120 字节（≡8 mod 16），再 sub 40 字节（≡8 mod 16）
    ; 使 call 前 RSP 16 字节对齐（x64 ABI 要求）；否则 C handler 及其被调函数
    ; 的 16 字节对齐假设被破坏（含 VtInvept 的 INVEPT 描述符 16 字节对齐）。
    lea rcx, [rsp + 28h]
    call VmxHandleVmexit
    add rsp, 28h

    ; VmxHandleVmexit 返回值在 al：TRUE=应 VMRESUME，FALSE=已 VMXOFF（shutdown）
    test al, al
    jz VmexitShutdown

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax

    vmresume
    int 3
    jmp VmxVmexitHandler

VmexitShutdown:
    ; shutdown 路径：从 VMX root 优雅退出回 guest。
    ; 正确序列（参考 HyperPlatform 的 ShvmVmCall 退出机制）：
    ;   1. 先恢复 GPR（pop 15 个，栈上保存的是 guest 通用寄存器）
    ;   2. VMREAD guest RIP/RSP/RFLAGS/CS/SS（vmexit 时 CPU 已自动存进 VMCS）
    ;   3. VMXOFF（回到非 root 模式）
    ;   4. 构造 iretq 帧，一次性恢复 SS:RSP + RFLAGS + CS:RIP

    ; --- 第一步：恢复 GPR（顺序与 push 相反） ---
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax

    ; --- 第二步：VMREAD guest 上下文（仍在 VMX root，VMCS 可访问） ---
    ; 注意：这里用 r10 作为 VMREAD 的字段号临时寄存器，会覆盖 guest r10。
    ; 但 r10 是易失寄存器（x64 调用约定），VMCALL 是 guest 主动调用 hypervisor，
    ; guest 不依赖易失寄存器跨 VMCALL 保留，故覆盖 r10 可接受。
    ; 承载 iretq 帧内容的寄存器必须是【易失寄存器】（rcx/rdx/r8/r9/r10/r11）。
    ; 关键：rbx 是 callee-saved（x64 ABI 被调用者保存），覆盖它会破坏 guest 恢复后
    ; 的 rbx，导致 VMCALL 返回链（DPC 回调 → KiRetireDpcList）内核状态损坏。
    ; 故 guest RIP 改用易失寄存器 r11 承载，rbx 保持 pop 恢复的 guest 值不动。
    ; guest RIP（0x681E）→ r11
    mov r10, 681Eh
    vmread r11, r10

    ; guest RSP（0x681C）→ rcx
    mov r10, 681Ch
    vmread rcx, r10

    ; guest RFLAGS（0x6820）→ rdx
    mov r10, 6820h
    vmread rdx, r10

    ; guest CS（0x0802）→ r8
    mov r10, 0802h
    vmread r8, r10

    ; guest SS（0x0804）→ r9
    mov r10, 0804h
    vmread r9, r10

    ; --- 第三步：VMXOFF ---
    vmxoff

    ; --- 第四步：切到 guest RSP，构造 iretq 帧 ---
    mov rsp, rcx          ; rsp = guest RSP
    push r9               ; SS
    push rcx              ; RSP
    push rdx              ; RFLAGS
    push r8               ; CS
    push r11              ; RIP
    iretq

VmxVmexitHandler ENDP

; ============ VMLAUNCH 包装（设置 guest 入口 = 标签，进入 guest 后从标签继续） ============
; 关键：VMLAUNCH 前必须设置 guest RIP/RSP/RFLAGS，否则 guest 从地址 0 执行崩溃。
; guest = 原系统（不做 guest 切换）。
; 设计：guest 入口 = VmlaunchDone 标签，guest RSP = 调用者 RSP（即 call 前的栈），
; 这样 VmlaunchDone 里 ret 能正确返回 VtStartPerCore 的调用点。
PUBLIC VtDoVmlaunch
VtDoVmlaunch PROC
    ; 保存会被 VMREAD/VMWRITE 破坏的寄存器
    push rcx
    push rdx
    push rbx

    ; 设置 guest RIP（VMCS 0x681E）= VmlaunchDone 标签地址
    mov rax, 681Eh
    lea rbx, VmlaunchDone
    vmwrite rax, rbx

    ; 设置 guest RSP（VMCS 0x681C）= 调用者 RSP（即 ret 能返回到 call 之后的位置）
    ; 当前 RSP = 调用者 RSP - 8（call 压返回地址） - 24（3 个 push）
    ; 调用者 RSP = 当前 RSP + 8 + 24 = rsp + 32
    mov rax, 681Ch
    lea rbx, [rsp + 20h]     ; rsp + 32 = 调用者 RSP（未 push 前的栈顶）
    vmwrite rax, rbx

    ; 设置 guest RFLAGS（VMCS 0x6820）= 当前 RFLAGS
    mov rax, 6820h
    pushfq
    pop rbx
    vmwrite rax, rbx

    ; 恢复寄存器
    pop rbx
    pop rdx
    pop rcx

    vmlaunch
    ; VMLAUNCH 失败（ZF=1）才落到这里；成功进入 guest 不返回（跳到 VmlaunchDone）。
    ; 注意：VMLAUNCH 失败标志是 ZF（VMfailValid/VMfailInvalid），不是 CF。
    jz VmlaunchFailed
    ; 理论上 ZF=0 不会到达这里（成功已进入 guest），防御性处理
    jmp VmlaunchFailed

VmlaunchFailed:
    mov eax, 1           ; 返回 1（失败）
    ret

VmlaunchDone:
    ; guest 从这里继续执行（VMLAUNCH 成功后）。
    ; RSP = 调用者 RSP，ret 返回 VtStartPerCore 的调用点（VMLAUNCH 之后的代码）。
    xor eax, eax         ; 返回 0（成功）
    ret
VtDoVmlaunch ENDP

; ============ 段描述符表读取（供 C 代码 VtInitVmcs 使用） ============
; struct SEG_TABLE { USHORT limit; ULONG64 base; }
; 注意 x64 调用约定：第一个参数在 rcx

PUBLIC VtReadGdtr
VtReadGdtr PROC
    sgdt [rcx]
    ret
VtReadGdtr ENDP

PUBLIC VtReadIdtr
VtReadIdtr PROC
    sidt [rcx]
    ret
VtReadIdtr ENDP

; ============ 段选择器读取（返回 USHORT 在 ax） ============
PUBLIC VtReadCs
VtReadCs PROC
    mov ax, cs
    ret
VtReadCs ENDP

PUBLIC VtReadSs
VtReadSs PROC
    mov ax, ss
    ret
VtReadSs ENDP

PUBLIC VtReadDs
VtReadDs PROC
    mov ax, ds
    ret
VtReadDs ENDP

PUBLIC VtReadEs
VtReadEs PROC
    mov ax, es
    ret
VtReadEs ENDP

PUBLIC VtReadFs
VtReadFs PROC
    mov ax, fs
    ret
VtReadFs ENDP

PUBLIC VtReadGs
VtReadGs PROC
    mov ax, gs
    ret
VtReadGs ENDP

PUBLIC VtReadTr
VtReadTr PROC
    str ax
    ret
VtReadTr ENDP

PUBLIC VtReadLdtr
VtReadLdtr PROC
    sldt ax
    ret
VtReadLdtr ENDP

; ============ 读 TR 描述符基址（从 GDT，64 位 TSS 描述符） ============
; 返回 ULONG64 在 rax
; 64 位 TSS 描述符布局（16 字节）：
;   [0:1]=limit[15:0]  [2:3]=base[15:0]  [4]=base[23:16]  [5]=type/flags
;   [6]=limit[19:16]+G  [7]=base[31:24]  [8:11]=base[63:32]  [12:15]=保留
; 边界假设：TR 选择器由内核设置，总指向 GDT 内合法的 TSS 描述符，
; 故不做 GDTR limit 越界校验和描述符 type 校验（理论风险，实际不触发）。
PUBLIC VtReadTrBase
VtReadTrBase PROC
    ; 读 TR 选择器
    str ax
    and eax, 0FFF8h        ; 去掉 TI/RPL，得 GDT 偏移

    ; 读 GDTR 基址
    sub rsp, 10h
    sgdt [rsp]
    mov rdx, [rsp + 2]     ; GDTR base（10 字节：2 limit + 8 base）

    ; rdx + rax = GDT 中 TR 描述符地址
    add rdx, rax

    ; 读描述符 16 字节
    mov rax, [rdx]          ; bytes[0:7]
    mov r8, [rdx + 8]       ; bytes[8:15]

    ; 拼 base：
    ; base[15:0]  = rax bits [16:31]（即 (rax>>16) & 0xFFFF）
    ; base[23:16] = rax bits [32:39]（即 (rax>>32) & 0xFF）
    ; base[31:24] = rax bits [56:63]（即 (rax>>56) & 0xFF）
    ; base[63:32] = r8 bits [0:31]（即 r8 & 0xFFFFFFFF）

    mov rcx, rax
    shr rcx, 16
    and rcx, 0FFFFh          ; base[15:0]

    mov r9, rax
    shr r9, 32
    and r9, 0FFh             ; base[23:16]

    shl r9, 16
    or rcx, r9

    mov r9, rax
    shr r9, 56
    and r9, 0FFh             ; base[31:24]

    shl r9, 24
    or rcx, r9

    mov r9, r8
    and r9, 0FFFFFFFFh       ; base[63:32]

    shl r9, 32
    or rcx, r9

    mov rax, rcx             ; 返回 base

    add rsp, 10h
    ret
VtReadTrBase ENDP

; ============ INVEPT（刷新 EPT TLB，参数：type 在 rcx，descriptor 在 rdx） ============
; INVEPT type：1 = single-context，2 = all-context（全局刷新）
; descriptor：INVEPT descriptor（64 位 EPT pointer + 保留）
; 这里用 type=2（all-context，全局刷新所有 EPT context），descriptor 可忽略
PUBLIC VtInvept
VtInvept PROC
    ; INVEPT type=2（all-context，全局刷新），descriptor 内容被忽略但需 16 字节对齐。
    ; 关键：INVEPT 的 descriptor（128 位操作数）必须 16 字节对齐，否则 #GP。
    ; 进入时 rsp = 16n - 8（call 压了返回地址），sub 18h（24）后 rsp = 16(n-2)，16 字节对齐。
    sub rsp, 18h
    mov qword ptr [rsp], 0
    mov qword ptr [rsp + 8], 0

    mov rax, 2              ; type = all-context
    invept rax, xmmword ptr [rsp]

    add rsp, 18h
    ret
VtInvept ENDP

; ============ VMCALL（guest 主动触发 vmexit，用于 hypervisor 热卸载） ============
; guest（non-root）里执行 VMCALL，触发 vmexit，让 root 里的 handler 处理 shutdown。
; VMCALL 在 non-root 执行是合法的（这是 guest 请求 hypervisor 服务的手段）。
PUBLIC VtVmcall
VtVmcall PROC
    vmcall
    ret
VtVmcall ENDP

END
