; HASHGEN-MASM family "fast" - MeowHash v0.5 "calico" (128-bit, MeowDefaultSeed), streaming in
; 256-byte blocks. AES-NI path; without AES-NI a table-driven software AESDEC round is used
; (bit-identical). Output: the 128-bit result as an integer, big-endian (= the reference's
; printf of 32-bit words 3,2,1,0).

INCLUDE fast_aes_tab.inc

.const
ALIGN 16
fast_meow_seed BYTE 032h,043h,0F6h,0A8h,088h,05Ah,030h,08Dh,031h,031h,098h,0A2h,0E0h,037h,007h,034h
               BYTE 04Ah,040h,093h,082h,022h,099h,0F3h,01Dh,000h,082h,0EFh,0A9h,08Eh,0C4h,0E6h,0C8h
               BYTE 094h,052h,082h,01Eh,063h,08Dh,001h,037h,07Bh,0E5h,046h,06Ch,0F3h,04Eh,090h,0C6h
               BYTE 0CCh,00Ah,0C2h,09Bh,07Ch,097h,0C5h,00Dh,0D3h,0F8h,04Dh,05Bh,05Bh,054h,070h,091h
               BYTE 079h,021h,06Dh,05Dh,098h,097h,09Fh,0B1h,0BDh,013h,010h,0BAh,069h,08Dh,0FBh,05Ah
               BYTE 0C2h,0FFh,0D7h,02Dh,0BDh,001h,0ADh,0FBh,07Bh,08Eh,01Ah,0FEh,0D6h,0A2h,067h,0E9h
               BYTE 06Bh,0A7h,0C9h,004h,05Fh,012h,0C7h,0F9h,092h,04Ah,019h,094h,07Bh,039h,016h,0CFh
               BYTE 070h,080h,01Fh,02Eh,028h,058h,0EFh,0C1h,066h,036h,092h,00Dh,087h,015h,074h,0E6h

; ctx: +0 lanes S0..S7 (128), +128 total, +136 buflen, +160 buf[256]
MEOW_BUF EQU 160

; ---- operation macros; MEOW_SW selects register (AES-NI) or memory (software) lanes
MEOW_SW = 0
M_AESDEC MACRO i, j
  IF MEOW_SW
    lea  rcx, [rbx+16*i]
    lea  rdx, [rbx+16*j]
    call fast_meow_swdec
  ELSE
    aesdec xmm&i, xmm&j
  ENDIF
ENDM
M_ADDM MACRO i, mem
  IF MEOW_SW
    mov  rax, [mem]
    add  [rbx+16*i], rax
    mov  rax, [mem+8]
    add  [rbx+16*i+8], rax
  ELSE
    movdqu xmm8, XMMWORD PTR [mem]
    paddq xmm&i, xmm8
  ENDIF
ENDM
M_XORM MACRO i, mem
  IF MEOW_SW
    mov  rax, [mem]
    xor  [rbx+16*i], rax
    mov  rax, [mem+8]
    xor  [rbx+16*i+8], rax
  ELSE
    movdqu xmm8, XMMWORD PTR [mem]
    pxor xmm&i, xmm8
  ENDIF
ENDM
M_ADDR MACRO i, j
  IF MEOW_SW
    mov  rax, [rbx+16*j]
    add  [rbx+16*i], rax
    mov  rax, [rbx+16*j+8]
    add  [rbx+16*i+8], rax
  ELSE
    paddq xmm&i, xmm&j
  ENDIF
ENDM
M_XORR MACRO i, j
  IF MEOW_SW
    mov  rax, [rbx+16*j]
    xor  [rbx+16*i], rax
    mov  rax, [rbx+16*j+8]
    xor  [rbx+16*i+8], rax
  ELSE
    pxor xmm&i, xmm&j
  ENDIF
ENDM
; MEOW_MIX_REG with memory inputs i1..i4
M_MIX MACRO r1, r2, r3, r4, r5, m1, m2, m3, m4
    M_AESDEC r1, r2
    M_ADDM   r3, m1
    M_XORM   r2, m2
    M_AESDEC r2, r4
    M_ADDM   r5, m3
    M_XORM   r4, m4
ENDM
; MEOW_MIX from a data pointer expression
M_MIXP MACRO r1, r2, r3, r4, r5, pp
    M_MIX r1, r2, r3, r4, r5, pp+15, pp, pp+1, pp+16
ENDM
M_SHUF MACRO r1, r2, r3, r4, r5, r6
    M_AESDEC r1, r4
    M_ADDR   r2, r5
    M_XORR   r4, r6
    M_AESDEC r4, r2
    M_ADDR   r5, r6
    M_XORR   r2, r3
ENDM
M_BLOCK MACRO pp
    M_MIXP 0, 4, 6, 1, 2, pp
    M_MIXP 1, 5, 7, 2, 3, pp+20h
    M_MIXP 2, 6, 0, 3, 4, pp+40h
    M_MIXP 3, 7, 1, 4, 5, pp+60h
    M_MIXP 4, 0, 2, 5, 6, pp+80h
    M_MIXP 5, 1, 3, 6, 7, pp+0A0h
    M_MIXP 6, 2, 4, 7, 0, pp+0C0h
    M_MIXP 7, 3, 5, 0, 1, pp+0E0h
ENDM

; register prologue / epilogue for the AES-NI procs (saves xmm6-xmm8)
M_PROLOG MACRO extra
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 48+extra+32
    .allocstack 48+extra+32
    movdqa XMMWORD PTR [rsp+extra+32], xmm6
    .savexmm128 xmm6, extra+32
    movdqa XMMWORD PTR [rsp+extra+48], xmm7
    .savexmm128 xmm7, extra+48
    movdqa XMMWORD PTR [rsp+extra+64], xmm8
    .savexmm128 xmm8, extra+64
    .endprolog
ENDM
M_EPILOG MACRO extra
    movdqa xmm6, XMMWORD PTR [rsp+extra+32]
    movdqa xmm7, XMMWORD PTR [rsp+extra+48]
    movdqa xmm8, XMMWORD PTR [rsp+extra+64]
    add  rsp, 48+extra+32
    pop  rdi
    pop  rsi
    pop  rbx
ENDM
M_LOADS MACRO
    FOR n, <0,1,2,3,4,5,6,7>
    movdqu xmm&n, XMMWORD PTR [rbx+16*n]
    ENDM
ENDM
M_STORES MACRO
    FOR n, <0,1,2,3,4,5,6,7>
    movdqu XMMWORD PTR [rbx+16*n], xmm&n
    ENDM
ENDM

.code
; software AESDEC: rcx = dst lane (16 bytes, in/out), rdx = round key (16 bytes)
; dst = InvMixColumns(InvSubBytes(InvShiftRows(dst))) ^ key   (fused tables)
fast_meow_swdec PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 24
    .allocstack 24
    .endprolog
    cc = 0
    REPT 4
    rr = 0
    REPT 4
    mov  al, [rcx + rr + 4*((cc - rr) AND 3)]
    mov  [rsp + rr + 4*cc], al
    rr = rr + 1
    ENDM
    cc = cc + 1
    ENDM
    lea  r8, fast_aes_t14
    lea  r9, fast_aes_t11
    lea  r10, fast_aes_t13
    lea  r11, fast_aes_t9
    cc = 0
    REPT 4
    movzx eax, BYTE PTR [rsp+4*cc]
    movzx ebx, BYTE PTR [rsp+4*cc+1]
    movzx esi, BYTE PTR [rsp+4*cc+2]
    movzx edi, BYTE PTR [rsp+4*cc+3]
    movzx r12d, BYTE PTR [r8+rax]
    xor  r12b, [r9+rbx]
    xor  r12b, [r10+rsi]
    xor  r12b, [r11+rdi]
    xor  r12b, [rdx+4*cc]
    mov  [rcx+4*cc], r12b
    movzx r12d, BYTE PTR [r11+rax]
    xor  r12b, [r8+rbx]
    xor  r12b, [r9+rsi]
    xor  r12b, [r10+rdi]
    xor  r12b, [rdx+4*cc+1]
    mov  [rcx+4*cc+1], r12b
    movzx r12d, BYTE PTR [r10+rax]
    xor  r12b, [r11+rbx]
    xor  r12b, [r8+rsi]
    xor  r12b, [r9+rdi]
    xor  r12b, [rdx+4*cc+2]
    mov  [rcx+4*cc+2], r12b
    movzx r12d, BYTE PTR [r9+rax]
    xor  r12b, [r10+rbx]
    xor  r12b, [r11+rsi]
    xor  r12b, [r8+rdi]
    xor  r12b, [rdx+4*cc+3]
    mov  [rcx+4*cc+3], r12b
    cc = cc + 1
    ENDM
    add  rsp, 24
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_meow_swdec ENDP

fast_meow_init PROC
    lea  rdx, fast_meow_seed
    i = 0
    REPT 8
    movdqa xmm0, XMMWORD PTR [rdx+16*i]
    movdqu XMMWORD PTR [rcx+16*i], xmm0
    i = i + 1
    ENDM
    xor  eax, eax
    mov  [rcx+128], rax
    mov  [rcx+136], rax
    ret
fast_meow_init ENDP

; 256-byte blocks, AES-NI: rcx = ctx, rdx = p, r8 = n
MEOW_SW = 0
fast_meow_blk_hw PROC FRAME
    M_PROLOG 0
    mov  rbx, rcx
    mov  rsi, rdx
    M_LOADS
@@: M_BLOCK rsi
    add  rsi, 256
    dec  r8
    jnz  @B
    M_STORES
    M_EPILOG 0
    ret
fast_meow_blk_hw ENDP

MEOW_SW = 1
fast_meow_blk_sw PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
@@: M_BLOCK rsi
    add  rsi, 256
    dec  rdi
    jnz  @B
    add  rsp, 32
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_meow_blk_sw ENDP

fast_meow_blk PROC
    test g_cpu, HF_AESNI
    jz   fast_meow_blk_sw
    jmp  fast_meow_blk_hw
fast_meow_blk ENDP

FAST_UPD fast_meow_upd, fast_meow_blk, 256, 8, MEOW_BUF, 136, 128, 0, 0

; residual lanes x8..x15 -> rdx[0..128): rcx = ctx   (GPR only)
fast_meow_resid PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov  r10, rcx
    mov  r11, rdx
    mov  rdi, r11
    xor  eax, eax
    mov  ecx, 16
    rep  stosq
    mov  r8, [r10+136]                  ; tail bytes (= total mod 256)
    lea  r9, [r10+MEOW_BUF]
    mov  rax, r8
    and  rax, NOT 15
    add  r9, rax                        ; Last
    mov  rcx, r8
    and  rcx, 15
    mov  rsi, r9
    lea  rdi, [r11+16]
    rep  movsb                          ; x9 = Last[0 .. len&15), zero padded
    test QWORD PTR [r10+128], 16
    jz   @F
    mov  rax, [r11+16]
    mov  [r11+48], rax
    mov  rax, [r11+24]
    mov  [r11+56], rax                  ; x11 = x9
    mov  rax, [r9-16]
    mov  [r11+16], rax
    mov  rax, [r9-8]
    mov  [r11+24], rax                  ; x9 = Last - 16
@@: mov  r8, [r11+16]                   ; x9.lo
    mov  r9, [r11+24]                   ; x9.hi
    mov  rcx, [r11+48]                  ; x11.lo
    mov  rdx, [r11+56]                  ; x11.hi
    mov  rax, r8
    shld rax, rdx, 8
    mov  [r11], rax                     ; x8 = palignr(x9, x11, 15)
    mov  rax, r9
    shld rax, r8, 8
    mov  [r11+8], rax
    mov  rax, rcx
    shrd rax, rdx, 8
    mov  [r11+32], rax                  ; x10 = palignr(x9, x11, 1)
    mov  rax, rdx
    shrd rax, r8, 8
    mov  [r11+40], rax
    mov  rax, [r10+128]
    mov  [r11+112], rax                 ; x15 = len
    shr  rax, 8
    mov  [r11+96], rax                  ; x14 = len >> 8   (x12 = x13 = 0)
    pop  rdi
    pop  rsi
    ret
fast_meow_resid ENDP

; final body (after lanes are in xmm0-7 / ctx memory and residuals at [rsp+32])
M_FINBODY MACRO
    M_MIX 0, 4, 6, 1, 2, rsp+32, rsp+48, rsp+64, rsp+80
    M_MIX 1, 5, 7, 2, 3, rsp+96, rsp+112, rsp+128, rsp+144
    mov  rdi, [rbx+136]
    shr  rdi, 5                         ; lane count
    lea  rsi, [rbx+MEOW_BUF]
    test edi, edi
    jz   mixdown
    M_MIXP 2, 6, 0, 3, 4, rsi
    dec  edi
    jz   mixdown
    M_MIXP 3, 7, 1, 4, 5, rsi+20h
    dec  edi
    jz   mixdown
    M_MIXP 4, 0, 2, 5, 6, rsi+40h
    dec  edi
    jz   mixdown
    M_MIXP 5, 1, 3, 6, 7, rsi+60h
    dec  edi
    jz   mixdown
    M_MIXP 6, 2, 4, 7, 0, rsi+80h
    dec  edi
    jz   mixdown
    M_MIXP 7, 3, 5, 0, 1, rsi+0A0h
    dec  edi
    jz   mixdown
    M_MIXP 0, 4, 6, 1, 2, rsi+0C0h
mixdown:
    M_SHUF 0, 1, 2, 4, 5, 6
    M_SHUF 1, 2, 3, 5, 6, 7
    M_SHUF 2, 3, 4, 6, 7, 0
    M_SHUF 3, 4, 5, 7, 0, 1
    M_SHUF 4, 5, 6, 0, 1, 2
    M_SHUF 5, 6, 7, 1, 2, 3
    M_SHUF 6, 7, 0, 2, 3, 4
    M_SHUF 7, 0, 1, 3, 4, 5
    M_SHUF 0, 1, 2, 4, 5, 6
    M_SHUF 1, 2, 3, 5, 6, 7
    M_SHUF 2, 3, 4, 6, 7, 0
    M_SHUF 3, 4, 5, 7, 0, 1
    M_ADDR 0, 2
    M_ADDR 1, 3
    M_ADDR 4, 6
    M_ADDR 5, 7
    M_XORR 0, 1
    M_XORR 4, 5
    M_ADDR 0, 4
ENDM

MEOW_SW = 0
fast_meow_fin_hw PROC FRAME
    M_PROLOG 128
    mov  rbx, rcx
    mov  rsi, rdx
    lea  rdx, [rsp+32]
    call fast_meow_resid
    mov  [rsp], rsi                     ; out (own shadow area: no calls follow)
    M_LOADS
    M_FINBODY
    movdqu XMMWORD PTR [rsp+32], xmm0
    mov  rcx, [rsp]
    mov  rax, [rsp+40]
    bswap rax
    mov  [rcx], rax
    mov  rax, [rsp+32]
    bswap rax
    mov  [rcx+8], rax
    M_EPILOG 128
    ret
fast_meow_fin_hw ENDP

MEOW_SW = 1
fast_meow_fin_sw PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 128+40
    .allocstack 128+40
    .endprolog
    mov  rbx, rcx
    mov  r12, rdx
    lea  rdx, [rsp+32]
    call fast_meow_resid
    M_FINBODY
    mov  rax, [rbx+8]
    bswap rax
    mov  [r12], rax
    mov  rax, [rbx]
    bswap rax
    mov  [r12+8], rax
    add  rsp, 128+40
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_meow_fin_sw ENDP

fast_meow_fin PROC
    test g_cpu, HF_AESNI
    jz   fast_meow_fin_sw
    jmp  fast_meow_fin_hw
fast_meow_fin ENDP
