; HASHGEN-MASM family: blake
;   BLAKE-224/256/384/512 (SHA-3 final round version: 14 / 16 rounds, salt = 0)
;   BLAKE2b-160/256/384/512, BLAKE2s-128/160/224/256 (unkeyed, digest_length = output size)
;   BLAKE2bp (4 leaves), BLAKE2sp (8 leaves), BLAKE2Xb (xof_length 64), BLAKE2Xs (xof_length 32)
;   BLAKE3 (256-bit), BLAKE3 XOF (first 512 bits of the extended output)
; SIMD: AVX-512 row compression (vprord/vprorq + vpermd/vpermi2q message schedule) for all single
; streams, AVX-512 lane-parallel leaves for 2sp (8x ymm) / 2bp (4x ymm), BLAKE3 16 chunks per zmm
; batch (AVX-512) or 8 chunks (AVX2). Portable scalar x64 fallback everywhere.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC blake_table, blake_count, blake_vecs, blake_nvec

FLV STRUCT
    frounds QWORD ?
    fix     QWORD ?      ; vector-order index table (per round 16 entries)
    fct     QWORD ?      ; vector-order constant xor table (BLAKE-256/512) or zeros
FLV ENDS

.const
ALIGN 16
blake_zero  BYTE 2048 DUP(0)
blake_iv32  DWORD 06a09e667h,0bb67ae85h,03c6ef372h,0a54ff53ah,0510e527fh,09b05688ch,01f83d9abh,05be0cd19h
blake_iv224 DWORD 0c1059ed8h,0367cd507h,03070dd17h,0f70e5939h,0ffc00b31h,068581511h,064f98fa7h,0befa4fa4h
blake_iv64  QWORD 06a09e667f3bcc908h,0bb67ae8584caa73bh,03c6ef372fe94f82bh,0a54ff53a5f1d36f1h
            QWORD 0510e527fade682d1h,09b05688c2b3e6c1fh,01f83d9abfb41bd6bh,05be0cd19137e2179h
blake_iv384 QWORD 0cbbb9d5dc1059ed8h,0629a292a367cd507h,09159015a3070dd17h,0152fecd8f70e5939h
            QWORD 067332667ffc00b31h,08eb44a8768581511h,0db0c2e0d64f98fa7h,047b5481dbefa4fa4h
blake_c32   DWORD 0243F6A88h,085A308D3h,013198A2Eh,003707344h,0A4093822h,0299F31D0h,0082EFA98h,0EC4E6C89h
blake_c64   QWORD 0243F6A8885A308D3h,013198A2E03707344h,0A4093822299F31D0h,0082EFA98EC4E6C89h
            QWORD 0452821E638D01377h,0BE5466CF34E90C6Ch,0C0AC29B7C97C50DDh,03F84D5B5B5470917h
blake_r16   BYTE 2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13,2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13
blake_r8    BYTE 1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12,1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12
INCLUDE blake_tab.inc
ALIGN 8
blake_fl2s  FLV <10, OFFSET blake_ix2s,  OFFSET blake_zero>
blake_fl3   FLV <7,  OFFSET blake_ix3,   OFFSET blake_zero>
blake_fl256 FLV <14, OFFSET blake_ix256, OFFSET blake_ct256>
blake_fl2b  FLV <12, OFFSET blake_ix2b,  OFFSET blake_zero>
blake_fl512 FLV <16, OFFSET blake_ix512, OFFSET blake_ct512>
; BLAKE2 parameter blocks (xor'ed into IV)
bp_2s128  DWORD 01010010h,0,0,0,0,0,0,0
bp_2s160  DWORD 01010014h,0,0,0,0,0,0,0
bp_2s224  DWORD 0101001Ch,0,0,0,0,0,0,0
bp_2s256  DWORD 01010020h,0,0,0,0,0,0,0
bp_2xs    DWORD 01010020h,0,0,20h,0,0,0,0                  ; fanout 1 depth 1, xof_length 32
bp_2xso   DWORD 20h,20h,0,20000020h,0,0,0,0                ; output node 0: dl 32, leaf 32, xof 32, inner 32
bp_2sproot DWORD 02080020h,0,0,20010000h,0,0,0,0           ; fanout 8 depth 2, node_depth 1, inner 32
bp_2b160  QWORD 01010014h,0,0,0,0,0,0,0
bp_2b256  QWORD 01010020h,0,0,0,0,0,0,0
bp_2b384  QWORD 01010030h,0,0,0,0,0,0,0
bp_2b512  QWORD 01010040h,0,0,0,0,0,0,0
bp_2xb    QWORD 01010040h,4000000000h,0,0,0,0,0,0          ; fanout 1 depth 1, xof_length 64
bp_2xbo   QWORD 4000000040h,4000000000h,4000h,0,0,0,0,0    ; output node 0
bp_2bproot QWORD 02040040h,0,4001h,0,0,0,0,0                ; fanout 4 depth 2, node_depth 1, inner 64

; ---------------------------------------------------------------- helpers
ZR MACRO n
    EXITM @CatStr(<zmm>, %(n))
ENDM
YR MACRO n
    EXITM @CatStr(<ymm>, %(n))
ENDM

.code

blake_memcpy PROC FRAME          ; rcx=dst rdx=src r8=n (forward copy, overlap-safe for dst<src)
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rcx, r8
    rep  movsb
    pop  rdi
    pop  rsi
    ret
blake_memcpy ENDP

blake_memzero PROC               ; rcx=dst rdx=n
    test rdx, rdx
    jz   z1
z0: mov  BYTE PTR [rcx], 0
    inc  rcx
    dec  rdx
    jnz  z0
z1: ret
blake_memzero ENDP

; ================================================================ permutation cores
; rcx = v[16] (in/out), rdx = m[16] (native words), r8 = FLV
blake_p32 PROC
    test DWORD PTR g_cpu, HF_AVX512
    jnz  blake_p32_v
    jmp  blake_p32_x
blake_p32 ENDP
blake_p64b PROC
    test DWORD PTR g_cpu, HF_AVX512
    jnz  blake_p64b_v
    jmp  blake_p64b_x
blake_p64b ENDP
blake_p64o PROC
    test DWORD PTR g_cpu, HF_AVX512
    jnz  blake_p64o_v
    jmp  blake_p64o_x
blake_p64o ENDP

GROW32 MACRO x, y
    vpaddd xmm0, xmm0, xmm1
    vpaddd xmm0, xmm0, x
    vpxord xmm3, xmm3, xmm0
    vprord xmm3, xmm3, 16
    vpaddd xmm2, xmm2, xmm3
    vpxord xmm1, xmm1, xmm2
    vprord xmm1, xmm1, 12
    vpaddd xmm0, xmm0, xmm1
    vpaddd xmm0, xmm0, y
    vpxord xmm3, xmm3, xmm0
    vprord xmm3, xmm3, 8
    vpaddd xmm2, xmm2, xmm3
    vpxord xmm1, xmm1, xmm2
    vprord xmm1, xmm1, 7
ENDM

blake_p32_v PROC
    vmovdqu32 zmm16, ZMMWORD PTR [rdx]
    vmovdqu xmm0, XMMWORD PTR [rcx]
    vmovdqu xmm1, XMMWORD PTR [rcx+16]
    vmovdqu xmm2, XMMWORD PTR [rcx+32]
    vmovdqu xmm3, XMMWORD PTR [rcx+48]
    mov  r9,  [r8].FLV.frounds
    mov  r10, [r8].FLV.fix
    mov  r11, [r8].FLV.fct
lp: vmovdqu32 zmm18, ZMMWORD PTR [r10]
    vpermd zmm17, zmm18, zmm16
    vpxord zmm17, zmm17, ZMMWORD PTR [r11]
    vextracti32x4 xmm18, zmm17, 1
    vextracti32x4 xmm19, zmm17, 2
    vextracti32x4 xmm20, zmm17, 3
    GROW32 xmm17, xmm18
    vpshufd xmm1, xmm1, 39h
    vpshufd xmm2, xmm2, 4Eh
    vpshufd xmm3, xmm3, 93h
    GROW32 xmm19, xmm20
    vpshufd xmm1, xmm1, 93h
    vpshufd xmm2, xmm2, 4Eh
    vpshufd xmm3, xmm3, 39h
    add  r10, 64
    add  r11, 64
    dec  r9
    jnz  lp
    vmovdqu XMMWORD PTR [rcx],    xmm0
    vmovdqu XMMWORD PTR [rcx+16], xmm1
    vmovdqu XMMWORD PTR [rcx+32], xmm2
    vmovdqu XMMWORD PTR [rcx+48], xmm3
    vzeroupper
    ret
blake_p32_v ENDP

GROW64 MACRO x, y, r1, r2, r3, r4
    vpaddq ymm0, ymm0, ymm1
    vpaddq ymm0, ymm0, x
    vpxorq ymm3, ymm3, ymm0
    vprorq ymm3, ymm3, r1
    vpaddq ymm2, ymm2, ymm3
    vpxorq ymm1, ymm1, ymm2
    vprorq ymm1, ymm1, r2
    vpaddq ymm0, ymm0, ymm1
    vpaddq ymm0, ymm0, y
    vpxorq ymm3, ymm3, ymm0
    vprorq ymm3, ymm3, r3
    vpaddq ymm2, ymm2, ymm3
    vpxorq ymm1, ymm1, ymm2
    vprorq ymm1, ymm1, r4
ENDM

P64V MACRO pname, r1, r2, r3, r4
pname PROC
    vmovdqu64 zmm16, ZMMWORD PTR [rdx]
    vmovdqu64 zmm17, ZMMWORD PTR [rdx+64]
    vmovdqu ymm0, YMMWORD PTR [rcx]
    vmovdqu ymm1, YMMWORD PTR [rcx+32]
    vmovdqu ymm2, YMMWORD PTR [rcx+64]
    vmovdqu ymm3, YMMWORD PTR [rcx+96]
    mov  r9,  [r8].FLV.frounds
    mov  r10, [r8].FLV.fix
    mov  r11, [r8].FLV.fct
lp: vmovdqu64 zmm18, ZMMWORD PTR [r10]
    vpermi2q zmm18, zmm16, zmm17
    vpxorq zmm18, zmm18, ZMMWORD PTR [r11]
    vmovdqu64 zmm19, ZMMWORD PTR [r10+64]
    vpermi2q zmm19, zmm16, zmm17
    vpxorq zmm19, zmm19, ZMMWORD PTR [r11+64]
    vextracti64x4 ymm20, zmm18, 1
    vextracti64x4 ymm21, zmm19, 1
    GROW64 ymm18, ymm20, r1, r2, r3, r4
    vpermq ymm1, ymm1, 39h
    vpermq ymm2, ymm2, 4Eh
    vpermq ymm3, ymm3, 93h
    GROW64 ymm19, ymm21, r1, r2, r3, r4
    vpermq ymm1, ymm1, 93h
    vpermq ymm2, ymm2, 4Eh
    vpermq ymm3, ymm3, 39h
    add  r10, 128
    add  r11, 128
    dec  r9
    jnz  lp
    vmovdqu YMMWORD PTR [rcx],    ymm0
    vmovdqu YMMWORD PTR [rcx+32], ymm1
    vmovdqu YMMWORD PTR [rcx+64], ymm2
    vmovdqu YMMWORD PTR [rcx+96], ymm3
    vzeroupper
    ret
pname ENDP
ENDM
P64V blake_p64b_v, 32, 24, 16, 63
P64V blake_p64o_v, 32, 25, 16, 11

; scalar G on v[] in memory; xi/yi = positions in the vector-order round table
GX32 MACRO a, b, c, d, xi, yi
    mov  eax, [rcx+a*4]
    mov  ebx, [rcx+b*4]
    mov  esi, [rcx+c*4]
    mov  edi, [rcx+d*4]
    mov  r12d, [r10+xi*4]
    mov  r12d, [rdx+r12*4]
    xor  r12d, [r11+xi*4]
    add  eax, ebx
    add  eax, r12d
    xor  edi, eax
    ror  edi, 16
    add  esi, edi
    xor  ebx, esi
    ror  ebx, 12
    mov  r12d, [r10+yi*4]
    mov  r12d, [rdx+r12*4]
    xor  r12d, [r11+yi*4]
    add  eax, ebx
    add  eax, r12d
    xor  edi, eax
    ror  edi, 8
    add  esi, edi
    xor  ebx, esi
    ror  ebx, 7
    mov  [rcx+a*4], eax
    mov  [rcx+b*4], ebx
    mov  [rcx+c*4], esi
    mov  [rcx+d*4], edi
ENDM

blake_p32_x PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    .endprolog
    mov  r9,  [r8].FLV.frounds
    mov  r10, [r8].FLV.fix
    mov  r11, [r8].FLV.fct
lp: GX32 0,4,8,12, 0,4
    GX32 1,5,9,13, 1,5
    GX32 2,6,10,14, 2,6
    GX32 3,7,11,15, 3,7
    GX32 0,5,10,15, 8,12
    GX32 1,6,11,12, 9,13
    GX32 2,7,8,13, 10,14
    GX32 3,4,9,14, 11,15
    add  r10, 64
    add  r11, 64
    dec  r9
    jnz  lp
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
blake_p32_x ENDP

GX64 MACRO a, b, c, d, xi, yi, r1, r2, r3, r4
    mov  rax, [rcx+a*8]
    mov  rbx, [rcx+b*8]
    mov  rsi, [rcx+c*8]
    mov  rdi, [rcx+d*8]
    mov  r12, [r10+xi*8]
    mov  r12, [rdx+r12*8]
    xor  r12, [r11+xi*8]
    add  rax, rbx
    add  rax, r12
    xor  rdi, rax
    ror  rdi, r1
    add  rsi, rdi
    xor  rbx, rsi
    ror  rbx, r2
    mov  r12, [r10+yi*8]
    mov  r12, [rdx+r12*8]
    xor  r12, [r11+yi*8]
    add  rax, rbx
    add  rax, r12
    xor  rdi, rax
    ror  rdi, r3
    add  rsi, rdi
    xor  rbx, rsi
    ror  rbx, r4
    mov  [rcx+a*8], rax
    mov  [rcx+b*8], rbx
    mov  [rcx+c*8], rsi
    mov  [rcx+d*8], rdi
ENDM

P64X MACRO pname, r1, r2, r3, r4
pname PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    .endprolog
    mov  r9,  [r8].FLV.frounds
    mov  r10, [r8].FLV.fix
    mov  r11, [r8].FLV.fct
lp: GX64 0,4,8,12, 0,4, r1,r2,r3,r4
    GX64 1,5,9,13, 1,5, r1,r2,r3,r4
    GX64 2,6,10,14, 2,6, r1,r2,r3,r4
    GX64 3,7,11,15, 3,7, r1,r2,r3,r4
    GX64 0,5,10,15, 8,12, r1,r2,r3,r4
    GX64 1,6,11,12, 9,13, r1,r2,r3,r4
    GX64 2,7,8,13, 10,14, r1,r2,r3,r4
    GX64 3,4,9,14, 11,15, r1,r2,r3,r4
    add  r10, 128
    add  r11, 128
    dec  r9
    jnz  lp
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pname ENDP
ENDM
P64X blake_p64b_x, 32, 24, 16, 63
P64X blake_p64o_x, 32, 25, 16, 11

; ================================================================ BLAKE2s / BLAKE2b single stream
; compress: rcx = h, rdx = block, r8 = t (bytes), r9 = bit0 f0, bit1 f1
blake_2s_comp PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 112
    .allocstack 112
    .endprolog
    mov  rbx, rcx
    movdqu xmm0, XMMWORD PTR [rcx]
    movdqu xmm1, XMMWORD PTR [rcx+16]
    movdqu xmm2, XMMWORD PTR blake_iv32
    movdqu xmm3, XMMWORD PTR blake_iv32+16
    movdqa XMMWORD PTR [rsp+32], xmm0
    movdqa XMMWORD PTR [rsp+48], xmm1
    movdqa XMMWORD PTR [rsp+64], xmm2
    movdqa XMMWORD PTR [rsp+80], xmm3
    xor  [rsp+80], r8d
    shr  r8, 32
    xor  [rsp+84], r8d
    test r9b, 1
    jz   @F
    not  DWORD PTR [rsp+88]
@@: test r9b, 2
    jz   @F
    not  DWORD PTR [rsp+92]
@@: lea  rcx, [rsp+32]
    lea  r8, blake_fl2s
    call blake_p32
    movdqa xmm0, XMMWORD PTR [rsp+32]
    movdqa xmm1, XMMWORD PTR [rsp+48]
    pxor xmm0, XMMWORD PTR [rsp+64]
    pxor xmm1, XMMWORD PTR [rsp+80]
    movdqu xmm2, XMMWORD PTR [rbx]
    movdqu xmm3, XMMWORD PTR [rbx+16]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu XMMWORD PTR [rbx], xmm0
    movdqu XMMWORD PTR [rbx+16], xmm1
    add  rsp, 112
    pop  rbx
    ret
blake_2s_comp ENDP

blake_2b_comp PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 160
    .allocstack 160
    .endprolog
    mov  rbx, rcx
    i = 0
    REPT 4
    movdqu xmm0, XMMWORD PTR [rcx+i*16]
    movdqa XMMWORD PTR [rsp+32+i*16], xmm0
    movdqu xmm0, XMMWORD PTR blake_iv64+i*16
    movdqa XMMWORD PTR [rsp+96+i*16], xmm0
    i = i + 1
    ENDM
    xor  [rsp+32+96], r8
    test r9b, 1
    jz   @F
    not  QWORD PTR [rsp+32+112]
@@: test r9b, 2
    jz   @F
    not  QWORD PTR [rsp+32+120]
@@: lea  rcx, [rsp+32]
    lea  r8, blake_fl2b
    call blake_p64b
    i = 0
    REPT 4
    movdqa xmm0, XMMWORD PTR [rsp+32+i*16]
    pxor xmm0, XMMWORD PTR [rsp+96+i*16]
    movdqu xmm1, XMMWORD PTR [rbx+i*16]
    pxor xmm0, xmm1
    movdqu XMMWORD PTR [rbx+i*16], xmm0
    i = i + 1
    ENDM
    add  rsp, 160
    pop  rbx
    ret
blake_2b_comp ENDP

; generic BLAKE2 streaming (lagging last block). ctx: h | t | buflen | outlen | f1 | buf
B2GEN MACRO pfx, HB, BLK, COMP, OT, OBL, OOL, OF1, OBUF
pfx&_initp PROC                  ; rcx=ctx rdx=param block
    i = 0
    REPT HB/16
    movdqu xmm0, XMMWORD PTR [rdx+i*16]
    IF HB EQ 32
    movdqu xmm1, XMMWORD PTR blake_iv32+i*16
    ELSE
    movdqu xmm1, XMMWORD PTR blake_iv64+i*16
    ENDIF
    pxor xmm0, xmm1
    movdqu XMMWORD PTR [rcx+i*16], xmm0
    i = i + 1
    ENDM
    movzx eax, BYTE PTR [rdx]
    mov  QWORD PTR [rcx+OT], 0
    mov  QWORD PTR [rcx+OBL], 0
    mov  [rcx+OOL], rax
    mov  QWORD PTR [rcx+OF1], 0
    ret
pfx&_initp ENDP

pfx&_update PROC FRAME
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
lp: test rdi, rdi
    jz   done
    mov  rax, [rbx+OBL]
    cmp  rax, BLK
    jne  nofull
    add  QWORD PTR [rbx+OT], BLK
    mov  rcx, rbx
    lea  rdx, [rbx+OBUF]
    mov  r8, [rbx+OT]
    xor  r9d, r9d
    call COMP
    mov  QWORD PTR [rbx+OBL], 0
    xor  eax, eax
nofull:
    test rax, rax
    jnz  cpy
direct:
    cmp  rdi, BLK
    jbe  cpy0
    add  QWORD PTR [rbx+OT], BLK
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, [rbx+OT]
    xor  r9d, r9d
    call COMP
    add  rsi, BLK
    sub  rdi, BLK
    jmp  direct
cpy0:
    xor  eax, eax
cpy:
    mov  r8d, BLK
    sub  r8, rax
    cmp  r8, rdi
    cmova r8, rdi
    add  [rbx+OBL], r8
    sub  rdi, r8
    lea  rcx, [rbx+OBUF+rax]
    mov  rdx, rsi
    add  rsi, r8
    call blake_memcpy
    jmp  lp
done:
    add  rsp, 32
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pfx&_update ENDP

pfx&_final PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rax, [rbx+OBL]
    add  [rbx+OT], rax
    lea  rcx, [rbx+OBUF+rax]
    mov  edx, BLK
    sub  rdx, rax
    call blake_memzero
    mov  rcx, rbx
    lea  rdx, [rbx+OBUF]
    mov  r8, [rbx+OT]
    mov  r9, [rbx+OF1]
    or   r9, 1
    call COMP
    mov  rcx, rsi
    mov  rdx, rbx
    mov  r8, [rbx+OOL]
    call blake_memcpy
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
pfx&_final ENDP
ENDM

B2GEN blake_2s, 32, 64,  blake_2s_comp, 32, 40, 48, 56, 64
B2GEN blake_2b, 64, 128, blake_2b_comp, 64, 72, 80, 88, 128

B2S_CTX EQU 128
B2B_CTX EQU 256

INITROW MACRO pname, base, prm
pname PROC
    lea  rdx, prm
    jmp  base
pname ENDP
ENDM
INITROW blake_2s128_init, blake_2s_initp, bp_2s128
INITROW blake_2s160_init, blake_2s_initp, bp_2s160
INITROW blake_2s224_init, blake_2s_initp, bp_2s224
INITROW blake_2s256_init, blake_2s_initp, bp_2s256
INITROW blake_2xs_init,   blake_2s_initp, bp_2xs
INITROW blake_2b160_init, blake_2b_initp, bp_2b160
INITROW blake_2b256_init, blake_2b_initp, bp_2b256
INITROW blake_2b384_init, blake_2b_initp, bp_2b384
INITROW blake_2b512_init, blake_2b_initp, bp_2b512
INITROW blake_2xb_init,   blake_2b_initp, bp_2xb

; BLAKE2X final: H0 = base hash, then one output node (output length <= one block)
X2FIN MACRO pname, pfx, HB, prmo
pname PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 104
    .allocstack 104
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    lea  rdx, [rsp+32]
    call pfx&_final
    mov  rcx, rbx
    lea  rdx, prmo
    call pfx&_initp
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    mov  r8d, HB
    call pfx&_update
    mov  rcx, rbx
    mov  rdx, rsi
    call pfx&_final
    add  rsp, 104
    pop  rsi
    pop  rbx
    ret
pname ENDP
ENDM
X2FIN blake_2xs_final, blake_2s, 32, bp_2xso
X2FIN blake_2xb_final, blake_2b, 64, bp_2xbo

; ================================================================ lane-parallel kernels (macros)
; G4: four G functions in parallel; V*/MM* text equates and LMODE select the register file
G4 MACRO a0,b0,c0,d0,a1,b1,c1,d1,a2,b2,c2,d2,a3,b3,c3,d3,x0,y0,x1,y1,x2,y2,x3,y3,mp
    LADD a0, a0, b0
    LADD a1, a1, b1
    LADD a2, a2, b2
    LADD a3, a3, b3
    LADD a0, a0, mp&x0
    LADD a1, a1, mp&x1
    LADD a2, a2, mp&x2
    LADD a3, a3, mp&x3
    LXOR d0, d0, a0
    LXOR d1, d1, a1
    LXOR d2, d2, a2
    LXOR d3, d3, a3
    LROT4 d0, d1, d2, d3, c0, RT1
    LADD c0, c0, d0
    LADD c1, c1, d1
    LADD c2, c2, d2
    LADD c3, c3, d3
    LXOR b0, b0, c0
    LXOR b1, b1, c1
    LXOR b2, b2, c2
    LXOR b3, b3, c3
    LROT4 b0, b1, b2, b3, c0, RT2
    LADD a0, a0, b0
    LADD a1, a1, b1
    LADD a2, a2, b2
    LADD a3, a3, b3
    LADD a0, a0, mp&y0
    LADD a1, a1, mp&y1
    LADD a2, a2, mp&y2
    LADD a3, a3, mp&y3
    LXOR d0, d0, a0
    LXOR d1, d1, a1
    LXOR d2, d2, a2
    LXOR d3, d3, a3
    LROT4 d0, d1, d2, d3, c0, RT3
    LADD c0, c0, d0
    LADD c1, c1, d1
    LADD c2, c2, d2
    LADD c3, c3, d3
    LXOR b0, b0, c0
    LXOR b1, b1, c1
    LXOR b2, b2, c2
    LXOR b3, b3, c3
    LROT4 b0, b1, b2, b3, c0, RT4
ENDM

LROT4 MACRO r0, r1, r2, r3, tmp, n
    IF LMODE EQ 0
    vprord r0, r0, n
    vprord r1, r1, n
    vprord r2, r2, n
    vprord r3, r3, n
    ELSEIF LMODE EQ 1
    vprorq r0, r0, n
    vprorq r1, r1, n
    vprorq r2, r2, n
    vprorq r3, r3, n
    ELSE
    IF n EQ 16
    vpshufb r0, r0, YMMWORD PTR blake_r16
    vpshufb r1, r1, YMMWORD PTR blake_r16
    vpshufb r2, r2, YMMWORD PTR blake_r16
    vpshufb r3, r3, YMMWORD PTR blake_r16
    ELSEIF n EQ 8
    vpshufb r0, r0, YMMWORD PTR blake_r8
    vpshufb r1, r1, YMMWORD PTR blake_r8
    vpshufb r2, r2, YMMWORD PTR blake_r8
    vpshufb r3, r3, YMMWORD PTR blake_r8
    ELSE
    vmovdqa YMMWORD PTR [r11+B3SPILL], tmp
    vpsrld tmp, r0, n
    vpslld r0, r0, 32-n
    vpor   r0, r0, tmp
    vpsrld tmp, r1, n
    vpslld r1, r1, 32-n
    vpor   r1, r1, tmp
    vpsrld tmp, r2, n
    vpslld r2, r2, 32-n
    vpor   r2, r2, tmp
    vpsrld tmp, r3, n
    vpslld r3, r3, 32-n
    vpor   r3, r3, tmp
    vmovdqa tmp, YMMWORD PTR [r11+B3SPILL]
    ENDIF
    ENDIF
ENDM

LRV MACRO p, m, s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15
    G4 p&0,p&4,p&8,p&12, p&1,p&5,p&9,p&13, p&2,p&6,p&10,p&14, p&3,p&7,p&11,p&15, s0,s1,s2,s3,s4,s5,s6,s7, m
    G4 p&0,p&5,p&10,p&15, p&1,p&6,p&11,p&12, p&2,p&7,p&8,p&13, p&3,p&4,p&9,p&14, s8,s9,s10,s11,s12,s13,s14,s15, m
ENDM
LROUND MACRO s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15
    IF KSEL EQ 0
    LRV VA, MA, s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15
    ELSEIF KSEL EQ 1
    LRV VB, MB, s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15
    ELSE
    LRV VC, MC, s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15
    ENDIF
ENDM

DEFN MACRO name, idx, val
    name&idx TEXTEQU <val>
ENDM
vi = 0
REPT 16
    DEFN VA, %vi, @CatStr(<ymm>, %(16+vi))
    DEFN VB, %vi, @CatStr(<zmm>, %(16+vi))
    DEFN VC, %vi, @CatStr(<ymm>, %vi)
    DEFN MA, %vi, @CatStr(<ymm>, %vi)
    DEFN MB, %vi, @CatStr(<zmm>, %vi)
    DEFN MC, %vi, @CatStr(<YMMWORD PTR [r11+>, %(320+32*vi), <]>)
    vi = vi + 1
ENDM
KFRAME EQU 1256
KPRO MACRO
    sub  rsp, KFRAME
    .allocstack KFRAME
    movaps XMMWORD PTR [rsp+0], xmm6
    .savexmm128 xmm6, 0
    movaps XMMWORD PTR [rsp+16], xmm7
    .savexmm128 xmm7, 16
    movaps XMMWORD PTR [rsp+32], xmm8
    .savexmm128 xmm8, 32
    movaps XMMWORD PTR [rsp+48], xmm9
    .savexmm128 xmm9, 48
    movaps XMMWORD PTR [rsp+64], xmm10
    .savexmm128 xmm10, 64
    movaps XMMWORD PTR [rsp+80], xmm11
    .savexmm128 xmm11, 80
    movaps XMMWORD PTR [rsp+96], xmm12
    .savexmm128 xmm12, 96
    movaps XMMWORD PTR [rsp+112], xmm13
    .savexmm128 xmm13, 112
    movaps XMMWORD PTR [rsp+128], xmm14
    .savexmm128 xmm14, 128
    movaps XMMWORD PTR [rsp+144], xmm15
    .savexmm128 xmm15, 144
    .endprolog
    lea  r11, [rsp+160+63]
    and  r11, -64
ENDM
KEPI MACRO
    vzeroupper
    movaps xmm6,  XMMWORD PTR [rsp+0]
    movaps xmm7,  XMMWORD PTR [rsp+16]
    movaps xmm8,  XMMWORD PTR [rsp+32]
    movaps xmm9,  XMMWORD PTR [rsp+48]
    movaps xmm10, XMMWORD PTR [rsp+64]
    movaps xmm11, XMMWORD PTR [rsp+80]
    movaps xmm12, XMMWORD PTR [rsp+96]
    movaps xmm13, XMMWORD PTR [rsp+112]
    movaps xmm14, XMMWORD PTR [rsp+128]
    movaps xmm15, XMMWORD PTR [rsp+144]
    add  rsp, KFRAME
    ret
ENDM

; 8x8 dword transpose (EVEX): rows [base+off+l*stride] -> ymm(D+j) = word j of rows 0..7
TR8E MACRO base, off, stride, D
    tl = 0
    REPT 8
    vmovdqu32 YR(16+tl), YMMWORD PTR [base+off+tl*stride]
    tl = tl + 1
    ENDM
    tp = 0
    REPT 4
    vpunpckldq YR(24+2*tp), YR(16+2*tp), YR(17+2*tp)
    vpunpckhdq YR(25+2*tp), YR(16+2*tp), YR(17+2*tp)
    tp = tp + 1
    ENDM
    tg = 0
    REPT 2
    vpunpcklqdq YR(16+4*tg), YR(24+4*tg), YR(26+4*tg)
    vpunpckhqdq YR(17+4*tg), YR(24+4*tg), YR(26+4*tg)
    vpunpcklqdq YR(18+4*tg), YR(25+4*tg), YR(27+4*tg)
    vpunpckhqdq YR(19+4*tg), YR(25+4*tg), YR(27+4*tg)
    tg = tg + 1
    ENDM
    te = 0
    REPT 4
    vshufi32x4 YR(D+te),   YR(16+te), YR(20+te), 0
    vshufi32x4 YR(D+4+te), YR(16+te), YR(20+te), 3
    te = te + 1
    ENDM
ENDM

; 4x4 qword transpose (EVEX): rows [base+off+l*stride] -> ymm(D+j)
TR4Q MACRO base, off, stride, D
    vmovdqu64 ymm16, YMMWORD PTR [base+off]
    vmovdqu64 ymm17, YMMWORD PTR [base+off+stride]
    vmovdqu64 ymm18, YMMWORD PTR [base+off+2*stride]
    vmovdqu64 ymm19, YMMWORD PTR [base+off+3*stride]
    vpunpcklqdq ymm20, ymm16, ymm17
    vpunpckhqdq ymm21, ymm16, ymm17
    vpunpcklqdq ymm22, ymm18, ymm19
    vpunpckhqdq ymm23, ymm18, ymm19
    vshufi64x2 YR(D),   ymm20, ymm22, 0
    vshufi64x2 YR(D+1), ymm21, ymm23, 0
    vshufi64x2 YR(D+2), ymm20, ymm22, 3
    vshufi64x2 YR(D+3), ymm21, ymm23, 3
ENDM

; ---------------------------------------------------------------- BLAKE2sp 8 leaves, AVX-512VL
; rcx = ctx (leaf h at 32*i, t at 256), rdx = data, r8 = number of 512-byte strides
blake_2sp_sv PROC FRAME
    KPRO
    TR8E rcx, 0, 32, 0
    vi = 0
    REPT 8
    vmovdqa32 YMMWORD PTR [r11+vi*32], YR(vi)
    vi = vi + 1
    ENDM
    mov  rax, [rcx+256]
    LMODE = 0
    RT1 = 16
    RT2 = 12
    RT3 = 8
    RT4 = 7
    LADD TEXTEQU <vpaddd>
    LXOR TEXTEQU <vpxord>
    KSEL = 0
strl:
    add  rax, 64
    TR8E rdx, 0, 64, 0
    TR8E rdx, 32, 64, 8
    vi = 0
    REPT 8
    vmovdqa32 YR(16+vi), YMMWORD PTR [r11+vi*32]
    vi = vi + 1
    ENDM
    vpbroadcastd ymm24, DWORD PTR blake_iv32
    vpbroadcastd ymm25, DWORD PTR blake_iv32+4
    vpbroadcastd ymm26, DWORD PTR blake_iv32+8
    vpbroadcastd ymm27, DWORD PTR blake_iv32+12
    mov  r9d, eax
    xor  r9d, 0510e527fh
    vpbroadcastd ymm28, r9d
    mov  r9, rax
    shr  r9, 32
    xor  r9d, 09b05688ch
    vpbroadcastd ymm29, r9d
    vpbroadcastd ymm30, DWORD PTR blake_iv32+24
    vpbroadcastd ymm31, DWORD PTR blake_iv32+28
    B2S_ROUNDS
    vi = 0
    REPT 8
    vpternlogd YR(16+vi), YR(24+vi), YMMWORD PTR [r11+vi*32], 96h
    vmovdqa32 YMMWORD PTR [r11+vi*32], YR(16+vi)
    vi = vi + 1
    ENDM
    add  rdx, 512
    dec  r8
    jnz  strl
    mov  [rcx+256], rax
    TR8E r11, 0, 32, 0
    vi = 0
    REPT 8
    vmovdqu32 YMMWORD PTR [rcx+vi*32], YR(vi)
    vi = vi + 1
    ENDM
    KEPI
blake_2sp_sv ENDP

; ---------------------------------------------------------------- BLAKE2bp 4 leaves, AVX-512VL
blake_2bp_sv PROC FRAME
    KPRO
    TR4Q rcx, 0, 64, 0
    TR4Q rcx, 32, 64, 4
    vi = 0
    REPT 8
    vmovdqa64 YMMWORD PTR [r11+vi*32], YR(vi)
    vi = vi + 1
    ENDM
    mov  rax, [rcx+256]
    LMODE = 1
    RT1 = 32
    RT2 = 24
    RT3 = 16
    RT4 = 63
    LADD TEXTEQU <vpaddq>
    LXOR TEXTEQU <vpxorq>
    KSEL = 0
strl:
    add  rax, 128
    TR4Q rdx, 0, 128, 0
    TR4Q rdx, 32, 128, 4
    TR4Q rdx, 64, 128, 8
    TR4Q rdx, 96, 128, 12
    vi = 0
    REPT 8
    vmovdqa64 YR(16+vi), YMMWORD PTR [r11+vi*32]
    vi = vi + 1
    ENDM
    vpbroadcastq ymm24, QWORD PTR blake_iv64
    vpbroadcastq ymm25, QWORD PTR blake_iv64+8
    vpbroadcastq ymm26, QWORD PTR blake_iv64+16
    vpbroadcastq ymm27, QWORD PTR blake_iv64+24
    mov  r9, 0510e527fade682d1h
    xor  r9, rax
    vpbroadcastq ymm28, r9
    vpbroadcastq ymm29, QWORD PTR blake_iv64+40
    vpbroadcastq ymm30, QWORD PTR blake_iv64+48
    vpbroadcastq ymm31, QWORD PTR blake_iv64+56
    B2B_ROUNDS
    vi = 0
    REPT 8
    vpternlogq YR(16+vi), YR(24+vi), YMMWORD PTR [r11+vi*32], 96h
    vmovdqa64 YMMWORD PTR [r11+vi*32], YR(16+vi)
    vi = vi + 1
    ENDM
    add  rdx, 512
    dec  r8
    jnz  strl
    mov  [rcx+256], rax
    TR4Q r11, 0, 32, 0
    TR4Q r11, 128, 32, 4
    vi = 0
    REPT 4
    vmovdqu64 YMMWORD PTR [rcx+vi*64], YR(vi)
    vmovdqu64 YMMWORD PTR [rcx+vi*64+32], YR(4+vi)
    vi = vi + 1
    ENDM
    KEPI
blake_2bp_sv ENDP

; ---------------------------------------------------------------- BLAKE3 16 chunks, AVX-512
; rcx = 16 KiB input (16 full chunks), rdx = out 16 CVs (512 bytes), r8 = first chunk counter
B3SPILL EQU 832
B3K16 MACRO pname, STRIDE, NB, PAR
pname PROC FRAME
    KPRO
    vi = 0
    REPT 8
    vpbroadcastd zmm0, DWORD PTR blake_iv32+vi*4
    vmovdqa32 ZMMWORD PTR [r11+vi*64], zmm0
    vi = vi + 1
    ENDM
    IF PAR
    vpxord zmm0, zmm0, zmm0
    vmovdqa32 ZMMWORD PTR [r11+512], zmm0
    vmovdqa32 ZMMWORD PTR [r11+576], zmm0
    ELSE
    xor  r9d, r9d
cnl: lea  rax, [r8+r9]
    mov  [r11+512+r9*4], eax
    shr  rax, 32
    mov  [r11+576+r9*4], eax
    inc  r9d
    cmp  r9d, 16
    jb   cnl
    ENDIF
    LMODE = 0
    RT1 = 16
    RT2 = 12
    RT3 = 8
    RT4 = 7
    LADD TEXTEQU <vpaddd>
    LXOR TEXTEQU <vpxord>
    KSEL = 1
    xor  r10d, r10d
blk:
    vi = 0
    REPT 16
    vmovdqu32 ZR(vi), ZMMWORD PTR [rcx+vi*STRIDE]
    vi = vi + 1
    ENDM
    tp = 0
    REPT 8
    vpunpckldq ZR(16+2*tp), ZR(2*tp), ZR(2*tp+1)
    vpunpckhdq ZR(17+2*tp), ZR(2*tp), ZR(2*tp+1)
    tp = tp + 1
    ENDM
    tg = 0
    REPT 4
    vpunpcklqdq ZR(4*tg),   ZR(16+4*tg), ZR(18+4*tg)
    vpunpckhqdq ZR(4*tg+1), ZR(16+4*tg), ZR(18+4*tg)
    vpunpcklqdq ZR(4*tg+2), ZR(17+4*tg), ZR(19+4*tg)
    vpunpckhqdq ZR(4*tg+3), ZR(17+4*tg), ZR(19+4*tg)
    tg = tg + 1
    ENDM
    te = 0
    REPT 4
    vshufi32x4 ZR(16+4*te), ZR(te),   ZR(4+te),  44h
    vshufi32x4 ZR(17+4*te), ZR(te),   ZR(4+te),  0EEh
    vshufi32x4 ZR(18+4*te), ZR(8+te), ZR(12+te), 44h
    vshufi32x4 ZR(19+4*te), ZR(8+te), ZR(12+te), 0EEh
    te = te + 1
    ENDM
    te = 0
    REPT 4
    vshufi32x4 ZR(te),    ZR(16+4*te), ZR(18+4*te), 88h
    vshufi32x4 ZR(4+te),  ZR(16+4*te), ZR(18+4*te), 0DDh
    vshufi32x4 ZR(8+te),  ZR(17+4*te), ZR(19+4*te), 88h
    vshufi32x4 ZR(12+te), ZR(17+4*te), ZR(19+4*te), 0DDh
    te = te + 1
    ENDM
    vi = 0
    REPT 8
    vmovdqa32 ZR(16+vi), ZMMWORD PTR [r11+vi*64]
    vi = vi + 1
    ENDM
    vpbroadcastd zmm24, DWORD PTR blake_iv32
    vpbroadcastd zmm25, DWORD PTR blake_iv32+4
    vpbroadcastd zmm26, DWORD PTR blake_iv32+8
    vpbroadcastd zmm27, DWORD PTR blake_iv32+12
    vmovdqa32 zmm28, ZMMWORD PTR [r11+512]
    vmovdqa32 zmm29, ZMMWORD PTR [r11+576]
    mov  eax, 64
    vpbroadcastd zmm30, eax
    IF PAR
    mov  eax, 4
    ELSE
    xor  eax, eax
    test r10d, r10d
    setz al
    cmp  r10d, 15
    jne  @F
    or   eax, 2
@@:
    ENDIF
    vpbroadcastd zmm31, eax
    B3_ROUNDS
    vi = 0
    REPT 8
    vpxord ZR(16+vi), ZR(16+vi), ZR(24+vi)
    vmovdqa32 ZMMWORD PTR [r11+vi*64], ZR(16+vi)
    vi = vi + 1
    ENDM
    add  rcx, 64
    inc  r10d
    cmp  r10d, NB
    jb   blk
    xor  r9d, r9d
ol:
    vi = 0
    REPT 8
    mov  eax, [r11+vi*64+r9*4]
    mov  [rdx+vi*4], eax
    vi = vi + 1
    ENDM
    add  rdx, 32
    inc  r9d
    cmp  r9d, 16
    jb   ol
    KEPI
pname ENDP
ENDM
B3K16 blake_b3_x16, 1024, 16, 0
B3K16 blake_b3_p16, 64, 1, 1

; ---------------------------------------------------------------- BLAKE3 8 chunks, AVX2
; workspace: H 0..255, CLO 256, CHI 288, M 320..831, spill 832
blake_b3_x8 PROC FRAME
    KPRO
    vi = 0
    REPT 8
    vpbroadcastd ymm0, DWORD PTR blake_iv32+vi*4
    vmovdqa YMMWORD PTR [r11+vi*32], ymm0
    vi = vi + 1
    ENDM
    xor  r9d, r9d
cnl: lea  rax, [r8+r9]
    mov  [r11+256+r9*4], eax
    shr  rax, 32
    mov  [r11+288+r9*4], eax
    inc  r9d
    cmp  r9d, 8
    jb   cnl
    LMODE = 2
    RT1 = 16
    RT2 = 12
    RT3 = 8
    RT4 = 7
    LADD TEXTEQU <vpaddd>
    LXOR TEXTEQU <vpxor>
    KSEL = 2
    xor  r10d, r10d
blk:
    th = 0
    REPT 2
    tl = 0
    REPT 8
    vmovdqu YR(tl), YMMWORD PTR [rcx+tl*1024+th*32]
    tl = tl + 1
    ENDM
    tp = 0
    REPT 4
    vpunpckldq YR(8+2*tp), YR(2*tp), YR(2*tp+1)
    vpunpckhdq YR(9+2*tp), YR(2*tp), YR(2*tp+1)
    tp = tp + 1
    ENDM
    tg = 0
    REPT 2
    vpunpcklqdq YR(4*tg),   YR(8+4*tg), YR(10+4*tg)
    vpunpckhqdq YR(4*tg+1), YR(8+4*tg), YR(10+4*tg)
    vpunpcklqdq YR(4*tg+2), YR(9+4*tg), YR(11+4*tg)
    vpunpckhqdq YR(4*tg+3), YR(9+4*tg), YR(11+4*tg)
    tg = tg + 1
    ENDM
    te = 0
    REPT 4
    vperm2i128 ymm8, YR(te), YR(4+te), 20h
    vmovdqa YMMWORD PTR [r11+320+(8*th+te)*32], ymm8
    vperm2i128 ymm9, YR(te), YR(4+te), 31h
    vmovdqa YMMWORD PTR [r11+320+(8*th+4+te)*32], ymm9
    te = te + 1
    ENDM
    th = th + 1
    ENDM
    vi = 0
    REPT 8
    vmovdqa YR(vi), YMMWORD PTR [r11+vi*32]
    vi = vi + 1
    ENDM
    vpbroadcastd ymm8,  DWORD PTR blake_iv32
    vpbroadcastd ymm9,  DWORD PTR blake_iv32+4
    vpbroadcastd ymm10, DWORD PTR blake_iv32+8
    vpbroadcastd ymm11, DWORD PTR blake_iv32+12
    vmovdqa ymm12, YMMWORD PTR [r11+256]
    vmovdqa ymm13, YMMWORD PTR [r11+288]
    mov  eax, 64
    vmovd xmm14, eax
    vpbroadcastd ymm14, xmm14
    xor  eax, eax
    test r10d, r10d
    setz al
    cmp  r10d, 15
    jne  @F
    or   eax, 2
@@: vmovd xmm15, eax
    vpbroadcastd ymm15, xmm15
    B3_ROUNDS
    vi = 0
    REPT 8
    vpxor YR(vi), YR(vi), YR(8+vi)
    vmovdqa YMMWORD PTR [r11+vi*32], YR(vi)
    vi = vi + 1
    ENDM
    add  rcx, 64
    inc  r10d
    cmp  r10d, 16
    jb   blk
    xor  r9d, r9d
ol:
    vi = 0
    REPT 8
    mov  eax, [r11+vi*32+r9*4]
    mov  [rdx+vi*4], eax
    vi = vi + 1
    ENDM
    add  rdx, 32
    inc  r9d
    cmp  r9d, 8
    jb   ol
    KEPI
blake_b3_x8 ENDP

; ================================================================ BLAKE2sp / BLAKE2bp drivers
; ctx: leaf h 0..255 | t 256 | buflen 264 | buf 320..1343 (holds up to two strides)
PAR_T   EQU 256
PAR_BL  EQU 264
PAR_BUF EQU 320
PAR_CTX EQU 1344

blake_2sp_init PROC
    xor  eax, eax
lp: mov  r8, rax
    shl  r8, 5
    movdqu xmm0, XMMWORD PTR blake_iv32
    movdqu xmm1, XMMWORD PTR blake_iv32+16
    movdqu XMMWORD PTR [rcx+r8], xmm0
    movdqu XMMWORD PTR [rcx+r8+16], xmm1
    xor  DWORD PTR [rcx+r8], 02080020h
    xor  [rcx+r8+8], eax
    xor  DWORD PTR [rcx+r8+12], 20000000h
    inc  eax
    cmp  eax, 8
    jb   lp
    mov  QWORD PTR [rcx+PAR_T], 0
    mov  QWORD PTR [rcx+PAR_BL], 0
    ret
blake_2sp_init ENDP

blake_2bp_init PROC
    xor  eax, eax
lp: mov  r8, rax
    shl  r8, 6
    i = 0
    REPT 4
    movdqu xmm0, XMMWORD PTR blake_iv64+i*16
    movdqu XMMWORD PTR [rcx+r8+i*16], xmm0
    i = i + 1
    ENDM
    xor  QWORD PTR [rcx+r8], 02040040h
    xor  [rcx+r8+8], rax
    xor  QWORD PTR [rcx+r8+16], 4000h
    inc  eax
    cmp  eax, 4
    jb   lp
    mov  QWORD PTR [rcx+PAR_T], 0
    mov  QWORD PTR [rcx+PAR_BL], 0
    ret
blake_2bp_init ENDP

; scalar strides: rcx=ctx rdx=data r8=k
PARSX MACRO pname, NL, LB, HSZ, COMP
pname PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
lp: add  QWORD PTR [rbx+PAR_T], LB
    xor  r12d, r12d
lp2:
    mov  rcx, r12
    imul rcx, HSZ
    add  rcx, rbx
    mov  rdx, r12
    imul rdx, LB
    add  rdx, rsi
    mov  r8, [rbx+PAR_T]
    xor  r9d, r9d
    call COMP
    inc  r12
    cmp  r12, NL
    jb   lp2
    add  rsi, 512
    dec  rdi
    jnz  lp
    add  rsp, 32
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pname ENDP
ENDM
PARSX blake_2sp_sx, 8, 64, 32, blake_2s_comp
PARSX blake_2bp_sx, 4, 128, 64, blake_2b_comp

blake_2sp_strides PROC
    test DWORD PTR g_cpu, HF_AVX512
    jnz  blake_2sp_sv
    jmp  blake_2sp_sx
blake_2sp_strides ENDP
blake_2bp_strides PROC
    test DWORD PTR g_cpu, HF_AVX512
    jnz  blake_2bp_sv
    jmp  blake_2bp_sx
blake_2bp_strides ENDP

; rcx=ctx rdx=p r8=n r9=strides function
blake_par_update PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  r12, r9
lp: mov  rax, [rbx+PAR_BL]
    cmp  rax, 512
    jb   n1
    lea  rcx, [rax-512+rdi]
    cmp  rcx, 512
    jbe  n1
    mov  rcx, rbx
    lea  rdx, [rbx+PAR_BUF]
    mov  r8d, 1
    call r12
    mov  r8, [rbx+PAR_BL]
    sub  r8, 512
    mov  [rbx+PAR_BL], r8
    lea  rcx, [rbx+PAR_BUF]
    lea  rdx, [rbx+PAR_BUF+512]
    call blake_memcpy
    jmp  lp
n1: test rax, rax
    jnz  n2
    cmp  rdi, 1024
    jbe  n2
    lea  r13, [rdi-513]
    shr  r13, 9
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, r13
    call r12
    shl  r13, 9
    add  rsi, r13
    sub  rdi, r13
    jmp  lp
n2: test rdi, rdi
    jz   done
    mov  r8d, 1024
    sub  r8, rax
    cmp  r8, rdi
    cmova r8, rdi
    add  [rbx+PAR_BL], r8
    sub  rdi, r8
    lea  rcx, [rbx+PAR_BUF+rax]
    mov  rdx, rsi
    add  rsi, r8
    call blake_memcpy
    jmp  lp
done:
    add  rsp, 32
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
blake_par_update ENDP

blake_2sp_update PROC
    lea  r9, blake_2sp_strides
    jmp  blake_par_update
blake_2sp_update ENDP
blake_2bp_update PROC
    lea  r9, blake_2bp_strides
    jmp  blake_par_update
blake_2bp_update ENDP

; feed leaf slot at buffer offset r13 (if present)
PFEED MACRO pfx, LB
    LOCAL skip
    mov  r8, [rbx+PAR_BL]
    sub  r8, r13
    jbe  skip
    mov  eax, LB
    cmp  r8, rax
    cmova r8, rax
    lea  rcx, [rsp+288]
    lea  rdx, [rbx+PAR_BUF+r13]
    call pfx&_update
skip:
ENDM
; final: NL leaves of block LB, leaf h size HSZ (= digest size); leaf ctx layout of pfx
PARFIN MACRO pname, pfx, NL, LB, HSZ, OT, OBL, OOL, OF1, RPRM
pname PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub  rsp, 544
    .allocstack 544
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    xor  r12d, r12d
lf: mov  rax, r12
    imul rax, HSZ
    i = 0
    REPT HSZ/16
    movdqu xmm0, XMMWORD PTR [rbx+rax+i*16]
    movdqu XMMWORD PTR [rsp+288+i*16], xmm0
    i = i + 1
    ENDM
    mov  rax, [rbx+PAR_T]
    mov  [rsp+288+OT], rax
    mov  QWORD PTR [rsp+288+OBL], 0
    mov  QWORD PTR [rsp+288+OOL], HSZ
    xor  eax, eax
    cmp  r12, NL-1
    jne  @F
    mov  eax, 2
@@: mov  [rsp+288+OF1], rax
    mov  r13, r12
    imul r13, LB
    PFEED pfx, LB
    add  r13, 512
    PFEED pfx, LB
    lea  rcx, [rsp+288]
    mov  rdx, r12
    imul rdx, HSZ
    lea  rdx, [rsp+32+rdx]
    call pfx&_final
    inc  r12
    cmp  r12, NL
    jb   lf
    lea  rcx, [rsp+288]
    lea  rdx, RPRM
    call pfx&_initp
    mov  QWORD PTR [rsp+288+OF1], 2
    lea  rcx, [rsp+288]
    lea  rdx, [rsp+32]
    mov  r8d, NL*HSZ
    call pfx&_update
    lea  rcx, [rsp+288]
    mov  rdx, rsi
    call pfx&_final
    add  rsp, 544
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pname ENDP
ENDM
PARFIN blake_2sp_final, blake_2s, 8, 64, 32, 32, 40, 48, 56, bp_2sproot
PARFIN blake_2bp_final, blake_2b, 4, 128, 64, 64, 72, 80, 88, bp_2bproot

; ================================================================ BLAKE3 driver
B3_CV   EQU 0
B3_CTR  EQU 32
B3_BL   EQU 40
B3_BLK  EQU 48
B3_SL   EQU 56
B3_BUF  EQU 64
B3_STK  EQU 128          ; 54 * 32 bytes
B3_SCR  EQU 1856         ; 16 chunk CVs
B3_CTX  EQU 2368

; rcx=vout[16], rdx=cv[8], r8=block, r9=counter, [rsp+40]=blen | flags<<8
; vout[0..7] = v[i]^v[i+8], vout[8..15] = v[i+8]^cv[i]
blake_b3_cmp PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    movdqu xmm0, XMMWORD PTR [rdx]
    movdqu xmm1, XMMWORD PTR [rdx+16]
    movdqu xmm2, XMMWORD PTR blake_iv32
    movdqu XMMWORD PTR [rcx], xmm0
    movdqu XMMWORD PTR [rcx+16], xmm1
    movdqu XMMWORD PTR [rcx+32], xmm2
    mov  [rcx+48], r9d
    shr  r9, 32
    mov  [rcx+52], r9d
    mov  eax, [rsp+96]
    movzx edx, al
    mov  [rcx+56], edx
    shr  eax, 8
    mov  [rcx+60], eax
    mov  rdx, r8
    lea  r8, blake_fl3
    call blake_p32
    movdqu xmm0, XMMWORD PTR [rbx]
    movdqu xmm1, XMMWORD PTR [rbx+16]
    movdqu xmm2, XMMWORD PTR [rbx+32]
    movdqu xmm3, XMMWORD PTR [rbx+48]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu xmm4, XMMWORD PTR [rsi]
    movdqu xmm5, XMMWORD PTR [rsi+16]
    pxor xmm2, xmm4
    pxor xmm3, xmm5
    movdqu XMMWORD PTR [rbx], xmm0
    movdqu XMMWORD PTR [rbx+16], xmm1
    movdqu XMMWORD PTR [rbx+32], xmm2
    movdqu XMMWORD PTR [rbx+48], xmm3
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
blake_b3_cmp ENDP

blake_b3_init PROC
    movdqu xmm0, XMMWORD PTR blake_iv32
    movdqu xmm1, XMMWORD PTR blake_iv32+16
    movdqu XMMWORD PTR [rcx], xmm0
    movdqu XMMWORD PTR [rcx+16], xmm1
    xor  eax, eax
    mov  [rcx+B3_CTR], rax
    mov  [rcx+B3_BL], rax
    mov  [rcx+B3_BLK], rax
    mov  [rcx+B3_SL], rax
    ret
blake_b3_init ENDP

; rcx=ctx, rdx=new chunk cv, r8=total chunks after adding (lazy tree merge)
blake_b3_addcv PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 176
    .allocstack 176
    .endprolog
    mov  rbx, rcx
    mov  rdi, r8
    movdqu xmm0, XMMWORD PTR [rdx]
    movdqu xmm1, XMMWORD PTR [rdx+16]
    movdqu XMMWORD PTR [rsp+80], xmm0
    movdqu XMMWORD PTR [rsp+96], xmm1
lp: test dil, 1
    jnz  push_
    mov  rax, [rbx+B3_SL]
    dec  rax
    mov  [rbx+B3_SL], rax
    shl  rax, 5
    movdqu xmm0, XMMWORD PTR [rbx+B3_STK+rax]
    movdqu xmm1, XMMWORD PTR [rbx+B3_STK+rax+16]
    movdqu XMMWORD PTR [rsp+48], xmm0
    movdqu XMMWORD PTR [rsp+64], xmm1
    lea  rcx, [rsp+112]
    lea  rdx, blake_iv32
    lea  r8, [rsp+48]
    xor  r9d, r9d
    mov  DWORD PTR [rsp+32], 0440h
    call blake_b3_cmp
    movdqu xmm0, XMMWORD PTR [rsp+112]
    movdqu xmm1, XMMWORD PTR [rsp+128]
    movdqu XMMWORD PTR [rsp+80], xmm0
    movdqu XMMWORD PTR [rsp+96], xmm1
    shr  rdi, 1
    jmp  lp
push_:
    mov  rax, [rbx+B3_SL]
    lea  rcx, [rax+1]
    mov  [rbx+B3_SL], rcx
    shl  rax, 5
    movdqu xmm0, XMMWORD PTR [rsp+80]
    movdqu xmm1, XMMWORD PTR [rsp+96]
    movdqu XMMWORD PTR [rbx+B3_STK+rax], xmm0
    movdqu XMMWORD PTR [rbx+B3_STK+rax+16], xmm1
    add  rsp, 176
    pop  rdi
    pop  rsi
    pop  rbx
    ret
blake_b3_addcv ENDP

; compress one in-chunk block (not last) from r8 into chunk cv
B3BLOCK MACRO
    lea  rcx, [rsp+40]
    mov  rdx, rbx
    mov  r9, [rbx+B3_CTR]
    mov  eax, 040h
    cmp  QWORD PTR [rbx+B3_BLK], 0
    jne  @F
    or   eax, 0100h
@@: mov  [rsp+32], eax
    call blake_b3_cmp
    movdqu xmm0, XMMWORD PTR [rsp+40]
    movdqu xmm1, XMMWORD PTR [rsp+56]
    movdqu XMMWORD PTR [rbx], xmm0
    movdqu XMMWORD PTR [rbx+16], xmm1
    inc  QWORD PTR [rbx+B3_BLK]
ENDM

blake_b3_update PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub  rsp, 104
    .allocstack 104
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
main:
    test rdi, rdi
    jz   done
    cmp  QWORD PTR [rbx+B3_BLK], 15
    jne  nf
    cmp  QWORD PTR [rbx+B3_BL], 64
    jne  nf
    lea  rcx, [rsp+40]
    mov  rdx, rbx
    lea  r8, [rbx+B3_BUF]
    mov  r9, [rbx+B3_CTR]
    mov  DWORD PTR [rsp+32], 0240h
    call blake_b3_cmp
    mov  r8, [rbx+B3_CTR]
    inc  r8
    mov  [rbx+B3_CTR], r8
    mov  rcx, rbx
    lea  rdx, [rsp+40]
    call blake_b3_addcv
    movdqu xmm0, XMMWORD PTR blake_iv32
    movdqu xmm1, XMMWORD PTR blake_iv32+16
    movdqu XMMWORD PTR [rbx], xmm0
    movdqu XMMWORD PTR [rbx+16], xmm1
    mov  QWORD PTR [rbx+B3_BL], 0
    mov  QWORD PTR [rbx+B3_BLK], 0
nf: cmp  QWORD PTR [rbx+B3_BLK], 0
    jne  scal
    cmp  QWORD PTR [rbx+B3_BL], 0
    jne  scal
    cmp  rdi, 1024
    jbe  scal
    lea  rax, [rdi-1]
    shr  rax, 10
    test DWORD PTR g_cpu, HF_AVX512
    jz   try8
    cmp  rax, 16
    jb   try8
    mov  rcx, rsi
    lea  rdx, [rbx+B3_SCR]
    mov  r8, [rbx+B3_CTR]
    call blake_b3_x16
    mov  r12d, 16
    test BYTE PTR [rbx+B3_CTR], 15
    jnz  merge
    ; batch is an aligned 16-chunk subtree: reduce 16 -> 8 -> 4 -> 2 -> 1 with 16-lane parent passes
    mov  r13d, 4
red:
    lea  rcx, [rbx+B3_SCR]
    mov  rdx, rcx
    call blake_b3_p16
    dec  r13d
    jnz  red
    mov  r8, [rbx+B3_CTR]
    add  r8, 16
    mov  [rbx+B3_CTR], r8
    shr  r8, 4
    mov  rcx, rbx
    lea  rdx, [rbx+B3_SCR]
    call blake_b3_addcv
    add  rsi, 16384
    sub  rdi, 16384
    jmp  main
try8:
    test DWORD PTR g_cpu, HF_AVX2
    jz   scal
    cmp  rax, 8
    jb   scal
    mov  rcx, rsi
    lea  rdx, [rbx+B3_SCR]
    mov  r8, [rbx+B3_CTR]
    call blake_b3_x8
    mov  r12d, 8
merge:
    xor  r13d, r13d
ml: mov  r8, [rbx+B3_CTR]
    inc  r8
    mov  [rbx+B3_CTR], r8
    mov  rcx, rbx
    mov  rdx, r13
    shl  rdx, 5
    lea  rdx, [rbx+B3_SCR+rdx]
    call blake_b3_addcv
    inc  r13
    cmp  r13, r12
    jb   ml
    shl  r12, 10
    add  rsi, r12
    sub  rdi, r12
    jmp  main
scal:
    mov  rax, [rbx+B3_BLK]
    shl  rax, 6
    add  rax, [rbx+B3_BL]
    mov  r12d, 1024
    sub  r12, rax
    cmp  r12, rdi
    cmova r12, rdi
    sub  rdi, r12
inner:
    test r12, r12
    jz   main
    cmp  QWORD PTR [rbx+B3_BL], 64
    jne  i2
    lea  r8, [rbx+B3_BUF]
    B3BLOCK
    mov  QWORD PTR [rbx+B3_BL], 0
i2: cmp  QWORD PTR [rbx+B3_BL], 0
    jne  i3
    cmp  r12, 64
    jbe  i3
    mov  r8, rsi
    B3BLOCK
    add  rsi, 64
    sub  r12, 64
    jmp  inner
i3: mov  rax, [rbx+B3_BL]
    mov  r8d, 64
    sub  r8, rax
    cmp  r8, r12
    cmova r8, r12
    add  [rbx+B3_BL], r8
    sub  r12, r8
    lea  rcx, [rbx+B3_BUF+rax]
    mov  rdx, rsi
    add  rsi, r8
    call blake_memcpy
    jmp  inner
done:
    add  rsp, 104
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
blake_b3_update ENDP

; rcx=ctx rdx=out r8=outlen (<= 64)
blake_b3_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub  rsp, 216
    .allocstack 216
    .endprolog
    ; arg [rsp+32], node block [rsp+48], node cv [rsp+112], v [rsp+144]
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  rax, [rbx+B3_BL]
    lea  rcx, [rbx+B3_BUF+rax]
    mov  edx, 64
    sub  rdx, rax
    call blake_memzero
    i = 0
    REPT 4
    movdqu xmm0, XMMWORD PTR [rbx+B3_BUF+i*16]
    movdqu XMMWORD PTR [rsp+48+i*16], xmm0
    i = i + 1
    ENDM
    movdqu xmm0, XMMWORD PTR [rbx]
    movdqu xmm1, XMMWORD PTR [rbx+16]
    movdqu XMMWORD PTR [rsp+112], xmm0
    movdqu XMMWORD PTR [rsp+128], xmm1
    mov  r12, [rbx+B3_CTR]
    mov  r13d, 2
    cmp  QWORD PTR [rbx+B3_BLK], 0
    jne  @F
    or   r13d, 1
@@: shl  r13d, 8
    or   r13d, [rbx+B3_BL]
    mov  r14, [rbx+B3_SL]
pl: test r14, r14
    jz   root
    lea  rcx, [rsp+144]
    lea  rdx, [rsp+112]
    lea  r8, [rsp+48]
    mov  r9, r12
    mov  [rsp+32], r13d
    call blake_b3_cmp
    dec  r14
    mov  rax, r14
    shl  rax, 5
    movdqu xmm0, XMMWORD PTR [rbx+B3_STK+rax]
    movdqu xmm1, XMMWORD PTR [rbx+B3_STK+rax+16]
    movdqu xmm2, XMMWORD PTR [rsp+144]
    movdqu xmm3, XMMWORD PTR [rsp+160]
    movdqu XMMWORD PTR [rsp+48], xmm0
    movdqu XMMWORD PTR [rsp+64], xmm1
    movdqu XMMWORD PTR [rsp+80], xmm2
    movdqu XMMWORD PTR [rsp+96], xmm3
    movdqu xmm0, XMMWORD PTR blake_iv32
    movdqu xmm1, XMMWORD PTR blake_iv32+16
    movdqu XMMWORD PTR [rsp+112], xmm0
    movdqu XMMWORD PTR [rsp+128], xmm1
    xor  r12d, r12d
    mov  r13d, 0440h
    jmp  pl
root:
    lea  rcx, [rsp+144]
    lea  rdx, [rsp+112]
    lea  r8, [rsp+48]
    xor  r9d, r9d
    or   r13d, 0800h
    mov  [rsp+32], r13d
    call blake_b3_cmp
    mov  rcx, rsi
    lea  rdx, [rsp+144]
    mov  r8, rdi
    call blake_memcpy
    add  rsp, 216
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
blake_b3_fin ENDP

blake_b3_final PROC
    mov  r8d, 32
    jmp  blake_b3_fin
blake_b3_final ENDP
blake_b3x_final PROC
    mov  r8d, 64
    jmp  blake_b3_fin
blake_b3x_final ENDP

; ================================================================ BLAKE-224/256/384/512
; ctx: h | t (bits) | buflen | buf
; rcx=h rdx=block r8=t
blake_256_comp PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 160
    .allocstack 160
    .endprolog
    mov  rbx, rcx
    i = 0
    REPT 16
    mov  eax, [rdx+i*4]
    bswap eax
    mov  [rsp+32+i*4], eax
    i = i + 1
    ENDM
    movdqu xmm0, XMMWORD PTR [rcx]
    movdqu xmm1, XMMWORD PTR [rcx+16]
    movdqu xmm2, XMMWORD PTR blake_c32
    movdqu xmm3, XMMWORD PTR blake_c32+16
    movdqa XMMWORD PTR [rsp+96], xmm0
    movdqa XMMWORD PTR [rsp+112], xmm1
    movdqa XMMWORD PTR [rsp+128], xmm2
    movdqa XMMWORD PTR [rsp+144], xmm3
    xor  [rsp+144], r8d
    xor  [rsp+148], r8d
    shr  r8, 32
    xor  [rsp+152], r8d
    xor  [rsp+156], r8d
    lea  rcx, [rsp+96]
    lea  rdx, [rsp+32]
    lea  r8, blake_fl256
    call blake_p32
    movdqa xmm0, XMMWORD PTR [rsp+96]
    movdqa xmm1, XMMWORD PTR [rsp+112]
    pxor xmm0, XMMWORD PTR [rsp+128]
    pxor xmm1, XMMWORD PTR [rsp+144]
    movdqu xmm2, XMMWORD PTR [rbx]
    movdqu xmm3, XMMWORD PTR [rbx+16]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu XMMWORD PTR [rbx], xmm0
    movdqu XMMWORD PTR [rbx+16], xmm1
    add  rsp, 160
    pop  rbx
    ret
blake_256_comp ENDP

blake_512_comp PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 288
    .allocstack 288
    .endprolog
    mov  rbx, rcx
    i = 0
    REPT 16
    mov  rax, [rdx+i*8]
    bswap rax
    mov  [rsp+32+i*8], rax
    i = i + 1
    ENDM
    i = 0
    REPT 4
    movdqu xmm0, XMMWORD PTR [rcx+i*16]
    movdqa XMMWORD PTR [rsp+160+i*16], xmm0
    movdqu xmm0, XMMWORD PTR blake_c64+i*16
    movdqa XMMWORD PTR [rsp+224+i*16], xmm0
    i = i + 1
    ENDM
    xor  [rsp+256], r8
    xor  [rsp+264], r8
    lea  rcx, [rsp+160]
    lea  rdx, [rsp+32]
    lea  r8, blake_fl512
    call blake_p64o
    i = 0
    REPT 4
    movdqa xmm0, XMMWORD PTR [rsp+160+i*16]
    pxor xmm0, XMMWORD PTR [rsp+224+i*16]
    movdqu xmm1, XMMWORD PTR [rbx+i*16]
    pxor xmm0, xmm1
    movdqu XMMWORD PTR [rbx+i*16], xmm0
    i = i + 1
    ENDM
    add  rsp, 288
    pop  rbx
    ret
blake_512_comp ENDP

; BGEN: init/update/final generator. ctx h(HB) | T at OT | BL at OBL | buf at OBUF
BGEN MACRO pfx, HB, BLK, COMP, OT, OBL, OBUF, LENOFF, ORPOS
pfx&_update PROC FRAME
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
lp: test rdi, rdi
    jz   done
    mov  rax, [rbx+OBL]
    test rax, rax
    jnz  cpy
direct:
    cmp  rdi, BLK
    jb   cpy
    add  QWORD PTR [rbx+OT], BLK*8
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, [rbx+OT]
    call COMP
    add  rsi, BLK
    sub  rdi, BLK
    jmp  direct
cpy:
    test rdi, rdi
    jz   done
    mov  rax, [rbx+OBL]
    mov  r8d, BLK
    sub  r8, rax
    cmp  r8, rdi
    cmova r8, rdi
    add  [rbx+OBL], r8
    sub  rdi, r8
    lea  rcx, [rbx+OBUF+rax]
    mov  rdx, rsi
    add  rsi, r8
    call blake_memcpy
    cmp  QWORD PTR [rbx+OBL], BLK
    jne  lp
    add  QWORD PTR [rbx+OT], BLK*8
    mov  rcx, rbx
    lea  rdx, [rbx+OBUF]
    mov  r8, [rbx+OT]
    call COMP
    mov  QWORD PTR [rbx+OBL], 0
    jmp  lp
done:
    add  rsp, 32
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pfx&_update ENDP

; rcx=ctx rdx=out r8=or-bit (1 for 256/512, 0 for 224/384) r9=out bytes
pfx&_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  r13, r9
    mov  rax, [rbx+OBL]
    mov  rdi, rax
    shl  rdi, 3
    add  rdi, [rbx+OT]           ; total bits
    mov  BYTE PTR [rbx+OBUF+rax], 80h
    lea  rcx, [rbx+OBUF+rax+1]
    mov  edx, BLK-1
    sub  rdx, rax
    call blake_memzero
    mov  rax, [rbx+OBL]
    cmp  rax, ORPOS
    jbe  one
    mov  rcx, rbx
    lea  rdx, [rbx+OBUF]
    mov  r8, rdi
    call COMP
    lea  rcx, [rbx+OBUF]
    mov  edx, BLK
    call blake_memzero
    xor  r8d, r8d
    jmp  last
one:
    xor  r8d, r8d
    test rax, rax
    cmovnz r8, rdi
last:
    or   [rbx+OBUF+ORPOS], r12b
    mov  rax, rdi
    bswap rax
    mov  [rbx+OBUF+LENOFF], rax
    mov  rcx, rbx
    lea  rdx, [rbx+OBUF]
    call COMP
    xor  ecx, ecx
ol:
    IF HB EQ 32
    mov  eax, [rbx+rcx]
    bswap eax
    mov  [rsp], eax
    ELSE
    mov  rax, [rbx+rcx]
    bswap rax
    mov  [rsp], rax
    ENDIF
    xor  edx, edx
ob: lea  r8, [rcx+rdx]
    cmp  r8, r13
    jae  fin
    mov  al, [rsp+rdx]
    mov  [rsi+r8], al
    inc  edx
    cmp  edx, HB/8
    jb   ob
    add  ecx, HB/8
    jmp  ol
fin:
    add  rsp, 32
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
pfx&_fin ENDP
ENDM

BGEN blake_256, 32, 64,  blake_256_comp, 32, 40, 64,  56,  55
BGEN blake_512, 64, 128, blake_512_comp, 64, 72, 128, 120, 111

BINIT MACRO pname, HB, iv, OT, OBL
pname PROC
    i = 0
    REPT HB/16
    movdqu xmm0, XMMWORD PTR iv+i*16
    movdqu XMMWORD PTR [rcx+i*16], xmm0
    i = i + 1
    ENDM
    mov  QWORD PTR [rcx+OT], 0
    mov  QWORD PTR [rcx+OBL], 0
    ret
pname ENDP
ENDM
BINIT blake_224_init, 32, blake_iv224, 32, 40
BINIT blake_256_init, 32, blake_iv32,  32, 40
BINIT blake_384_init, 64, blake_iv384, 64, 72
BINIT blake_512_init, 64, blake_iv64,  64, 72

BFINROW MACRO pname, base, orb, nb
pname PROC
    mov  r8d, orb
    mov  r9d, nb
    jmp  base
pname ENDP
ENDM
BFINROW blake_224_final, blake_256_fin, 0, 28
BFINROW blake_256_final, blake_256_fin, 1, 32
BFINROW blake_384_final, blake_512_fin, 0, 48
BFINROW blake_512_final, blake_512_fin, 1, 64

; ================================================================ tables
.const
n_b224  BYTE "BLAKE-224",0
n_b256  BYTE "BLAKE-256",0
n_b384  BYTE "BLAKE-384",0
n_b512  BYTE "BLAKE-512",0
n_2b160 BYTE "BLAKE2b-160",0
n_2b256 BYTE "BLAKE2b-256",0
n_2b384 BYTE "BLAKE2b-384",0
n_2b512 BYTE "BLAKE2b-512",0
n_2s128 BYTE "BLAKE2s-128",0
n_2s160 BYTE "BLAKE2s-160",0
n_2s224 BYTE "BLAKE2s-224",0
n_2s256 BYTE "BLAKE2s-256",0
n_2bp   BYTE "BLAKE2bp",0
n_2sp   BYTE "BLAKE2sp",0
n_2xb   BYTE "BLAKE2Xb",0
n_2xs   BYTE "BLAKE2Xs",0
n_b3    BYTE "BLAKE3",0
n_b3x   BYTE "BLAKE3 XOF",0

ALIGN 8
blake_table \
ALGO <OFFSET n_b3,    CAT_CRYPTO, 32, B3_CTX,  AF_REC, OFFSET blake_b3_init,    OFFSET blake_b3_update,  OFFSET blake_b3_final>
ALGO <OFFSET n_b3x,   CAT_CRYPTO, 64, B3_CTX,  0, OFFSET blake_b3_init,    OFFSET blake_b3_update,  OFFSET blake_b3x_final>  ; 512 bits of XOF output
ALGO <OFFSET n_2b512, CAT_CRYPTO, 64, B2B_CTX, 0, OFFSET blake_2b512_init, OFFSET blake_2b_update,  OFFSET blake_2b_final>
ALGO <OFFSET n_2b384, CAT_CRYPTO, 48, B2B_CTX, 0, OFFSET blake_2b384_init, OFFSET blake_2b_update,  OFFSET blake_2b_final>
ALGO <OFFSET n_2b256, CAT_CRYPTO, 32, B2B_CTX, 0, OFFSET blake_2b256_init, OFFSET blake_2b_update,  OFFSET blake_2b_final>
ALGO <OFFSET n_2b160, CAT_CRYPTO, 20, B2B_CTX, 0, OFFSET blake_2b160_init, OFFSET blake_2b_update,  OFFSET blake_2b_final>
ALGO <OFFSET n_2s256, CAT_CRYPTO, 32, B2S_CTX, 0, OFFSET blake_2s256_init, OFFSET blake_2s_update,  OFFSET blake_2s_final>
ALGO <OFFSET n_2s224, CAT_CRYPTO, 28, B2S_CTX, 0, OFFSET blake_2s224_init, OFFSET blake_2s_update,  OFFSET blake_2s_final>
ALGO <OFFSET n_2s160, CAT_CRYPTO, 20, B2S_CTX, 0, OFFSET blake_2s160_init, OFFSET blake_2s_update,  OFFSET blake_2s_final>
ALGO <OFFSET n_2s128, CAT_CRYPTO, 16, B2S_CTX, 0, OFFSET blake_2s128_init, OFFSET blake_2s_update,  OFFSET blake_2s_final>
ALGO <OFFSET n_2bp,   CAT_CRYPTO, 64, PAR_CTX, 0, OFFSET blake_2bp_init,   OFFSET blake_2bp_update, OFFSET blake_2bp_final>
ALGO <OFFSET n_2sp,   CAT_CRYPTO, 32, PAR_CTX, 0, OFFSET blake_2sp_init,   OFFSET blake_2sp_update, OFFSET blake_2sp_final>
ALGO <OFFSET n_2xb,   CAT_CRYPTO, 64, B2B_CTX, 0, OFFSET blake_2xb_init,   OFFSET blake_2b_update,  OFFSET blake_2xb_final>  ; xof_length = 64
ALGO <OFFSET n_2xs,   CAT_CRYPTO, 32, B2S_CTX, 0, OFFSET blake_2xs_init,   OFFSET blake_2s_update,  OFFSET blake_2xs_final>  ; xof_length = 32
ALGO <OFFSET n_b512,  CAT_CRYPTO, 64, 256,     0, OFFSET blake_512_init,   OFFSET blake_512_update, OFFSET blake_512_final>
ALGO <OFFSET n_b384,  CAT_CRYPTO, 48, 256,     0, OFFSET blake_384_init,   OFFSET blake_512_update, OFFSET blake_384_final>
ALGO <OFFSET n_b256,  CAT_CRYPTO, 32, 128,     0, OFFSET blake_256_init,   OFFSET blake_256_update, OFFSET blake_256_final>
ALGO <OFFSET n_b224,  CAT_CRYPTO, 28, 128,     0, OFFSET blake_224_init,   OFFSET blake_256_update, OFFSET blake_224_final>
blake_table_end LABEL BYTE
blake_count DWORD (blake_table_end - blake_table) / SIZEOF ALGO

bm_e    BYTE 0
bm_abc  BYTE "abc",0
bm_a    BYTE "a"
bm_z    BYTE 144 DUP(0)
bp256 LABEL BYTE
    i = 0
    REPT 256
    BYTE i
    i = i + 1
    ENDM
B251 MACRO
    i = 0
    REPT 251
    BYTE i
    i = i + 1
    ENDM
ENDM
bp251 LABEL BYTE                 ; 0,1,..,250 repeating (BLAKE3 test_vectors.json input)
    REPT 408
    B251
    ENDM
INCLUDE blake_vec.inc
END
