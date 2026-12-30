; Argon2 (RFC 9106, version 0x13) with a local BLAKE2b (variable output, H')
; Block compression: AVX2 path (one 16-qword row / column group in ymm0-3) and a scalar baseline.
.const
ALIGN 16
a2_r24  BYTE 3,4,5,6,7,0,1,2, 11,12,13,14,15,8,9,10, 3,4,5,6,7,0,1,2, 11,12,13,14,15,8,9,10
a2_r16  BYTE 2,3,4,5,6,7,0,1, 10,11,12,13,14,15,8,9, 2,3,4,5,6,7,0,1, 10,11,12,13,14,15,8,9
b2_iv   QWORD 06a09e667f3bcc908h,0bb67ae8584caa73bh,03c6ef372fe94f82bh,0a54ff53a5f1d36f1h
        QWORD 0510e527fade682d1h,09b05688c2b3e6c1fh,01f83d9abfb41bd6bh,05be0cd19137e2179h
b2_sigma BYTE 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        BYTE 14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3
        BYTE 11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4
        BYTE 7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8
        BYTE 9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13
        BYTE 2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9
        BYTE 12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11
        BYTE 13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10
        BYTE 6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5
        BYTE 10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0
        BYTE 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        BYTE 14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3
a2_rowo BYTE 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
a2_colo BYTE 0,1,16,17,32,33,48,49,64,65,80,81,96,97,112,113

B2_H   EQU 0
B2_BUF EQU 64
B2_T   EQU 192
B2_BL  EQU 200
B2_OL  EQU 208
B2_SIZE EQU 224

A_P  EQU 0
A_PL EQU 8
A_S  EQU 16
A_SL EQU 24
A_K  EQU 32
A_KL EQU 40
A_X  EQU 48
A_XL EQU 56
A_M  EQU 64
A_T  EQU 72
A_LN EQU 80
A_TY EQU 88
A_TL EQU 96
A_OUT EQU 104
A_SIZE EQU 112

.code
; ---------------------------------------------------------------- BLAKE2b
B2G MACRO a, b, c, d, i
    movzx ecx, BYTE PTR [r10+2*i]
    mov  rcx, [rdx+rcx*8]
    mov  rax, [rsp+32+8*a]
    mov  r8,  [rsp+32+8*b]
    mov  r9,  [rsp+32+8*c]
    mov  r11, [rsp+32+8*d]
    add  rax, r8
    add  rax, rcx
    xor  r11, rax
    ror  r11, 32
    add  r9, r11
    xor  r8, r9
    ror  r8, 24
    movzx ecx, BYTE PTR [r10+2*i+1]
    mov  rcx, [rdx+rcx*8]
    add  rax, r8
    add  rax, rcx
    xor  r11, rax
    ror  r11, 16
    add  r9, r11
    xor  r8, r9
    ror  r8, 63
    mov  [rsp+32+8*a], rax
    mov  [rsp+32+8*b], r8
    mov  [rsp+32+8*c], r9
    mov  [rsp+32+8*d], r11
ENDM

password_b2_comp PROC FRAME             ; rcx = state, edx = last
    SAVE_ALL 0A8h
    mov  rbx, rcx
    mov  r13d, edx
    lea  rsi, b2_iv
    xor  ecx, ecx
@@: mov  rax, [rbx+rcx*8+B2_H]
    mov  [rsp+rcx*8+32], rax
    mov  rax, [rsi+rcx*8]
    mov  [rsp+rcx*8+96], rax
    inc  ecx
    cmp  ecx, 8
    jb   @B
    mov  rax, [rbx+B2_T]
    xor  [rsp+32+8*12], rax
    test r13d, r13d
    jz   @F
    not  QWORD PTR [rsp+32+8*14]
@@: lea  rdx, [rbx+B2_BUF]
    lea  r10, b2_sigma
    mov  r12d, 12
rl: B2G 0,4,8,12,0
    B2G 1,5,9,13,1
    B2G 2,6,10,14,2
    B2G 3,7,11,15,3
    B2G 0,5,10,15,4
    B2G 1,6,11,12,5
    B2G 2,7,8,13,6
    B2G 3,4,9,14,7
    add  r10, 16
    dec  r12d
    jnz  rl
    xor  ecx, ecx
@@: mov  rax, [rsp+rcx*8+32]
    xor  rax, [rsp+rcx*8+96]
    xor  [rbx+rcx*8+B2_H], rax
    inc  ecx
    cmp  ecx, 8
    jb   @B
    RESTORE_ALL 0A8h
    ret
password_b2_comp ENDP

password_b2_init PROC                   ; rcx = state, edx = outlen (leaf)
    lea  r8, b2_iv
    xor  eax, eax
@@: mov  r9, [r8+rax*8]
    mov  [rcx+rax*8+B2_H], r9
    inc  eax
    cmp  eax, 8
    jb   @B
    mov  eax, edx
    or   eax, 01010000h
    xor  [rcx+B2_H], rax
    xor  eax, eax
    mov  [rcx+B2_T], rax
    mov  [rcx+B2_BL], rax
    mov  [rcx+B2_OL], rdx
    mov  DWORD PTR [rcx+B2_OL+4], 0
    ret
password_b2_init ENDP

password_b2_upd PROC FRAME              ; rcx = state, rdx = p, r8 = n
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
lp: test r12, r12
    jz   done
    cmp  QWORD PTR [rbx+B2_BL], 128
    jb   @F
    add  QWORD PTR [rbx+B2_T], 128
    mov  rcx, rbx
    xor  edx, edx
    call password_b2_comp
    mov  QWORD PTR [rbx+B2_BL], 0
@@: mov  rcx, 128
    sub  rcx, [rbx+B2_BL]
    cmp  rcx, r12
    cmova rcx, r12
    sub  r12, rcx
    lea  rdi, [rbx+B2_BUF]
    add  rdi, [rbx+B2_BL]
    add  [rbx+B2_BL], rcx
    rep  movsb
    jmp  lp
done:
    RESTORE_ALL 28h
    ret
password_b2_upd ENDP

password_b2_fin PROC FRAME              ; rcx = state, rdx = out
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rax, [rbx+B2_BL]
    add  [rbx+B2_T], rax
@@: cmp  rax, 128
    jae  @F
    mov  BYTE PTR [rbx+rax+B2_BUF], 0
    inc  rax
    jmp  @B
@@: mov  rcx, rbx
    mov  edx, 1
    call password_b2_comp
    mov  rdi, rsi
    lea  rsi, [rbx+B2_H]
    mov  rcx, [rbx+B2_OL]
    rep  movsb
    RESTORE_ALL 28h
    ret
password_b2_fin ENDP

; H'(T): rcx = out, edx = T, r8 = in, r9 = inlen
password_a2_hprime PROC FRAME
    SAVE_ALL 158h                       ; st @32, V @256, LE @320
    mov  rdi, rcx
    mov  esi, edx
    mov  r12, r8
    mov  r13, r9
    mov  [rsp+320], esi
    mov  edx, esi
    cmp  esi, 64
    jbe  @F
    mov  edx, 64
@@: lea  rcx, [rsp+32]
    call password_b2_init
    lea  rcx, [rsp+32]
    lea  rdx, [rsp+320]
    mov  r8d, 4
    call password_b2_upd
    lea  rcx, [rsp+32]
    mov  rdx, r12
    mov  r8, r13
    call password_b2_upd
    cmp  esi, 64
    ja   long_
    lea  rcx, [rsp+32]
    mov  rdx, rdi
    call password_b2_fin
    jmp  fin
long_:
    lea  rcx, [rsp+32]
    lea  rdx, [rsp+256]
    call password_b2_fin
lp: movdqu xmm0, [rsp+256]
    movdqu xmm1, [rsp+272]
    movdqu [rdi], xmm0
    movdqu [rdi+16], xmm1
    add  rdi, 32
    sub  esi, 32
    cmp  esi, 64
    jbe  last
    lea  rcx, [rsp+32]
    mov  edx, 64
    call password_b2_init
    lea  rcx, [rsp+32]
    lea  rdx, [rsp+256]
    mov  r8d, 64
    call password_b2_upd
    lea  rcx, [rsp+32]
    lea  rdx, [rsp+256]
    call password_b2_fin
    jmp  lp
last:
    lea  rcx, [rsp+32]
    mov  edx, esi
    call password_b2_init
    lea  rcx, [rsp+32]
    lea  rdx, [rsp+256]
    mov  r8d, 64
    call password_b2_upd
    lea  rcx, [rsp+32]
    mov  rdx, rdi
    call password_b2_fin
fin:
    RESTORE_ALL 158h
    ret
password_a2_hprime ENDP

; ---------------------------------------------------------------- block compression
; fill_block: rcx = prev, rdx = ref, r8 = next, r9d = xor flag, r10 = 1 KiB temp
BLAGB MACRO
    vpmuludq ymm4, ymm0, ymm1
    vpaddq ymm0, ymm0, ymm1
    vpaddq ymm4, ymm4, ymm4
    vpaddq ymm0, ymm0, ymm4
    vpxor  ymm3, ymm3, ymm0
    vpshufd ymm3, ymm3, 0B1h
    vpmuludq ymm4, ymm2, ymm3
    vpaddq ymm2, ymm2, ymm3
    vpaddq ymm4, ymm4, ymm4
    vpaddq ymm2, ymm2, ymm4
    vpxor  ymm1, ymm1, ymm2
    vpshufb ymm1, ymm1, YMMWORD PTR a2_r24
    vpmuludq ymm4, ymm0, ymm1
    vpaddq ymm0, ymm0, ymm1
    vpaddq ymm4, ymm4, ymm4
    vpaddq ymm0, ymm0, ymm4
    vpxor  ymm3, ymm3, ymm0
    vpshufb ymm3, ymm3, YMMWORD PTR a2_r16
    vpmuludq ymm4, ymm2, ymm3
    vpaddq ymm2, ymm2, ymm3
    vpaddq ymm4, ymm4, ymm4
    vpaddq ymm2, ymm2, ymm4
    vpxor  ymm1, ymm1, ymm2
    vpaddq ymm4, ymm1, ymm1
    vpsrlq ymm1, ymm1, 63
    vpor   ymm1, ymm1, ymm4
ENDM
BLAROUND MACRO
    BLAGB
    vpermq ymm1, ymm1, 39h
    vpermq ymm2, ymm2, 4Eh
    vpermq ymm3, ymm3, 93h
    BLAGB
    vpermq ymm1, ymm1, 93h
    vpermq ymm2, ymm2, 4Eh
    vpermq ymm3, ymm3, 39h
ENDM

password_a2_fb_avx2 PROC
    xor  eax, eax
z:  vmovdqu ymm0, YMMWORD PTR [rdx+rax]
    vpxor  ymm0, ymm0, YMMWORD PTR [rcx+rax]
    vmovdqu YMMWORD PTR [r10+rax], ymm0
    test r9d, r9d
    jz   @F
    vpxor  ymm0, ymm0, YMMWORD PTR [r8+rax]
@@: vmovdqu YMMWORD PTR [r8+rax], ymm0
    add  eax, 32
    cmp  eax, 1024
    jb   z
    mov  rax, r10
    mov  ecx, 8
rw: vmovdqu ymm0, YMMWORD PTR [rax]
    vmovdqu ymm1, YMMWORD PTR [rax+32]
    vmovdqu ymm2, YMMWORD PTR [rax+64]
    vmovdqu ymm3, YMMWORD PTR [rax+96]
    BLAROUND
    vmovdqu YMMWORD PTR [rax], ymm0
    vmovdqu YMMWORD PTR [rax+32], ymm1
    vmovdqu YMMWORD PTR [rax+64], ymm2
    vmovdqu YMMWORD PTR [rax+96], ymm3
    add  rax, 128
    dec  ecx
    jnz  rw
    mov  rax, r10
    mov  ecx, 8
co: vmovdqu xmm0, XMMWORD PTR [rax]
    vinserti128 ymm0, ymm0, XMMWORD PTR [rax+128], 1
    vmovdqu xmm1, XMMWORD PTR [rax+256]
    vinserti128 ymm1, ymm1, XMMWORD PTR [rax+384], 1
    vmovdqu xmm2, XMMWORD PTR [rax+512]
    vinserti128 ymm2, ymm2, XMMWORD PTR [rax+640], 1
    vmovdqu xmm3, XMMWORD PTR [rax+768]
    vinserti128 ymm3, ymm3, XMMWORD PTR [rax+896], 1
    BLAROUND
    vmovdqu XMMWORD PTR [rax], xmm0
    vextracti128 XMMWORD PTR [rax+128], ymm0, 1
    vmovdqu XMMWORD PTR [rax+256], xmm1
    vextracti128 XMMWORD PTR [rax+384], ymm1, 1
    vmovdqu XMMWORD PTR [rax+512], xmm2
    vextracti128 XMMWORD PTR [rax+640], ymm2, 1
    vmovdqu XMMWORD PTR [rax+768], xmm3
    vextracti128 XMMWORD PTR [rax+896], ymm3, 1
    add  rax, 16
    dec  ecx
    jnz  co
    xor  eax, eax
@@: vmovdqu ymm0, YMMWORD PTR [r8+rax]
    vpxor  ymm0, ymm0, YMMWORD PTR [r10+rax]
    vmovdqu YMMWORD PTR [r8+rax], ymm0
    add  eax, 32
    cmp  eax, 1024
    jb   @B
    vzeroupper
    ret
password_a2_fb_avx2 ENDP

BMIX MACRO x, y, x32, y32
    mov  r9d, x32
    mov  r10d, y32
    imul r9, r10
    add  x, y
    lea  x, [x+r9*2]
ENDM
GBS MACRO a, b, c, d
    mov  rax, [rsp+32+8*a]
    mov  rcx, [rsp+32+8*b]
    mov  rdx, [rsp+32+8*c]
    mov  r8,  [rsp+32+8*d]
    BMIX rax, rcx, eax, ecx
    xor  r8, rax
    ror  r8, 32
    BMIX rdx, r8, edx, r8d
    xor  rcx, rdx
    ror  rcx, 24
    BMIX rax, rcx, eax, ecx
    xor  r8, rax
    ror  r8, 16
    BMIX rdx, r8, edx, r8d
    xor  rcx, rdx
    ror  rcx, 63
    mov  [rsp+32+8*a], rax
    mov  [rsp+32+8*b], rcx
    mov  [rsp+32+8*c], rdx
    mov  [rsp+32+8*d], r8
ENDM
; gather 16 qwords R[r15 + tbl[j]] (tbl = rbp), permute, scatter
A2PS MACRO
    LOCAL g, s
    xor  ecx, ecx
g:  movzx eax, BYTE PTR [rbp+rcx]
    add  eax, r15d
    mov  rax, [r12+rax*8]
    mov  [rsp+rcx*8+32], rax
    inc  ecx
    cmp  ecx, 16
    jb   g
    GBS 0,4,8,12
    GBS 1,5,9,13
    GBS 2,6,10,14
    GBS 3,7,11,15
    GBS 0,5,10,15
    GBS 1,6,11,12
    GBS 2,7,8,13
    GBS 3,4,9,14
    xor  ecx, ecx
s:  movzx eax, BYTE PTR [rbp+rcx]
    add  eax, r15d
    mov  rdx, [rsp+rcx*8+32]
    mov  [r12+rax*8], rdx
    inc  ecx
    cmp  ecx, 16
    jb   s
ENDM

password_a2_fb_sc PROC FRAME
    SAVE_ALL 0A8h
    mov  rsi, rcx
    mov  rdi, rdx
    mov  rbx, r8
    mov  r12, r10
    mov  r13d, r9d
    xor  eax, eax
z:  mov  rcx, [rdi+rax*8]
    xor  rcx, [rsi+rax*8]
    mov  [r12+rax*8], rcx
    test r13d, r13d
    jz   @F
    xor  rcx, [rbx+rax*8]
@@: mov  [rbx+rax*8], rcx
    inc  eax
    cmp  eax, 128
    jb   z
    lea  rbp, a2_rowo
    xor  r14d, r14d
rw: mov  r15d, r14d
    shl  r15d, 4
    A2PS
    inc  r14d
    cmp  r14d, 8
    jb   rw
    lea  rbp, a2_colo
    xor  r14d, r14d
cw: lea  r15d, [r14+r14]
    A2PS
    inc  r14d
    cmp  r14d, 8
    jb   cw
    xor  eax, eax
@@: mov  rcx, [r12+rax*8]
    xor  [rbx+rax*8], rcx
    inc  eax
    cmp  eax, 128
    jb   @B
    RESTORE_ALL 0A8h
    ret
password_a2_fb_sc ENDP

; ---------------------------------------------------------------- driver
L_H0    EQU 32
L_B2    EQU 112
L_Q     EQU 336
L_SEG   EQU 344
L_MP    EQU 352
L_PASS  EQU 360
L_SLICE EQU 368
L_LANE  EQU 376
L_LE    EQU 384
L_DI    EQU 392
L_FB    EQU 400

A2U32 MACRO v
    mov  eax, v
    mov  [rsp+L_LE], eax
    lea  rcx, [rsp+L_B2]
    lea  rdx, [rsp+L_LE]
    mov  r8d, 4
    call password_b2_upd
ENDM
A2STR MACRO p, n
    A2U32 DWORD PTR [rbx+n]
    lea  rcx, [rsp+L_B2]
    mov  rdx, [rbx+p]
    mov  r8, [rbx+n]
    call password_b2_upd
ENDM
A2NEXT MACRO
    inc  QWORD PTR [r13+2048+48]
    lea  rcx, [r13+1024]
    lea  rdx, [r13+2048]
    lea  r8, [r13+3072]
    xor  r9d, r9d
    mov  r10, r13
    call QWORD PTR [rsp+L_FB]
    lea  rcx, [r13+1024]
    lea  rdx, [r13+3072]
    lea  r8, [r13+3072]
    xor  r9d, r9d
    mov  r10, r13
    call QWORD PTR [rsp+L_FB]
ENDM

password_argon2 PROC FRAME              ; rcx = A params
    SAVE_ALL 1D8h
    mov  rbx, rcx
    mov  rcx, [rbx+A_OUT]
    mov  rdx, [rbx+A_TL]
    call password_zero
    lea  rcx, [rsp+L_B2]
    mov  edx, 64
    call password_b2_init
    A2U32 DWORD PTR [rbx+A_LN]
    A2U32 DWORD PTR [rbx+A_TL]
    A2U32 DWORD PTR [rbx+A_M]
    A2U32 DWORD PTR [rbx+A_T]
    A2U32 13h
    A2U32 DWORD PTR [rbx+A_TY]
    A2STR A_P, A_PL
    A2STR A_S, A_SL
    A2STR A_K, A_KL
    A2STR A_X, A_XL
    lea  rcx, [rsp+L_B2]
    lea  rdx, [rsp+L_H0]
    call password_b2_fin
    ; geometry
    mov  rcx, [rbx+A_LN]
    shl  rcx, 2
    mov  rax, [rbx+A_M]
    xor  edx, edx
    div  rcx
    mul  rcx
    mov  [rsp+L_MP], rax
    xor  edx, edx
    div  QWORD PTR [rbx+A_LN]
    mov  [rsp+L_Q], rax
    shr  rax, 2
    mov  [rsp+L_SEG], rax
    mov  rdx, [rsp+L_MP]
    shl  rdx, 10
    add  rdx, 4096
    xor  ecx, ecx
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fin
    mov  r12, rax
    mov  r13, [rsp+L_MP]
    shl  r13, 10
    add  r13, r12
    lea  rax, password_a2_fb_sc
    lea  rcx, password_a2_fb_avx2
    test g_cpu, HF_AVX2
    cmovnz rax, rcx
    mov  [rsp+L_FB], rax
    ; B[l][0], B[l][1]
    xor  esi, esi
fb0:
    mov  DWORD PTR [rsp+L_H0+64], 0
    mov  [rsp+L_H0+68], esi
    mov  rax, rsi
    mul  QWORD PTR [rsp+L_Q]
    shl  rax, 10
    lea  rdi, [r12+rax]
    mov  rcx, rdi
    mov  edx, 1024
    lea  r8, [rsp+L_H0]
    mov  r9d, 72
    call password_a2_hprime
    mov  DWORD PTR [rsp+L_H0+64], 1
    lea  rcx, [rdi+1024]
    mov  edx, 1024
    lea  r8, [rsp+L_H0]
    mov  r9d, 72
    call password_a2_hprime
    inc  esi
    cmp  rsi, [rbx+A_LN]
    jb   fb0
    mov  QWORD PTR [rsp+L_PASS], 0
pass_l:
    mov  QWORD PTR [rsp+L_SLICE], 0
slice_l:
    mov  QWORD PTR [rsp+L_LANE], 0
lane_l:
    xor  eax, eax
    cmp  QWORD PTR [rbx+A_TY], 1
    je   di1
    cmp  QWORD PTR [rbx+A_TY], 2
    jne  di0
    cmp  QWORD PTR [rsp+L_PASS], 0
    jne  di0
    cmp  QWORD PTR [rsp+L_SLICE], 2
    jae  di0
di1:mov  eax, 1
di0:mov  [rsp+L_DI], rax
    test eax, eax
    jz   noin
    mov  rax, [rsp+L_PASS]
    mov  [r13+2048], rax
    mov  rax, [rsp+L_LANE]
    mov  [r13+2048+8], rax
    mov  rax, [rsp+L_SLICE]
    mov  [r13+2048+16], rax
    mov  rax, [rsp+L_MP]
    mov  [r13+2048+24], rax
    mov  rax, [rbx+A_T]
    mov  [r13+2048+32], rax
    mov  rax, [rbx+A_TY]
    mov  [r13+2048+40], rax
    mov  QWORD PTR [r13+2048+48], 0
noin:
    xor  r14d, r14d
    cmp  QWORD PTR [rsp+L_PASS], 0
    jne  st0
    cmp  QWORD PTR [rsp+L_SLICE], 0
    jne  st0
    mov  r14d, 2
    cmp  QWORD PTR [rsp+L_DI], 0
    je   st0
    A2NEXT
st0:
    mov  rax, [rsp+L_LANE]
    mul  QWORD PTR [rsp+L_Q]
    mov  r15, rax
    mov  rax, [rsp+L_SLICE]
    mul  QWORD PTR [rsp+L_SEG]
    add  r15, rax
    add  r15, r14
    mov  rax, r15
    xor  edx, edx
    div  QWORD PTR [rsp+L_Q]
    lea  rbp, [r15-1]
    test rdx, rdx
    jnz  iloop
    mov  rbp, r15
    add  rbp, [rsp+L_Q]
    dec  rbp
iloop:
    cmp  r14, [rsp+L_SEG]
    jae  idone
    mov  rax, r15
    xor  edx, edx
    div  QWORD PTR [rsp+L_Q]
    cmp  rdx, 1
    jne  @F
    lea  rbp, [r15-1]
@@: cmp  QWORD PTR [rsp+L_DI], 0
    je   ddp
    test r14d, 127
    jnz  @F
    A2NEXT
@@: mov  eax, r14d
    and  eax, 127
    mov  rsi, [r13+rax*8+3072]
    jmp  gotr
ddp:mov  rax, rbp
    shl  rax, 10
    mov  rsi, [r12+rax]
gotr:
    mov  rax, rsi
    shr  rax, 32
    xor  edx, edx
    div  QWORD PTR [rbx+A_LN]
    mov  rdi, rdx
    cmp  QWORD PTR [rsp+L_PASS], 0
    jne  @F
    cmp  QWORD PTR [rsp+L_SLICE], 0
    jne  @F
    mov  rdi, [rsp+L_LANE]
@@: cmp  QWORD PTR [rsp+L_PASS], 0
    jne  pn
    cmp  QWORD PTR [rsp+L_SLICE], 0
    jne  p0s
    lea  rax, [r14-1]
    jmp  areadone
p0s:mov  rax, [rsp+L_SLICE]
    mul  QWORD PTR [rsp+L_SEG]
    cmp  rdi, [rsp+L_LANE]
    jne  p0o
    lea  rax, [rax+r14-1]
    jmp  areadone
p0o:test r14, r14
    jnz  areadone
    dec  rax
    jmp  areadone
pn: mov  rax, [rsp+L_Q]
    sub  rax, [rsp+L_SEG]
    cmp  rdi, [rsp+L_LANE]
    jne  pno
    lea  rax, [rax+r14-1]
    jmp  areadone
pno:test r14, r14
    jnz  areadone
    dec  rax
areadone:
    mov  ecx, esi
    imul rcx, rcx
    shr  rcx, 32
    imul rcx, rax
    shr  rcx, 32
    dec  rax
    sub  rax, rcx                       ; relative position
    xor  ecx, ecx
    cmp  QWORD PTR [rsp+L_PASS], 0
    je   @F
    cmp  QWORD PTR [rsp+L_SLICE], 3
    je   @F
    mov  rcx, [rsp+L_SLICE]
    inc  rcx
    imul rcx, [rsp+L_SEG]
@@: add  rax, rcx
    xor  edx, edx
    div  QWORD PTR [rsp+L_Q]
    mov  rax, rdi
    imul rax, [rsp+L_Q]
    add  rax, rdx
    shl  rax, 10
    lea  rdx, [r12+rax]                 ; ref
    mov  rcx, rbp
    shl  rcx, 10
    add  rcx, r12                       ; prev
    mov  r8, r15
    shl  r8, 10
    add  r8, r12                        ; next
    xor  r9d, r9d
    cmp  QWORD PTR [rsp+L_PASS], 0
    setne r9b
    mov  r10, r13
    call QWORD PTR [rsp+L_FB]
    inc  r14
    inc  r15
    inc  rbp
    jmp  iloop
idone:
    mov  rax, [rsp+L_LANE]
    inc  rax
    mov  [rsp+L_LANE], rax
    cmp  rax, [rbx+A_LN]
    jb   lane_l
    mov  rax, [rsp+L_SLICE]
    inc  rax
    mov  [rsp+L_SLICE], rax
    cmp  rax, 4
    jb   slice_l
    mov  rax, [rsp+L_PASS]
    inc  rax
    mov  [rsp+L_PASS], rax
    cmp  rax, [rbx+A_T]
    jb   pass_l
    ; C = XOR of the last column
    mov  rsi, [rsp+L_Q]
    dec  rsi
    shl  rsi, 10
    add  rsi, r12
    xor  eax, eax
@@: movdqu xmm0, [rsi+rax]
    movdqu [r13+rax], xmm0
    add  eax, 16
    cmp  eax, 1024
    jb   @B
    mov  rdi, [rbx+A_LN]
    mov  rcx, [rsp+L_Q]
    shl  rcx, 10
xl: dec  rdi
    jz   xd
    add  rsi, rcx
    xor  eax, eax
@@: movdqu xmm0, [rsi+rax]
    movdqu xmm1, [r13+rax]
    pxor xmm0, xmm1
    movdqu [r13+rax], xmm0
    add  eax, 16
    cmp  eax, 1024
    jb   @B
    jmp  xl
xd: mov  rcx, [rbx+A_OUT]
    mov  edx, [rbx+A_TL]
    mov  r8, r13
    mov  r9d, 1024
    call password_a2_hprime
    mov  rcx, r12
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
fin:
    RESTORE_ALL 1D8h
    ret
password_argon2 ENDP

password_a2_fin PROC FRAME              ; rcx = ctx, rdx = out, r8 = type
    SAVE_ALL 98h
    mov  rbx, rcx
    mov  rax, [rbx]
    mov  [rsp+32+A_P], rax
    mov  rax, [rbx+8]
    mov  [rsp+32+A_PL], rax
    lea  rax, s_hf64
    mov  [rsp+32+A_S], rax
    mov  QWORD PTR [rsp+32+A_SL], 11
    xor  eax, eax
    mov  [rsp+32+A_K], rax
    mov  [rsp+32+A_KL], rax
    mov  [rsp+32+A_X], rax
    mov  [rsp+32+A_XL], rax
    mov  QWORD PTR [rsp+32+A_M], 65536
    mov  QWORD PTR [rsp+32+A_T], 3
    mov  QWORD PTR [rsp+32+A_LN], 4
    mov  [rsp+32+A_TY], r8
    mov  QWORD PTR [rsp+32+A_TL], 32
    mov  [rsp+32+A_OUT], rdx
    lea  rcx, [rsp+32]
    call password_argon2
    mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 98h
    ret
password_a2_fin ENDP
A2T MACRO nm, ty
nm PROC
    mov  r8d, ty
    jmp  password_a2_fin
nm ENDP
ENDM
A2T password_a2d_fin, 0
A2T password_a2i_fin, 1
A2T password_a2id_fin, 2
