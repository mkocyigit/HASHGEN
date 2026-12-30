; scrypt (RFC 7914) - Salsa20/8 BlockMix in SSE2, words kept in the diagonal order X[i] = B[5i mod 16]
SC_P   EQU 0
SC_PL  EQU 8
SC_S   EQU 16
SC_SL  EQU 24
SC_N   EQU 32
SC_R   EQU 40
SC_PP  EQU 48
SC_OUT EQU 56
SC_DK  EQU 64
SC_HM  EQU 72               ; HM work area (HM_SIZE)
SC_SIZE EQU 80

.code
SROT MACRO dst, t, r
    movdqa xmm5, t
    pslld t, r
    psrld xmm5, 32-r
    pxor dst, t
    pxor dst, xmm5
ENDM

; rcx = src (2r blocks), rdx = dst, r8 = r   (leaf, saves xmm6-9)
password_sc_bmix PROC FRAME
    sub  rsp, 72
    .allocstack 72
    movdqa [rsp], xmm6
    .savexmm128 xmm6, 0
    movdqa [rsp+16], xmm7
    .savexmm128 xmm7, 16
    movdqa [rsp+32], xmm8
    .savexmm128 xmm8, 32
    movdqa [rsp+48], xmm9
    .savexmm128 xmm9, 48
    .endprolog
    lea  r11, [r8+r8]
    mov  rax, r11
    dec  rax
    shl  rax, 6
    movdqu xmm0, [rcx+rax]
    movdqu xmm1, [rcx+rax+16]
    movdqu xmm2, [rcx+rax+32]
    movdqu xmm3, [rcx+rax+48]
    xor  r10d, r10d
lp: mov  rax, r10
    shl  rax, 6
    movdqu xmm4, [rcx+rax]
    pxor xmm0, xmm4
    movdqu xmm4, [rcx+rax+16]
    pxor xmm1, xmm4
    movdqu xmm4, [rcx+rax+32]
    pxor xmm2, xmm4
    movdqu xmm4, [rcx+rax+48]
    pxor xmm3, xmm4
    movdqa xmm6, xmm0
    movdqa xmm7, xmm1
    movdqa xmm8, xmm2
    movdqa xmm9, xmm3
    mov  r9d, 4
rnd:
    movdqa xmm4, xmm0
    paddd xmm4, xmm3
    SROT xmm1, xmm4, 7
    movdqa xmm4, xmm1
    paddd xmm4, xmm0
    SROT xmm2, xmm4, 9
    movdqa xmm4, xmm2
    paddd xmm4, xmm1
    SROT xmm3, xmm4, 13
    movdqa xmm4, xmm3
    paddd xmm4, xmm2
    SROT xmm0, xmm4, 18
    pshufd xmm1, xmm1, 93h
    pshufd xmm2, xmm2, 4Eh
    pshufd xmm3, xmm3, 39h
    movdqa xmm4, xmm0
    paddd xmm4, xmm1
    SROT xmm3, xmm4, 7
    movdqa xmm4, xmm3
    paddd xmm4, xmm0
    SROT xmm2, xmm4, 9
    movdqa xmm4, xmm2
    paddd xmm4, xmm3
    SROT xmm1, xmm4, 13
    movdqa xmm4, xmm1
    paddd xmm4, xmm2
    SROT xmm0, xmm4, 18
    pshufd xmm1, xmm1, 39h
    pshufd xmm2, xmm2, 4Eh
    pshufd xmm3, xmm3, 93h
    dec  r9d
    jnz  rnd
    paddd xmm0, xmm6
    paddd xmm1, xmm7
    paddd xmm2, xmm8
    paddd xmm3, xmm9
    mov  rax, r10
    shr  rax, 1
    test r10d, 1
    jz   @F
    add  rax, r8
@@: shl  rax, 6
    movdqu [rdx+rax], xmm0
    movdqu [rdx+rax+16], xmm1
    movdqu [rdx+rax+32], xmm2
    movdqu [rdx+rax+48], xmm3
    inc  r10
    cmp  r10, r11
    jb   lp
    movdqa xmm6, [rsp]
    movdqa xmm7, [rsp+16]
    movdqa xmm8, [rsp+32]
    movdqa xmm9, [rsp+48]
    add  rsp, 72
    ret
password_sc_bmix ENDP

; rcx = dst, rdx = src, r8 = number of 64-byte blocks, r9d = 0 permute / 1 unpermute  (leaf)
password_sc_perm PROC
@@: xor  eax, eax
w:  imul r10d, eax, 5
    and  r10d, 15
    test r9d, r9d
    jnz  un
    mov  r11d, [rdx+r10*4]
    mov  [rcx+rax*4], r11d
    jmp  nx
un: mov  r11d, [rdx+rax*4]
    mov  [rcx+r10*4], r11d
nx: inc  eax
    cmp  eax, 16
    jb   w
    add  rcx, 64
    add  rdx, 64
    dec  r8
    jnz  @B
    ret
password_sc_perm ENDP

; rcx = SC params
password_scrypt PROC FRAME
    SAVE_ALL 48h
    mov  rbx, rcx
    mov  r12, [rbx+SC_R]
    shl  r12, 7                         ; 128 r
    mov  rcx, [rbx+SC_OUT]
    mov  rdx, [rbx+SC_DK]
    call password_zero
    mov  rax, [rbx+SC_PP]
    mul  r12
    mov  r15, rax                       ; p * 128 r
    mov  rax, [rbx+SC_N]
    mul  r12
    lea  rdx, [rax+r15]
    lea  rdx, [rdx+r12*2+64]
    xor  ecx, ecx
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fin
    mov  rsi, rax                       ; B
    lea  rdi, [rax+r15]                 ; V
    mov  rax, [rbx+SC_N]
    mul  r12
    lea  r13, [rdi+rax]                 ; X
    lea  r14, [r13+r12]                 ; Y
    mov  rcx, [rbx+SC_HM]
    lea  rdx, HD_S256
    mov  r8, [rbx+SC_P]
    mov  r9, [rbx+SC_PL]
    call password_hm_setup
    test eax, eax
    jz   fr
    mov  rcx, [rbx+SC_HM]
    mov  rdx, [rbx+SC_S]
    mov  r8, [rbx+SC_SL]
    mov  r9d, 1
    mov  [rsp+32], rsi
    mov  [rsp+40], r15
    call password_pbkdf2
    xor  ebp, ebp                       ; block offset
blk:
    cmp  rbp, r15
    jae  blkd
    mov  rcx, r13
    lea  rdx, [rsi+rbp]
    mov  r8, r12
    shr  r8, 6
    xor  r9d, r9d
    call password_sc_perm
    ; V_i = X ; X = BlockMix(V_i)
    mov  rax, [rbx+SC_N]
    mov  [rsp+32], rax
    mov  rax, rdi
    mov  [rsp+40], rax
f1: mov  rax, [rsp+40]
    xor  ecx, ecx
@@: movdqu xmm0, [r13+rcx]
    movdqu [rax+rcx], xmm0
    add  rcx, 16
    cmp  rcx, r12
    jb   @B
    mov  rcx, [rsp+40]
    mov  rdx, r13
    mov  r8, [rbx+SC_R]
    call password_sc_bmix
    add  [rsp+40], r12
    dec  QWORD PTR [rsp+32]
    jnz  f1
    ; second loop
    mov  rax, [rbx+SC_N]
    mov  [rsp+32], rax
f2: mov  eax, [r13+r12-64]
    mov  rcx, [rbx+SC_N]
    dec  rcx
    and  rax, rcx
    mul  r12
    add  rax, rdi                       ; V_j
    xor  ecx, ecx
@@: movdqu xmm0, [r13+rcx]
    movdqu xmm1, [rax+rcx]
    pxor xmm0, xmm1
    movdqu [r14+rcx], xmm0
    add  rcx, 16
    cmp  rcx, r12
    jb   @B
    mov  rcx, r14
    mov  rdx, r13
    mov  r8, [rbx+SC_R]
    call password_sc_bmix
    dec  QWORD PTR [rsp+32]
    jnz  f2
    lea  rcx, [rsi+rbp]
    mov  rdx, r13
    mov  r8, r12
    shr  r8, 6
    mov  r9d, 1
    call password_sc_perm
    add  rbp, r12
    jmp  blk
blkd:
    mov  rcx, [rbx+SC_HM]
    mov  rdx, rsi
    mov  r8, r15
    mov  r9d, 1
    mov  rax, [rbx+SC_OUT]
    mov  [rsp+32], rax
    mov  rax, [rbx+SC_DK]
    mov  [rsp+40], rax
    call password_pbkdf2
fr: mov  rcx, rsi
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
fin:
    RESTORE_ALL 48h
    ret
password_scrypt ENDP

password_scrypt_fin PROC FRAME
    SAVE_ALL 78h                        ; SC params @32
    mov  rbx, rcx
    mov  rax, [rbx]
    mov  [rsp+32+SC_P], rax
    mov  rax, [rbx+8]
    mov  [rsp+32+SC_PL], rax
    lea  rax, s_hf64
    mov  [rsp+32+SC_S], rax
    mov  QWORD PTR [rsp+32+SC_SL], 11
    mov  QWORD PTR [rsp+32+SC_N], 16384
    mov  QWORD PTR [rsp+32+SC_R], 8
    mov  QWORD PTR [rsp+32+SC_PP], 1
    mov  [rsp+32+SC_OUT], rdx
    mov  QWORD PTR [rsp+32+SC_DK], 32
    lea  rax, [rbx+C_HM]
    mov  [rsp+32+SC_HM], rax
    lea  rcx, [rsp+32]
    call password_scrypt
    mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 78h
    ret
password_scrypt_fin ENDP
