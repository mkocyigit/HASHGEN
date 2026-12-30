; HASHGEN-MASM family "fast" - xxHash32, xxHash64, XXH3-64, XXH3-128 (xxHash v0.8, seed 0, default secret)
; All four are true streaming.

XP32_1 EQU 9E3779B1h
XP32_2 EQU 85EBCA77h
XP32_3 EQU 0C2B2AE3Dh
XP32_4 EQU 27D4EB2Fh
XP32_5 EQU 165667B1h
XP64_1 EQU 9E3779B185EBCA87h
XP64_2 EQU 0C2B2AE3D27D4EB4Fh
XP64_3 EQU 165667B19E3779F9h
XP64_4 EQU 85EBCA77C2B2AE63h
XP64_5 EQU 27D4EB2F165667C5h
XMX2   EQU 9FB21C651E98DF25h
XS32_1 EQU XP32_1 - 100000000h
XS32_2 EQU XP32_2 - 100000000h
XS32_3 EQU XP32_3 - 100000000h

.const
ALIGN 16
fast_x3_secret LABEL BYTE
BYTE 0b8h,0feh,06ch,039h,023h,0a4h,04bh,0beh,07ch,001h,081h,02ch,0f7h,021h,0adh,01ch
BYTE 0deh,0d4h,06dh,0e9h,083h,090h,097h,0dbh,072h,040h,0a4h,0a4h,0b7h,0b3h,067h,01fh
BYTE 0cbh,079h,0e6h,04eh,0cch,0c0h,0e5h,078h,082h,05ah,0d0h,07dh,0cch,0ffh,072h,021h
BYTE 0b8h,008h,046h,074h,0f7h,043h,024h,08eh,0e0h,035h,090h,0e6h,081h,03ah,026h,04ch
BYTE 03ch,028h,052h,0bbh,091h,0c3h,000h,0cbh,088h,0d0h,065h,08bh,01bh,053h,02eh,0a3h
BYTE 071h,064h,048h,097h,0a2h,00dh,0f9h,04eh,038h,019h,0efh,046h,0a9h,0deh,0ach,0d8h
BYTE 0a8h,0fah,076h,03fh,0e3h,09ch,034h,03fh,0f9h,0dch,0bbh,0c7h,0c7h,00bh,04fh,01dh
BYTE 08ah,051h,0e0h,04bh,0cdh,0b4h,059h,031h,0c8h,09fh,07eh,0c9h,0d9h,078h,073h,064h
BYTE 0eah,0c5h,0ach,083h,034h,0d3h,0ebh,0c3h,0c5h,081h,0a0h,0ffh,0fah,013h,063h,0ebh
BYTE 017h,00dh,0ddh,051h,0b7h,0f0h,0dah,049h,0d3h,016h,055h,026h,029h,0d4h,068h,09eh
BYTE 02bh,016h,0beh,058h,07dh,047h,0a1h,0fch,08fh,0f8h,0b8h,0d1h,07ah,0d0h,031h,0ceh
BYTE 045h,0cbh,03ah,08fh,095h,016h,004h,028h,0afh,0d7h,0fbh,0cah,0bbh,04bh,040h,07eh
ALIGN 16
fast_x3_prime QWORD XP32_1, XP32_1, XP32_1, XP32_1
fast_x3_iacc  QWORD XP32_3, XP64_1, XP64_2, XP64_3, XP64_4, XP32_2, XP64_5, XP32_1

.code
;=============================================================================== xxHash32
; ctx: +0 v1..v4 dword, +16 total, +24 buflen, +32 buf[16]
fast_xxh32_init PROC
    mov  DWORD PTR [rcx], XP32_1 + XP32_2 - 100000000h
    mov  DWORD PTR [rcx+4], XP32_2
    mov  DWORD PTR [rcx+8], 0
    mov  DWORD PTR [rcx+12], 100000000h - XP32_1
    xor  eax, eax
    mov  [rcx+16], rax
    mov  [rcx+24], rax
    ret
fast_xxh32_init ENDP

XXH32_RND MACRO v, off
    imul ebx, DWORD PTR [rdx+off], XS32_2
    add  v, ebx
    rol  v, 13
    imul v, v, XS32_1
ENDM

fast_xxh32_blk PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  eax, [rcx]
    mov  r9d, [rcx+4]
    mov  r10d, [rcx+8]
    mov  r11d, [rcx+12]
@@: XXH32_RND eax, 0
    XXH32_RND r9d, 4
    XXH32_RND r10d, 8
    XXH32_RND r11d, 12
    add  rdx, 16
    dec  r8
    jnz  @B
    mov  [rcx], eax
    mov  [rcx+4], r9d
    mov  [rcx+8], r10d
    mov  [rcx+12], r11d
    pop  rbx
    ret
fast_xxh32_blk ENDP

FAST_UPD fast_xxh32_upd, fast_xxh32_blk, 16, 4, 32, 24, 16, 0, 0

fast_xxh32_fin PROC
    mov  r11, rdx
    mov  r8, [rcx+16]
    cmp  r8, 16
    jb   short_
    mov  eax, [rcx]
    rol  eax, 1
    mov  edx, [rcx+4]
    rol  edx, 7
    add  eax, edx
    mov  edx, [rcx+8]
    rol  edx, 12
    add  eax, edx
    mov  edx, [rcx+12]
    rol  edx, 18
    add  eax, edx
    jmp  @F
short_:
    mov  eax, XP32_5
@@: add  eax, r8d
    lea  r9, [rcx+32]
    mov  r10, [rcx+24]
w4: cmp  r10, 4
    jb   w1
    imul edx, DWORD PTR [r9], XS32_3
    add  eax, edx
    rol  eax, 17
    imul eax, eax, XP32_4
    add  r9, 4
    sub  r10, 4
    jmp  w4
w1: test r10, r10
    jz   av
    movzx edx, BYTE PTR [r9]
    imul edx, edx, XP32_5
    add  eax, edx
    rol  eax, 11
    imul eax, eax, XS32_1
    inc  r9
    dec  r10
    jmp  w1
av: mov  edx, eax
    shr  edx, 15
    xor  eax, edx
    imul eax, eax, XS32_2
    mov  edx, eax
    shr  edx, 13
    xor  eax, edx
    imul eax, eax, XS32_3
    mov  edx, eax
    shr  edx, 16
    xor  eax, edx
    bswap eax
    mov  [r11], eax
    ret
fast_xxh32_fin ENDP

;=============================================================================== xxHash64
; ctx: +0 v1..v4, +32 total, +40 buflen, +48 buf[32]
fast_xxh64_init PROC
    mov  rax, XP64_1 + XP64_2
    mov  [rcx], rax
    mov  rax, XP64_2
    mov  [rcx+8], rax
    xor  eax, eax
    mov  [rcx+16], rax
    mov  [rcx+32], rax
    mov  [rcx+40], rax
    mov  rax, XP64_1
    neg  rax
    mov  [rcx+24], rax
    ret
fast_xxh64_init ENDP

XXH64_RND MACRO v, off
    mov  rax, [rdx+off]
    imul rax, rsi
    add  v, rax
    rol  v, 31
    imul v, rdi
ENDM

fast_xxh64_blk PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push rbx
    .pushreg rbx
    .endprolog
    mov  rdi, XP64_1
    mov  rsi, XP64_2
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, [rcx+16]
    mov  rbx, [rcx+24]
@@: XXH64_RND r9, 0
    XXH64_RND r10, 8
    XXH64_RND r11, 16
    XXH64_RND rbx, 24
    add  rdx, 32
    dec  r8
    jnz  @B
    mov  [rcx], r9
    mov  [rcx+8], r10
    mov  [rcx+16], r11
    mov  [rcx+24], rbx
    pop  rbx
    pop  rdi
    pop  rsi
    ret
fast_xxh64_blk ENDP

FAST_UPD fast_xxh64_upd, fast_xxh64_blk, 32, 5, 48, 40, 32, 0, 0

; rax = xxh64 avalanche(rax), clobbers rdx
XAVAL64 MACRO
    mov  rdx, rax
    shr  rdx, 33
    xor  rax, rdx
    mov  rdx, XP64_2
    imul rax, rdx
    mov  rdx, rax
    shr  rdx, 29
    xor  rax, rdx
    mov  rdx, XP64_3
    imul rax, rdx
    mov  rdx, rax
    shr  rdx, 32
    xor  rax, rdx
ENDM
; rax = XXH3 avalanche(rax), clobbers rdx
X3AVAL MACRO
    mov  rdx, rax
    shr  rdx, 37
    xor  rax, rdx
    mov  rdx, 165667919E3779F9h
    imul rax, rdx
    mov  rdx, rax
    shr  rdx, 32
    xor  rax, rdx
ENDM

XXH64_MERGE MACRO off
    mov  rdx, [rcx+off]
    imul rdx, r10
    rol  rdx, 31
    imul rdx, r9
    xor  rax, rdx
    imul rax, r9
    add  rax, r8
ENDM

fast_xxh64_fin PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov  r11, rdx
    mov  r9, XP64_1
    mov  r10, XP64_2
    mov  rsi, [rcx+32]
    cmp  rsi, 32
    jb   short_
    mov  rax, [rcx]
    rol  rax, 1
    mov  rdx, [rcx+8]
    rol  rdx, 7
    add  rax, rdx
    mov  rdx, [rcx+16]
    rol  rdx, 12
    add  rax, rdx
    mov  rdx, [rcx+24]
    rol  rdx, 18
    add  rax, rdx
    mov  r8, XP64_4
    XXH64_MERGE 0
    XXH64_MERGE 8
    XXH64_MERGE 16
    XXH64_MERGE 24
    jmp  @F
short_:
    mov  rax, XP64_5
@@: add  rax, rsi
    lea  rdi, [rcx+48]
    mov  rsi, [rcx+40]
    mov  r8, XP64_4
w8: cmp  rsi, 8
    jb   w4
    mov  rdx, [rdi]
    imul rdx, r10
    rol  rdx, 31
    imul rdx, r9
    xor  rax, rdx
    rol  rax, 27
    imul rax, r9
    add  rax, r8
    add  rdi, 8
    sub  rsi, 8
    jmp  w8
w4: cmp  rsi, 4
    jb   w1
    mov  edx, [rdi]
    imul rdx, r9
    xor  rax, rdx
    rol  rax, 23
    imul rax, r10
    mov  rdx, XP64_3
    add  rax, rdx
    add  rdi, 4
    sub  rsi, 4
w1: test rsi, rsi
    jz   av
    movzx edx, BYTE PTR [rdi]
    mov  r8, XP64_5
    imul rdx, r8
    xor  rax, rdx
    rol  rax, 11
    imul rax, r9
    inc  rdi
    dec  rsi
    jmp  w1
av: XAVAL64
    bswap rax
    mov  [r11], rax
    pop  rdi
    pop  rsi
    ret
fast_xxh64_fin ENDP

;=============================================================================== XXH3
; ctx: +0 acc[8], +64 total, +72 buflen, +128 buf[1024]
X3_BUF EQU 128

fast_x3_init PROC
    lea  rdx, fast_x3_iacc
    movdqu xmm0, [rdx]
    movdqu xmm1, [rdx+16]
    movdqu xmm2, [rdx+32]
    movdqu xmm3, [rdx+48]
    movdqu [rcx], xmm0
    movdqu [rcx+16], xmm1
    movdqu [rcx+32], xmm2
    movdqu [rcx+48], xmm3
    xor  eax, eax
    mov  [rcx+64], rax
    mov  [rcx+72], rax
    ret
fast_x3_init ENDP

; ---- stripe accumulate kernels
X3Z_STRIPE MACRO poff, sreg, soff
    vmovdqu64 zmm1, ZMMWORD PTR [rdx+poff]
    vpxorq   zmm2, zmm1, ZMMWORD PTR [sreg+soff]
    vpsrlq   zmm3, zmm2, 32
    vpmuludq zmm2, zmm2, zmm3
    vpshufd  zmm1, zmm1, 4Eh
    vpaddq   zmm0, zmm0, zmm1
    vpaddq   zmm0, zmm0, zmm2
ENDM
X3Y_STRIPE MACRO poff, sreg, soff
    vmovdqu  ymm2, YMMWORD PTR [rdx+poff]
    vpxor    ymm3, ymm2, YMMWORD PTR [sreg+soff]
    vpshufd  ymm2, ymm2, 4Eh
    vpaddq   ymm0, ymm0, ymm2
    vpshufd  ymm2, ymm3, 0F5h
    vpmuludq ymm3, ymm3, ymm2
    vpaddq   ymm0, ymm0, ymm3
    vmovdqu  ymm2, YMMWORD PTR [rdx+poff+32]
    vpxor    ymm3, ymm2, YMMWORD PTR [sreg+soff+32]
    vpshufd  ymm2, ymm2, 4Eh
    vpaddq   ymm1, ymm1, ymm2
    vpshufd  ymm2, ymm3, 0F5h
    vpmuludq ymm3, ymm3, ymm2
    vpaddq   ymm1, ymm1, ymm3
ENDM
X3X_LANE MACRO a, poff, sreg, soff
    movdqu   xmm4, XMMWORD PTR [rdx+poff]
    movdqu   xmm5, XMMWORD PTR [sreg+soff]
    pxor     xmm5, xmm4
    pshufd   xmm4, xmm4, 4Eh
    paddq    a, xmm4
    pshufd   xmm4, xmm5, 0F5h
    pmuludq  xmm5, xmm4
    paddq    a, xmm5
ENDM
X3X_STRIPE MACRO poff, sreg, soff
    X3X_LANE xmm0, poff, sreg, soff
    X3X_LANE xmm1, poff+16, sreg, soff+16
    X3X_LANE xmm2, poff+32, sreg, soff+32
    X3X_LANE xmm3, poff+48, sreg, soff+48
ENDM
X3X_SCR MACRO a, soff
    movdqa   xmm4, a
    psrlq    xmm4, 47
    pxor     a, xmm4
    movdqu   xmm4, XMMWORD PTR [r9+soff]
    pxor     a, xmm4
    movdqa   xmm4, a
    psrlq    xmm4, 32
    pmuludq  xmm4, XMMWORD PTR [r10]
    psllq    xmm4, 32
    pmuludq  a, XMMWORD PTR [r10]
    paddq    a, xmm4
ENDM

; full 1024-byte blocks: rcx = acc, rdx = p, r8 = nblocks (>0)
fast_x3_blk PROC
    lea  r9, fast_x3_secret
    lea  r10, fast_x3_prime
    test g_cpu, HF_AVX512
    jnz  z
    test g_cpu, HF_AVX2
    jnz  y
    movdqu xmm0, [rcx]
    movdqu xmm1, [rcx+16]
    movdqu xmm2, [rcx+32]
    movdqu xmm3, [rcx+48]
xl:
    i = 0
    REPT 16
    X3X_STRIPE i*64, r9, i*8
    i = i + 1
    ENDM
    X3X_SCR xmm0, 128
    X3X_SCR xmm1, 144
    X3X_SCR xmm2, 160
    X3X_SCR xmm3, 176
    add  rdx, 1024
    dec  r8
    jnz  xl
    movdqu [rcx], xmm0
    movdqu [rcx+16], xmm1
    movdqu [rcx+32], xmm2
    movdqu [rcx+48], xmm3
    ret
y:  vmovdqu ymm0, YMMWORD PTR [rcx]
    vmovdqu ymm1, YMMWORD PTR [rcx+32]
yl:
    i = 0
    REPT 16
    X3Y_STRIPE i*64, r9, i*8
    i = i + 1
    ENDM
    vpsrlq   ymm2, ymm0, 47
    vpxor    ymm0, ymm0, ymm2
    vpxor    ymm0, ymm0, YMMWORD PTR [r9+128]
    vpsrlq   ymm2, ymm0, 32
    vpmuludq ymm2, ymm2, YMMWORD PTR [r10]
    vpsllq   ymm2, ymm2, 32
    vpmuludq ymm0, ymm0, YMMWORD PTR [r10]
    vpaddq   ymm0, ymm0, ymm2
    vpsrlq   ymm2, ymm1, 47
    vpxor    ymm1, ymm1, ymm2
    vpxor    ymm1, ymm1, YMMWORD PTR [r9+160]
    vpsrlq   ymm2, ymm1, 32
    vpmuludq ymm2, ymm2, YMMWORD PTR [r10]
    vpsllq   ymm2, ymm2, 32
    vpmuludq ymm1, ymm1, YMMWORD PTR [r10]
    vpaddq   ymm1, ymm1, ymm2
    add  rdx, 1024
    dec  r8
    jnz  yl
    vmovdqu YMMWORD PTR [rcx], ymm0
    vmovdqu YMMWORD PTR [rcx+32], ymm1
    vzeroupper
    ret
z:  vmovdqu64 zmm0, [rcx]
    vmovdqu64 zmm4, [r9+128]
    vpbroadcastq zmm5, QWORD PTR [r10]
zl:
    i = 0
    REPT 16
    X3Z_STRIPE i*64, r9, i*8
    i = i + 1
    ENDM
    vpsrlq   zmm1, zmm0, 47
    vpternlogq zmm0, zmm1, zmm4, 96h
    vpmullq  zmm0, zmm0, zmm5
    add  rdx, 1024
    dec  r8
    jnz  zl
    vmovdqu64 [rcx], zmm0
    vzeroupper
    ret
fast_x3_blk ENDP

; rcx = acc, rdx = p, r8 = nstripes (>0), r9 = secret (advances 8 per stripe)
fast_x3_acc PROC
    test g_cpu, HF_AVX512
    jnz  z
    movdqu xmm0, [rcx]
    movdqu xmm1, [rcx+16]
    movdqu xmm2, [rcx+32]
    movdqu xmm3, [rcx+48]
@@: X3X_STRIPE 0, r9, 0
    add  rdx, 64
    add  r9, 8
    dec  r8
    jnz  @B
    movdqu [rcx], xmm0
    movdqu [rcx+16], xmm1
    movdqu [rcx+32], xmm2
    movdqu [rcx+48], xmm3
    ret
z:  vmovdqu64 zmm0, [rcx]
@@: X3Z_STRIPE 0, r9, 0
    add  rdx, 64
    add  r9, 8
    dec  r8
    jnz  @B
    vmovdqu64 [rcx], zmm0
    vzeroupper
    ret
fast_x3_acc ENDP

FAST_UPD fast_x3_upd, fast_x3_blk, 1024, 10, X3_BUF, 72, 64, 1, X3_BUF+960

; rcx = ctx, rdx = acc out (64 bytes): finish the long-input accumulation on a copy
fast_x3_tail PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 64+40
    .allocstack 64+40
    .endprolog
    mov  rbx, rcx
    mov  r12, rdx
    movdqu xmm0, [rbx]
    movdqu xmm1, [rbx+16]
    movdqu xmm2, [rbx+32]
    movdqu xmm3, [rbx+48]
    movdqu [r12], xmm0
    movdqu [r12+16], xmm1
    movdqu [r12+32], xmm2
    movdqu [r12+48], xmm3
    mov  r8, [rbx+72]
    dec  r8
    shr  r8, 6
    jz   @F
    mov  rcx, r12
    lea  rdx, [rbx+X3_BUF]
    lea  r9, fast_x3_secret
    call fast_x3_acc
@@: mov  rax, [rbx+72]
    cmp  rax, 64
    jb   wrap
    lea  rdx, [rbx+X3_BUF+rax-64]
    jmp  last
wrap:
    lea  rdi, [rsp+32]
    lea  rsi, [rbx+X3_BUF+960+rax]
    mov  ecx, 64
    sub  rcx, rax
    rep  movsb
    lea  rsi, [rbx+X3_BUF]
    mov  rcx, rax
    rep  movsb
    lea  rdx, [rsp+32]
last:
    mov  rcx, r12
    mov  r8d, 1
    lea  r9, fast_x3_secret
    add  r9, 121
    call fast_x3_acc
    add  rsp, 64+40
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_x3_tail ENDP

; rcx = acc, rdx = secret ptr, r8 = start -> rax
fast_x3_merge PROC
    mov  r9, rcx
    mov  r10, rdx
    mov  r11, r8
    i = 0
    REPT 4
    mov  rax, [r9+16*i]
    xor  rax, [r10+16*i]
    mov  rdx, [r9+16*i+8]
    xor  rdx, [r10+16*i+8]
    mul  rdx
    xor  rax, rdx
    add  r11, rax
    i = i + 1
    ENDM
    mov  rax, r11
    X3AVAL
    ret
fast_x3_merge ENDP

; MIX16 p_addr, s_addr  -> rax (seed 0); clobbers rdx
X3MIX16 MACRO pa, sa
    mov  rax, [pa]
    xor  rax, [sa]
    mov  rdx, [pa+8]
    xor  rdx, [sa+8]
    mul  rdx
    xor  rax, rdx
ENDM

; one-shot XXH3-64 for len <= 240: rcx = p, rdx = len -> rax
fast_x3_64_short PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    lea  r15, fast_x3_secret
    cmp  r12, 16
    ja   mid
    cmp  r12, 8
    ja   l16
    cmp  r12, 3
    ja   l8
    test r12, r12
    jz   l0
    movzx eax, BYTE PTR [rsi]
    shl  eax, 16
    mov  rdx, r12
    shr  rdx, 1
    movzx edx, BYTE PTR [rsi+rdx]
    shl  edx, 24
    or   eax, edx
    movzx edx, BYTE PTR [rsi+r12-1]
    or   eax, edx
    mov  edx, r12d
    shl  edx, 8
    or   eax, edx
    mov  edx, [r15]
    xor  edx, [r15+4]
    xor  rax, rdx
    XAVAL64
    jmp  done
l0: mov  rax, [r15+56]
    xor  rax, [r15+64]
    XAVAL64
    jmp  done
l8: mov  eax, [rsi+r12-4]
    mov  edx, [rsi]
    shl  rdx, 32
    add  rax, rdx
    mov  rdx, [r15+8]
    xor  rdx, [r15+16]
    xor  rax, rdx
    mov  rdx, rax
    rol  rdx, 49
    mov  rcx, rax
    rol  rcx, 24
    xor  rdx, rcx
    xor  rax, rdx
    mov  rcx, XMX2
    imul rax, rcx
    mov  rdx, rax
    shr  rdx, 35
    add  rdx, r12
    xor  rax, rdx
    imul rax, rcx
    mov  rdx, rax
    shr  rdx, 28
    xor  rax, rdx
    jmp  done
l16:mov  r8, [rsi]
    mov  rax, [r15+24]
    xor  rax, [r15+32]
    xor  r8, rax
    mov  r9, [rsi+r12-8]
    mov  rax, [r15+40]
    xor  rax, [r15+48]
    xor  r9, rax
    mov  rax, r8
    mul  r9
    xor  rax, rdx
    bswap r8
    add  rax, r8
    add  rax, r9
    add  rax, r12
    X3AVAL
    jmp  done
mid:
    mov  rbx, XP64_1
    imul rbx, r12
    cmp  r12, 128
    ja   big
    cmp  r12, 32
    jbe  m32
    cmp  r12, 64
    jbe  m64
    cmp  r12, 96
    jbe  m96
    X3MIX16 rsi+48, r15+96
    add  rbx, rax
    X3MIX16 rsi+r12-64, r15+112
    add  rbx, rax
m96:X3MIX16 rsi+32, r15+64
    add  rbx, rax
    X3MIX16 rsi+r12-48, r15+80
    add  rbx, rax
m64:X3MIX16 rsi+16, r15+32
    add  rbx, rax
    X3MIX16 rsi+r12-32, r15+48
    add  rbx, rax
m32:X3MIX16 rsi, r15
    add  rbx, rax
    X3MIX16 rsi+r12-16, r15+16
    add  rbx, rax
    mov  rax, rbx
    X3AVAL
    jmp  done
big:
    i = 0
    REPT 8
    X3MIX16 rsi+16*i, r15+16*i
    add  rbx, rax
    i = i + 1
    ENDM
    mov  rax, rbx
    X3AVAL
    mov  rbx, rax
    mov  r13, r12
    shr  r13, 4
    sub  r13, 8                         ; rounds left
    lea  rdi, [rsi+128]
    lea  r14, [r15+3]
@@: test r13, r13
    jz   @F
    X3MIX16 rdi, r14
    add  rbx, rax
    add  rdi, 16
    add  r14, 16
    dec  r13
    jmp  @B
@@: X3MIX16 rsi+r12-16, r15+119
    add  rax, rbx
    X3AVAL
done:
    RESTORE_ALL 8
    ret
fast_x3_64_short ENDP

X3MIX32 MACRO i1, i2, sa
    X3MIX16 i1, sa
    add  rbx, rax
    mov  rax, [i2]
    add  rax, [i2+8]
    xor  rbx, rax
    X3MIX16 i2, sa+16
    add  rbp, rax
    mov  rax, [i1]
    add  rax, [i1+8]
    xor  rbp, rax
ENDM

; one-shot XXH3-128 for len <= 240: rcx = p, rdx = len -> rax = low64, rdx = high64
fast_x3_128_short PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    lea  r15, fast_x3_secret
    cmp  r12, 16
    ja   mid
    cmp  r12, 8
    ja   l16
    cmp  r12, 3
    ja   l8
    test r12, r12
    jz   l0
    movzx eax, BYTE PTR [rsi]
    shl  eax, 16
    mov  rdx, r12
    shr  rdx, 1
    movzx edx, BYTE PTR [rsi+rdx]
    shl  edx, 24
    or   eax, edx
    movzx edx, BYTE PTR [rsi+r12-1]
    or   eax, edx
    mov  edx, r12d
    shl  edx, 8
    or   eax, edx                       ; combinedl
    mov  r13d, eax
    bswap r13d
    rol  r13d, 13                       ; combinedh
    mov  edx, [r15]
    xor  edx, [r15+4]
    xor  rax, rdx
    XAVAL64
    mov  rbx, rax
    mov  edx, [r15+8]
    xor  edx, [r15+12]
    mov  eax, r13d
    xor  rax, rdx
    XAVAL64
    mov  rdx, rax
    mov  rax, rbx
    jmp  done
l0: mov  rax, [r15+80]
    xor  rax, [r15+88]
    XAVAL64
    mov  rbx, rax
    mov  rax, [r15+64]
    xor  rax, [r15+72]
    XAVAL64
    mov  rdx, rbx
    jmp  done
l8: mov  eax, [rsi]
    mov  edx, [rsi+r12-4]
    shl  rdx, 32
    add  rax, rdx
    mov  rdx, [r15+16]
    xor  rdx, [r15+24]
    xor  rax, rdx
    lea  rdx, [r12*4]
    mov  rcx, XP64_1
    add  rdx, rcx
    mul  rdx                            ; rdx:rax
    mov  rcx, rax
    shl  rcx, 1
    add  rdx, rcx                       ; hi += lo<<1
    mov  rcx, rdx
    shr  rcx, 3
    xor  rax, rcx                       ; lo ^= hi>>3
    mov  rcx, rax
    shr  rcx, 35
    xor  rax, rcx
    mov  rcx, XMX2
    imul rax, rcx
    mov  rcx, rax
    shr  rcx, 28
    xor  rax, rcx
    mov  rbx, rax
    mov  rax, rdx
    X3AVAL
    mov  rdx, rax
    mov  rax, rbx
    jmp  done
l16:mov  r8, [r15+32]
    xor  r8, [r15+40]                   ; bitflipl
    mov  r9, [r15+48]
    xor  r9, [r15+56]                   ; bitfliph
    mov  rax, [rsi]
    mov  r10, [rsi+r12-8]               ; input_hi
    xor  rax, r10
    xor  rax, r8
    mov  rcx, XP64_1
    mul  rcx                            ; rdx:rax = m128
    lea  rcx, [r12-1]
    shl  rcx, 54
    add  rax, rcx
    xor  r10, r9
    add  rdx, r10
    mov  ecx, r10d
    mov  r11d, XP32_2 - 1
    imul rcx, r11
    add  rdx, rcx
    mov  rcx, rdx
    bswap rcx
    xor  rax, rcx
    mov  r11, rdx                       ; m.hi
    mov  rcx, XP64_2
    mul  rcx
    imul r11, rcx
    add  rdx, r11
    mov  rbx, rdx
    X3AVAL
    xchg rax, rbx
    X3AVAL
    mov  rdx, rax
    mov  rax, rbx
    jmp  done
mid:
    mov  rbx, XP64_1
    imul rbx, r12                       ; acc.lo
    xor  ebp, ebp                       ; acc.hi
    cmp  r12, 128
    ja   big
    cmp  r12, 32
    jbe  m32
    cmp  r12, 64
    jbe  m64
    cmp  r12, 96
    jbe  m96
    X3MIX32 rsi+48, rsi+r12-64, r15+96
m96:X3MIX32 rsi+32, rsi+r12-48, r15+64
m64:X3MIX32 rsi+16, rsi+r12-32, r15+32
m32:X3MIX32 rsi, rsi+r12-16, r15
    jmp  fin
big:
    i = 0
    REPT 4
    X3MIX32 rsi+32*i, rsi+32*i+16, r15+32*i
    i = i + 1
    ENDM
    mov  rax, rbx
    X3AVAL
    mov  rbx, rax
    mov  rax, rbp
    X3AVAL
    mov  rbp, rax
    lea  rdi, [rsi+128]
    lea  r14, [r15+3]
    mov  r13, 160
@@: cmp  r13, r12
    ja   @F
    X3MIX32 rdi, rdi+16, r14
    add  rdi, 32
    add  r14, 32
    add  r13, 32
    jmp  @B
@@: X3MIX32 rsi+r12-16, rsi+r12-32, r15+103
fin:
    mov  rax, XP64_1
    imul rax, rbx
    mov  rcx, XP64_4
    imul rcx, rbp
    add  rcx, rax
    mov  rax, XP64_2
    imul rax, r12
    add  rcx, rax                       ; high pre
    lea  rax, [rbx+rbp]
    X3AVAL
    mov  rbx, rax
    mov  rax, rcx
    X3AVAL
    neg  rax
    mov  rdx, rax
    mov  rax, rbx
done:
    RESTORE_ALL 8
    ret
fast_x3_128_short ENDP

fast_x3_64_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    sub  rsp, 64+40
    .allocstack 64+40
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rdx, [rbx+64]
    cmp  rdx, 240
    ja   long_
    lea  rcx, [rbx+X3_BUF]
    call fast_x3_64_short
    jmp  st_
long_:
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call fast_x3_tail
    lea  rcx, [rsp+32]
    lea  rdx, fast_x3_secret
    add  rdx, 11
    mov  r8, XP64_1
    imul r8, QWORD PTR [rbx+64]
    call fast_x3_merge
st_: bswap rax
    mov  [rdi], rax
    add  rsp, 64+40
    pop  rdi
    pop  rbx
    ret
fast_x3_64_fin ENDP

fast_x3_128_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    push rsi
    .pushreg rsi
    sub  rsp, 64+32
    .allocstack 64+32
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rdx, [rbx+64]
    cmp  rdx, 240
    ja   long_
    lea  rcx, [rbx+X3_BUF]
    call fast_x3_128_short
    jmp  st_
long_:
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call fast_x3_tail
    lea  rcx, [rsp+32]
    lea  rdx, fast_x3_secret
    add  rdx, 117
    mov  r8, XP64_2
    imul r8, QWORD PTR [rbx+64]
    not  r8
    call fast_x3_merge
    mov  rsi, rax
    lea  rcx, [rsp+32]
    lea  rdx, fast_x3_secret
    add  rdx, 11
    mov  r8, XP64_1
    imul r8, QWORD PTR [rbx+64]
    call fast_x3_merge
    mov  rdx, rsi
st_: bswap rdx
    bswap rax
    mov  [rdi], rdx
    mov  [rdi+8], rax
    add  rsp, 64+32
    pop  rsi
    pop  rdi
    pop  rbx
    ret
fast_x3_128_fin ENDP
