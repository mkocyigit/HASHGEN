; HASHGEN-MASM family: crypto  (other cryptographic hashes)
;
;   Whirlpool (3.0), Streebog-256/512 (RFC 6986), SM3, Skein 1.3 (simple hash),
;   Grøstl (round-3 tweaked), JH (round 3, 42 rounds), Kupyna (DSTU 7564),
;   LSH-256-256 / LSH-512-512 (KS X 3262), Ascon-Hash256 / Ascon-XOF128 (SP 800-232).
;
; All rows share one context layout: a 64-byte header with a generic block buffer,
; followed by the algorithm state. The generic update (crypto_upd) buffers input and
; calls the per-algorithm block function stored in the header.
;
; Tables (crypto_tab.inc): Whirlpool C0..C7, Streebog Ax (LPS), Grøstl T0..T7 (AES S-box,
; circ(2,2,3,4,5,3,5,7)), Kupyna T0..T7 (pi0..pi3, circ(1,1,5,1,8,6,7,4) mod 0x11D),
; JH round constants and IVs, LSH step constants. Generated offline and cross-checked
; against BouncyCastle 2.6 and the sphlib / Crypto++ reference code.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC crypto_table, crypto_count, crypto_vecs, crypto_nvec

; ---- generic context header ----
CX_FN   EQU 0           ; block function (rcx = ctx, rdx = block)
CX_BS   EQU 8           ; block size in bytes
CX_N    EQU 16          ; bytes buffered
CX_LEN  EQU 24          ; total message bytes
CX_LAZY EQU 32          ; 1 = keep the last full block buffered (Skein)
CX_P0   EQU 40          ; digest bytes
CX_P1   EQU 48          ; algorithm parameter
CX_P2   EQU 56          ; algorithm parameter
CX_BUF  EQU 64          ; block buffer (up to 256 bytes)
CST      EQU 320         ; algorithm state
CTX_SZ  EQU 512

.const
INCLUDE crypto_tab.inc
ALIGN 16
crypto_zero64 QWORD 8 DUP (0)

.code

; ======================================================================
; generic helpers
; ======================================================================

; rcx = ctx, rdx = block fn, r8 = block size. Zeroes the rest of the context. Leaf.
crypto_hdr PROC
    pxor   xmm0, xmm0
    lea    rax, [rcx+16]
    lea    r9,  [rcx+CTX_SZ]
@@: movdqa [rax], xmm0
    add    rax, 16
    cmp    rax, r9
    jb     @B
    mov    [rcx+CX_FN], rdx
    mov    [rcx+CX_BS], r8
    ret
crypto_hdr ENDP

; update(rcx = ctx, rdx = data, r8 = len)
crypto_upd PROC FRAME
    SAVE_ALL 28h
    mov  r12, rcx
    mov  rsi, rdx
    mov  r13, r8
    add  [r12+CX_LEN], r8
    mov  rbx, [r12+CX_BS]
    cmp  BYTE PTR [r12+CX_LAZY], 0
    jne  lazy
    mov  rax, [r12+CX_N]
    test rax, rax
    jz   bulk
    mov  rcx, rbx
    sub  rcx, rax
    cmp  rcx, r13
    cmova rcx, r13
    lea  rdi, [r12+CX_BUF+rax]
    add  [r12+CX_N], rcx
    sub  r13, rcx
    rep  movsb
    cmp  [r12+CX_N], rbx
    jne  done
    mov  rcx, r12
    lea  rdx, [r12+CX_BUF]
    call QWORD PTR [r12+CX_FN]
    mov  QWORD PTR [r12+CX_N], 0
bulk:
    cmp  r13, rbx
    jb   tail
    mov  rcx, r12
    mov  rdx, rsi
    call QWORD PTR [r12+CX_FN]
    add  rsi, rbx
    sub  r13, rbx
    jmp  bulk
tail:
    test r13, r13
    jz   done
    lea  rdi, [r12+CX_BUF]
    mov  rcx, r13
    rep  movsb
    mov  [r12+CX_N], r13
done:
    RESTORE_ALL 28h
    ret
lazy:
    test r13, r13
    jz   done
    mov  rax, [r12+CX_N]
    cmp  rax, rbx
    jne  lzfill
    mov  rcx, r12
    lea  rdx, [r12+CX_BUF]
    call QWORD PTR [r12+CX_FN]
    mov  QWORD PTR [r12+CX_N], 0
    xor  eax, eax
lzfill:
    test rax, rax
    jnz  lzcopy
lzbulk:
    cmp  r13, rbx
    jbe  lzcopy
    mov  rcx, r12
    mov  rdx, rsi
    call QWORD PTR [r12+CX_FN]
    add  rsi, rbx
    sub  r13, rbx
    jmp  lzbulk
lzcopy:
    mov  rax, [r12+CX_N]
    mov  rcx, rbx
    sub  rcx, rax
    cmp  rcx, r13
    cmova rcx, r13
    lea  rdi, [r12+CX_BUF+rax]
    add  [r12+CX_N], rcx
    sub  r13, rcx
    rep  movsb
    jmp  lazy
crypto_upd ENDP

; rcx = ctx, edx = length-field bytes. Appends 0x80 and zero fill; if the length field
; does not fit, compresses that block and starts a zero block. Leaves N = 0.
crypto_pad1 PROC FRAME
    SAVE_ALL 28h
    mov  r12, rcx
    mov  ebx, edx
    mov  rdx, [r12+CX_N]
    lea  rdi, [r12+CX_BUF+rdx]
    mov  BYTE PTR [rdi], 80h
    inc  rdi
    inc  rdx
    mov  rcx, [r12+CX_BS]
    sub  rcx, rdx
    xor  eax, eax
    rep  stosb
    mov  rcx, [r12+CX_BS]
    sub  rcx, rbx
    cmp  rdx, rcx
    jbe  ok
    mov  rcx, r12
    lea  rdx, [r12+CX_BUF]
    call QWORD PTR [r12+CX_FN]
    lea  rdi, [r12+CX_BUF]
    mov  rcx, [r12+CX_BS]
    xor  eax, eax
    rep  stosb
ok: mov  QWORD PTR [r12+CX_N], 0
    RESTORE_ALL 28h
    ret
crypto_pad1 ENDP

; ======================================================================
; Whirlpool
; ======================================================================
; rdx = XOR of the 8 table lookups for output row i of src
WPROW MACRO src, i
    movzx eax, BYTE PTR [src + 8*((i) AND 7) + 7]
    mov   rdx, QWORD PTR [r10 + rax*8]
    t = 1
    REPT 7
    movzx eax, BYTE PTR [src + 8*(((i) + 8 - t) AND 7) + 7 - t]
    xor   rdx, QWORD PTR [r10 + 2048*t + rax*8]
    t = t + 1
    ENDM
ENDM

WPRND MACRO ks, kd, ss, sd
    i = 0
    REPT 8
    WPROW ks, i
    IF i EQ 0
    xor   rdx, QWORD PTR [r11]
    ENDIF
    mov   QWORD PTR [kd + 8*i], rdx
    i = i + 1
    ENDM
    i = 0
    REPT 8
    WPROW ss, i
    xor   rdx, QWORD PTR [kd + 8*i]
    mov   QWORD PTR [sd + 8*i], rdx
    i = i + 1
    ENDM
ENDM

crypto_wp_compress PROC FRAME
    SAVE_ALL 328                       ; K0 @0, K1 @64, S0 @128, S1 @192, M @256
    i = 0
    REPT 8
    mov   rax, [rdx+8*i]
    bswap rax
    mov   [rsp+256+8*i], rax
    mov   rbx, [rcx+CST+8*i]
    mov   [rsp+8*i], rbx
    xor   rax, rbx
    mov   [rsp+128+8*i], rax
    i = i + 1
    ENDM
    mov   r12, rcx
    lea   r10, crypto_wp_t
    lea   r11, crypto_wp_rc
    mov   ebp, 5
lp: WPRND rsp, rsp+64, rsp+128, rsp+192
    add   r11, 8
    WPRND rsp+64, rsp, rsp+192, rsp+128
    add   r11, 8
    dec   ebp
    jnz   lp
    i = 0
    REPT 8
    mov   rax, [rsp+128+8*i]
    xor   rax, [rsp+256+8*i]
    xor   [r12+CST+8*i], rax
    i = i + 1
    ENDM
    RESTORE_ALL 328
    ret
crypto_wp_compress ENDP

crypto_wp_init PROC
    lea  rdx, crypto_wp_compress
    mov  r8d, 64
    jmp  crypto_hdr
crypto_wp_init ENDP

crypto_wp_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  edx, 32
    call crypto_pad1
    mov  rax, [rbx+CX_LEN]
    mov  rdx, rax
    shl  rax, 3
    shr  rdx, 61
    bswap rax
    bswap rdx
    mov  [rbx+CX_BUF+56], rax
    mov  [rbx+CX_BUF+48], rdx
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_wp_compress
    i = 0
    REPT 8
    mov  rax, [rbx+CST+8*i]
    bswap rax
    mov  [rsi+8*i], rax
    i = i + 1
    ENDM
    RESTORE_ALL 28h
    ret
crypto_wp_final ENDP

; ======================================================================
; Streebog (GOST R 34.11-2012), little-endian 64-bit words
; ======================================================================
SB_H   EQU CST
SB_NV  EQU CST+64
SB_SG  EQU CST+128

; dst = LPS(src)
SBLPS MACRO src, dst
    i = 0
    REPT 8
    movzx eax, BYTE PTR [src + i]
    mov   rdx, QWORD PTR [r10 + rax*8]
    j = 1
    REPT 7
    movzx eax, BYTE PTR [src + 8*j + i]
    xor   rdx, QWORD PTR [r10 + 2048*j + rax*8]
    j = j + 1
    ENDM
    mov   QWORD PTR [dst + 8*i], rdx
    i = i + 1
    ENDM
ENDM

; g(rcx = h (in/out), rdx = N, r8 = m)
crypto_sb_g PROC FRAME
    SAVE_ALL 200                       ; K @0, S @64, T @128
    mov  rsi, rcx
    mov  rbx, r8
    lea  r10, crypto_sb_t
    i = 0
    REPT 8
    mov  rax, [rsi+8*i]
    xor  rax, [rdx+8*i]
    mov  [rsp+128+8*i], rax
    i = i + 1
    ENDM
    SBLPS rsp+128, rsp
    i = 0
    REPT 8
    mov  rax, [rbx+8*i]
    xor  rax, [rsp+8*i]
    mov  [rsp+128+8*i], rax
    i = i + 1
    ENDM
    lea  r11, crypto_sb_c
    mov  ebp, 12
lp: SBLPS rsp+128, rsp+64
    i = 0
    REPT 8
    mov  rax, [rsp+8*i]
    xor  rax, [r11+8*i]
    mov  [rsp+128+8*i], rax
    i = i + 1
    ENDM
    SBLPS rsp+128, rsp
    i = 0
    REPT 8
    mov  rax, [rsp+64+8*i]
    xor  rax, [rsp+8*i]
    mov  [rsp+128+8*i], rax
    i = i + 1
    ENDM
    add  r11, 64
    dec  ebp
    jnz  lp
    i = 0
    REPT 8
    mov  rax, [rsp+128+8*i]
    xor  rax, [rbx+8*i]
    xor  [rsi+8*i], rax
    i = i + 1
    ENDM
    RESTORE_ALL 200
    ret
crypto_sb_g ENDP

; rcx = 512-bit dst, rdx = 512-bit src: dst += src
crypto_add512 PROC
    mov  rax, [rdx]
    add  [rcx], rax
    i = 1
    REPT 7
    mov  rax, [rdx+8*i]
    adc  [rcx+8*i], rax
    i = i + 1
    ENDM
    ret
crypto_add512 ENDP

crypto_sb_compress PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 28h
    .allocstack 28h
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    lea  rcx, [rbx+SB_H]
    lea  rdx, [rbx+SB_NV]
    mov  r8, rsi
    call crypto_sb_g
    add  QWORD PTR [rbx+SB_NV], 512
    i = 1
    REPT 7
    adc  QWORD PTR [rbx+SB_NV+8*i], 0
    i = i + 1
    ENDM
    lea  rcx, [rbx+SB_SG]
    mov  rdx, rsi
    call crypto_add512
    add  rsp, 28h
    pop  rsi
    pop  rbx
    ret
crypto_sb_compress ENDP

crypto_sb256_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, crypto_sb_compress
    mov  r8d, 64
    call crypto_hdr
    mov  QWORD PTR [rbx+CX_P0], 32
    mov  rax, 0101010101010101h
    i = 0
    REPT 8
    mov  [rbx+SB_H+8*i], rax
    i = i + 1
    ENDM
    add  rsp, 20h
    pop  rbx
    ret
crypto_sb256_init ENDP

crypto_sb512_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, crypto_sb_compress
    mov  r8d, 64
    call crypto_hdr
    mov  QWORD PTR [rbx+CX_P0], 64
    add  rsp, 20h
    pop  rbx
    ret
crypto_sb512_init ENDP

crypto_sb_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  r13, [rbx+CX_N]
    lea  rdi, [rbx+CX_BUF+r13]
    mov  BYTE PTR [rdi], 1
    inc  rdi
    mov  ecx, 63
    sub  rcx, r13
    xor  eax, eax
    rep  stosb
    lea  rcx, [rbx+SB_H]
    lea  rdx, [rbx+SB_NV]
    lea  r8,  [rbx+CX_BUF]
    call crypto_sb_g
    mov  rax, r13
    shl  rax, 3
    add  QWORD PTR [rbx+SB_NV], rax
    i = 1
    REPT 7
    adc  QWORD PTR [rbx+SB_NV+8*i], 0
    i = i + 1
    ENDM
    lea  rcx, [rbx+SB_SG]
    lea  rdx, [rbx+CX_BUF]
    call crypto_add512
    lea  rcx, [rbx+SB_H]
    lea  rdx, crypto_zero64
    lea  r8,  [rbx+SB_NV]
    call crypto_sb_g
    lea  rcx, [rbx+SB_H]
    lea  rdx, crypto_zero64
    lea  r8,  [rbx+SB_SG]
    call crypto_sb_g
    mov  rcx, [rbx+CX_P0]
    lea  rsi, [rbx+SB_H+64]
    sub  rsi, rcx
    mov  rdi, r12
    rep  movsb
    RESTORE_ALL 28h
    ret
crypto_sb_final ENDP

; ======================================================================
; SM3
; ======================================================================
SM3R MACRO pa, pb, pc, pd, pe, pf, pg, ph, j
    LOCAL tj
    IF (j) LT 16
    tj = 79cc4519h
    ELSE
    tj = 7a879d8ah
    ENDIF
    tj = ((tj SHL ((j) MOD 32)) OR (tj SHR (32 - ((j) MOD 32)))) AND 0FFFFFFFFh
    mov  eax, pa
    rol  eax, 12
    mov  ebx, eax
    add  ebx, pe
    add  ebx, tj
    rol  ebx, 7                        ; SS1
    xor  eax, ebx                      ; SS2
    IF (j) LT 16
    mov  ecx, pa
    xor  ecx, pb
    xor  ecx, pc
    mov  edx, pe
    xor  edx, pf
    xor  edx, pg
    ELSE
    mov  ecx, pa
    mov  edx, pa
    or   ecx, pb
    and  ecx, pc
    and  edx, pb
    or   ecx, edx
    mov  edx, pf
    xor  edx, pg
    and  edx, pe
    xor  edx, pg
    ENDIF
    add  ecx, pd
    add  ecx, eax
    add  ecx, DWORD PTR [rsp+272+4*(j)]  ; TT1
    add  edx, ph
    add  edx, ebx
    add  edx, DWORD PTR [rsp+4*(j)]      ; TT2
    rol  pb, 9
    rol  pf, 19
    mov  pd, ecx
    mov  ph, edx
    rol  edx, 9
    xor  ph, edx
    rol  edx, 8
    xor  ph, edx                        ; P0(TT2)
ENDM

crypto_sm3_compress PROC FRAME
    SAVE_ALL 536                       ; W[68] @0, W'[64] @272
    mov  rsi, rcx
    t = 0
    REPT 16
    mov  eax, [rdx+4*t]
    bswap eax
    mov  [rsp+4*t], eax
    t = t + 1
    ENDM
    t = 16
    REPT 52
    mov  eax, [rsp+4*(t-16)]
    xor  eax, [rsp+4*(t-9)]
    mov  ecx, [rsp+4*(t-3)]
    rol  ecx, 15
    xor  eax, ecx
    mov  ecx, eax
    rol  ecx, 15
    xor  ecx, eax
    rol  eax, 23
    xor  eax, ecx
    mov  ecx, [rsp+4*(t-13)]
    rol  ecx, 7
    xor  eax, ecx
    xor  eax, [rsp+4*(t-6)]
    mov  [rsp+4*t], eax
    t = t + 1
    ENDM
    t = 0
    REPT 64
    mov  eax, [rsp+4*t]
    xor  eax, [rsp+4*(t+4)]
    mov  [rsp+272+4*t], eax
    t = t + 1
    ENDM
    mov  r8d,  [rsi+CST]
    mov  r9d,  [rsi+CST+4]
    mov  r10d, [rsi+CST+8]
    mov  r11d, [rsi+CST+12]
    mov  r12d, [rsi+CST+16]
    mov  r13d, [rsi+CST+20]
    mov  r14d, [rsi+CST+24]
    mov  r15d, [rsi+CST+28]
    j = 0
    REPT 16
    SM3R r8d, r9d, r10d,r11d,r12d,r13d,r14d,r15d, j
    SM3R r11d,r8d, r9d, r10d,r15d,r12d,r13d,r14d, j+1
    SM3R r10d,r11d,r8d, r9d, r14d,r15d,r12d,r13d, j+2
    SM3R r9d, r10d,r11d,r8d, r13d,r14d,r15d,r12d, j+3
    j = j + 4
    ENDM
    xor  [rsi+CST],    r8d
    xor  [rsi+CST+4],  r9d
    xor  [rsi+CST+8],  r10d
    xor  [rsi+CST+12], r11d
    xor  [rsi+CST+16], r12d
    xor  [rsi+CST+20], r13d
    xor  [rsi+CST+24], r14d
    xor  [rsi+CST+28], r15d
    RESTORE_ALL 536
    ret
crypto_sm3_compress ENDP

.const
ALIGN 16
crypto_sm3_iv DWORD 7380166fh, 4914b2b9h, 172442d7h, 0da8a0600h, 0a96f30bch, 163138aah, 0e38dee4dh, 0b0fb0e4eh
.code
crypto_sm3_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, crypto_sm3_compress
    mov  r8d, 64
    call crypto_hdr
    movdqu xmm0, XMMWORD PTR crypto_sm3_iv
    movdqu xmm1, XMMWORD PTR crypto_sm3_iv+16
    movdqu [rbx+CST], xmm0
    movdqu [rbx+CST+16], xmm1
    add  rsp, 20h
    pop  rbx
    ret
crypto_sm3_init ENDP

crypto_sm3_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  edx, 8
    call crypto_pad1
    mov  rax, [rbx+CX_LEN]
    shl  rax, 3
    bswap rax
    mov  [rbx+CX_BUF+56], rax
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_sm3_compress
    i = 0
    REPT 8
    mov  eax, [rbx+CST+4*i]
    bswap eax
    mov  [rsi+4*i], eax
    i = i + 1
    ENDM
    RESTORE_ALL 28h
    ret
crypto_sm3_final ENDP

; ======================================================================
; Skein 1.3 (Threefish-256/512/1024 + UBI)
; ======================================================================
SK_T0   EQU CST+128
SK_T1   EQU CST+136
SK_C240 EQU 1BD11BDAA9FC1A22h

MIX MACRO ma, mb, mr
    add  ma, mb
    rol  mb, mr
    xor  mb, ma
ENDM

; ---- Threefish-256: X0..X3 = r8..r11, ks @0 (5), ts @40 (3) ----
SK256_INJ MACRO s
    add  r8,  [rsp+8*(((s)+0) MOD 5)]
    add  r9,  [rsp+8*(((s)+1) MOD 5)]
    add  r10, [rsp+8*(((s)+2) MOD 5)]
    add  r11, [rsp+8*(((s)+3) MOD 5)]
    add  r9,  [rsp+40+8*((s) MOD 3)]
    add  r10, [rsp+40+8*(((s)+1) MOD 3)]
    add  r11, s
ENDM
SK256_G8 MACRO s
    MIX r8,r9,14
    MIX r10,r11,16
    MIX r8,r11,52
    MIX r10,r9,57
    MIX r8,r9,23
    MIX r10,r11,40
    MIX r8,r11,5
    MIX r10,r9,37
    SK256_INJ (s)+1
    MIX r8,r9,25
    MIX r10,r11,33
    MIX r8,r11,46
    MIX r10,r9,12
    MIX r8,r9,58
    MIX r10,r11,22
    MIX r8,r11,32
    MIX r10,r9,32
    SK256_INJ (s)+2
ENDM

crypto_sk256_core PROC FRAME
    SAVE_ALL 88h                       ; ks @0, ts @40
    mov  rax, SK_C240
    i = 0
    REPT 4
    mov  rbx, [rcx+CST+8*i]
    mov  [rsp+8*i], rbx
    xor  rax, rbx
    i = i + 1
    ENDM
    mov  [rsp+32], rax
    mov  rax, [rcx+SK_T0]
    mov  rbx, [rcx+SK_T1]
    mov  [rsp+40], rax
    mov  [rsp+48], rbx
    xor  rax, rbx
    mov  [rsp+56], rax
    mov  r8,  [rdx]
    mov  r9,  [rdx+8]
    mov  r10, [rdx+16]
    mov  r11, [rdx+24]
    SK256_INJ 0
    s = 0
    REPT 9
    SK256_G8 s
    s = s + 2
    ENDM
    xor  r8,  [rdx]
    xor  r9,  [rdx+8]
    xor  r10, [rdx+16]
    xor  r11, [rdx+24]
    mov  [rcx+CST],    r8
    mov  [rcx+CST+8],  r9
    mov  [rcx+CST+16], r10
    mov  [rcx+CST+24], r11
    btr  QWORD PTR [rcx+SK_T1], 62
    RESTORE_ALL 88h
    ret
crypto_sk256_core ENDP

; ---- Threefish-512: X0..X7 = r8..r15, ks @0 (9), ts @72 (3) ----
SK512_INJ MACRO s
    add  r8,  [rsp+8*(((s)+0) MOD 9)]
    add  r9,  [rsp+8*(((s)+1) MOD 9)]
    add  r10, [rsp+8*(((s)+2) MOD 9)]
    add  r11, [rsp+8*(((s)+3) MOD 9)]
    add  r12, [rsp+8*(((s)+4) MOD 9)]
    add  r13, [rsp+8*(((s)+5) MOD 9)]
    add  r14, [rsp+8*(((s)+6) MOD 9)]
    add  r15, [rsp+8*(((s)+7) MOD 9)]
    add  r13, [rsp+72+8*((s) MOD 3)]
    add  r14, [rsp+72+8*(((s)+1) MOD 3)]
    add  r15, s
ENDM
SK512_G8 MACRO s
    MIX r8,r9,46
    MIX r10,r11,36
    MIX r12,r13,19
    MIX r14,r15,37
    MIX r10,r9,33
    MIX r12,r15,27
    MIX r14,r13,14
    MIX r8,r11,42
    MIX r12,r9,17
    MIX r14,r11,49
    MIX r8,r13,36
    MIX r10,r15,39
    MIX r14,r9,44
    MIX r8,r15,9
    MIX r10,r13,54
    MIX r12,r11,56
    SK512_INJ (s)+1
    MIX r8,r9,39
    MIX r10,r11,30
    MIX r12,r13,34
    MIX r14,r15,24
    MIX r10,r9,13
    MIX r12,r15,50
    MIX r14,r13,10
    MIX r8,r11,17
    MIX r12,r9,25
    MIX r14,r11,29
    MIX r8,r13,39
    MIX r10,r15,43
    MIX r14,r9,8
    MIX r8,r15,35
    MIX r10,r13,56
    MIX r12,r11,22
    SK512_INJ (s)+2
ENDM

crypto_sk512_core PROC FRAME
    SAVE_ALL 78h                       ; ks @0, ts @72, blk @96, ctx @104
    mov  [rsp+96], rdx
    mov  [rsp+104], rcx
    mov  rax, SK_C240
    i = 0
    REPT 8
    mov  rbx, [rcx+CST+8*i]
    mov  [rsp+8*i], rbx
    xor  rax, rbx
    i = i + 1
    ENDM
    mov  [rsp+64], rax
    mov  rax, [rcx+SK_T0]
    mov  rbx, [rcx+SK_T1]
    mov  [rsp+72], rax
    mov  [rsp+80], rbx
    xor  rax, rbx
    mov  [rsp+88], rax
    mov  r8,  [rdx]
    mov  r9,  [rdx+8]
    mov  r10, [rdx+16]
    mov  r11, [rdx+24]
    mov  r12, [rdx+32]
    mov  r13, [rdx+40]
    mov  r14, [rdx+48]
    mov  r15, [rdx+56]
    SK512_INJ 0
    s = 0
    REPT 9
    SK512_G8 s
    s = s + 2
    ENDM
    mov  rdx, [rsp+96]
    mov  rcx, [rsp+104]
    xor  r8,  [rdx]
    xor  r9,  [rdx+8]
    xor  r10, [rdx+16]
    xor  r11, [rdx+24]
    xor  r12, [rdx+32]
    xor  r13, [rdx+40]
    xor  r14, [rdx+48]
    xor  r15, [rdx+56]
    mov  [rcx+CST],    r8
    mov  [rcx+CST+8],  r9
    mov  [rcx+CST+16], r10
    mov  [rcx+CST+24], r11
    mov  [rcx+CST+32], r12
    mov  [rcx+CST+40], r13
    mov  [rcx+CST+48], r14
    mov  [rcx+CST+56], r15
    btr  QWORD PTR [rcx+SK_T1], 62
    RESTORE_ALL 78h
    ret
crypto_sk512_core ENDP

; ---- Threefish-1024: X0..X14 in registers, X15 in memory ----
K1_KS  EQU 0
K1_TS  EQU 136
K1_X15 EQU 160
K1_CTX EQU 168
K1_BLK EQU 176
Y0  EQU <rax>
Y1  EQU <rbx>
Y2  EQU <rcx>
Y3  EQU <rdx>
Y4  EQU <rsi>
Y5  EQU <rdi>
Y6  EQU <rbp>
Y7  EQU <r8>
Y8  EQU <r9>
Y9  EQU <r10>
Y10 EQU <r11>
Y11 EQU <r12>
Y12 EQU <r13>
Y13 EQU <r14>
Y14 EQU <r15>
Y15 EQU <QWORD PTR [rsp+K1_X15]>

SK1024_INJ MACRO s
    add  Y0,  [rsp+K1_KS+8*(((s)+0) MOD 17)]
    add  Y1,  [rsp+K1_KS+8*(((s)+1) MOD 17)]
    add  Y2,  [rsp+K1_KS+8*(((s)+2) MOD 17)]
    add  Y3,  [rsp+K1_KS+8*(((s)+3) MOD 17)]
    add  Y4,  [rsp+K1_KS+8*(((s)+4) MOD 17)]
    add  Y5,  [rsp+K1_KS+8*(((s)+5) MOD 17)]
    add  Y6,  [rsp+K1_KS+8*(((s)+6) MOD 17)]
    add  Y7,  [rsp+K1_KS+8*(((s)+7) MOD 17)]
    add  Y8,  [rsp+K1_KS+8*(((s)+8) MOD 17)]
    add  Y9,  [rsp+K1_KS+8*(((s)+9) MOD 17)]
    add  Y10, [rsp+K1_KS+8*(((s)+10) MOD 17)]
    add  Y11, [rsp+K1_KS+8*(((s)+11) MOD 17)]
    add  Y12, [rsp+K1_KS+8*(((s)+12) MOD 17)]
    add  Y13, [rsp+K1_KS+8*(((s)+13) MOD 17)]
    add  Y14, [rsp+K1_KS+8*(((s)+14) MOD 17)]
    add  Y13, [rsp+K1_TS+8*((s) MOD 3)]
    add  Y14, [rsp+K1_TS+8*(((s)+1) MOD 3)]
    movq xmm0, rax
    mov  rax, [rsp+K1_KS+8*(((s)+15) MOD 17)]
    add  rax, s
    add  Y15, rax
    movq rax, xmm0
ENDM

SK1024_R MACRO pat, q0,q1,q2,q3,q4,q5,q6,q7
    IF pat EQ 0
    MIX Y0,Y1,q0
    MIX Y2,Y3,q1
    MIX Y4,Y5,q2
    MIX Y6,Y7,q3
    MIX Y8,Y9,q4
    MIX Y10,Y11,q5
    MIX Y12,Y13,q6
    MIX Y14,Y15,q7
    ELSEIF pat EQ 1
    MIX Y0,Y9,q0
    MIX Y2,Y13,q1
    MIX Y6,Y11,q2
    MIX Y4,Y15,q3
    MIX Y10,Y7,q4
    MIX Y12,Y3,q5
    MIX Y14,Y5,q6
    MIX Y8,Y1,q7
    ELSEIF pat EQ 2
    MIX Y0,Y7,q0
    MIX Y2,Y5,q1
    MIX Y4,Y3,q2
    MIX Y6,Y1,q3
    MIX Y12,Y15,q4
    MIX Y14,Y13,q5
    MIX Y8,Y11,q6
    MIX Y10,Y9,q7
    ELSE
    MIX Y0,Y15,q0
    MIX Y2,Y11,q1
    MIX Y6,Y13,q2
    MIX Y4,Y9,q3
    MIX Y14,Y1,q4
    MIX Y8,Y5,q5
    MIX Y10,Y3,q6
    MIX Y12,Y7,q7
    ENDIF
ENDM

SK1024_G8 MACRO s
    SK1024_R 0, 24,13,8,47,8,17,22,37
    SK1024_R 1, 38,19,10,55,49,18,23,52
    SK1024_R 2, 33,4,51,13,34,41,59,17
    SK1024_R 3, 5,20,48,41,47,28,16,25
    SK1024_INJ (s)+1
    SK1024_R 0, 41,9,37,31,12,47,44,30
    SK1024_R 1, 16,34,56,51,4,53,42,41
    SK1024_R 2, 31,44,47,46,19,42,44,25
    SK1024_R 3, 9,48,35,52,23,31,37,20
    SK1024_INJ (s)+2
ENDM

crypto_sk1024_core PROC FRAME
    SAVE_ALL 184
    mov  [rsp+K1_CTX], rcx
    mov  [rsp+K1_BLK], rdx
    mov  r8, rcx
    mov  r9, rdx
    mov  rax, SK_C240
    i = 0
    REPT 16
    mov  r10, [r8+CST+8*i]
    mov  [rsp+K1_KS+8*i], r10
    xor  rax, r10
    i = i + 1
    ENDM
    mov  [rsp+K1_KS+128], rax
    mov  rax, [r8+SK_T0]
    mov  r10, [r8+SK_T1]
    mov  [rsp+K1_TS], rax
    mov  [rsp+K1_TS+8], r10
    xor  rax, r10
    mov  [rsp+K1_TS+16], rax
    mov  rax, [r9+120]
    mov  [rsp+K1_X15], rax
    mov  rax, [r9]
    mov  rbx, [r9+8]
    mov  rcx, [r9+16]
    mov  rdx, [r9+24]
    mov  rsi, [r9+32]
    mov  rdi, [r9+40]
    mov  rbp, [r9+48]
    mov  r8,  [r9+56]
    mov  r10, [r9+72]
    mov  r11, [r9+80]
    mov  r12, [r9+88]
    mov  r13, [r9+96]
    mov  r14, [r9+104]
    mov  r15, [r9+112]
    mov  r9,  [r9+64]
    SK1024_INJ 0
    s = 0
    REPT 10
    SK1024_G8 s
    s = s + 2
    ENDM
    mov  [rsp+K1_KS],     rax
    mov  [rsp+K1_KS+8],   rbx
    mov  [rsp+K1_KS+16],  rcx
    mov  [rsp+K1_KS+24],  rdx
    mov  [rsp+K1_KS+32],  rsi
    mov  [rsp+K1_KS+40],  rdi
    mov  [rsp+K1_KS+48],  rbp
    mov  [rsp+K1_KS+56],  r8
    mov  [rsp+K1_KS+64],  r9
    mov  [rsp+K1_KS+72],  r10
    mov  [rsp+K1_KS+80],  r11
    mov  [rsp+K1_KS+88],  r12
    mov  [rsp+K1_KS+96],  r13
    mov  [rsp+K1_KS+104], r14
    mov  [rsp+K1_KS+112], r15
    mov  rax, [rsp+K1_X15]
    mov  [rsp+K1_KS+120], rax
    mov  rcx, [rsp+K1_CTX]
    mov  rdx, [rsp+K1_BLK]
    i = 0
    REPT 16
    mov  rax, [rsp+K1_KS+8*i]
    xor  rax, [rdx+8*i]
    mov  [rcx+CST+8*i], rax
    i = i + 1
    ENDM
    btr  QWORD PTR [rcx+SK_T1], 62
    RESTORE_ALL 184
    ret
crypto_sk1024_core ENDP

; block function used by crypto_upd: T0 += block size, then the Threefish core
crypto_sk_ublk PROC
    mov  rax, [rcx+CX_BS]
    add  [rcx+SK_T0], rax
    jmp  QWORD PTR [rcx+CX_P1]
crypto_sk_ublk ENDP

; rcx = ctx, rdx = core, r8 = block bytes, r9 = digest bytes
crypto_sk_init PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r9
    lea  rdx, crypto_sk_ublk
    call crypto_hdr
    mov  BYTE PTR [rbx+CX_LAZY], 1
    mov  [rbx+CX_P0], rdi
    mov  [rbx+CX_P1], rsi
    mov  rax, 0000000133414853h        ; "SHA3", version 1
    mov  [rbx+CX_BUF], rax
    shl  rdi, 3
    mov  [rbx+CX_BUF+8], rdi           ; output length in bits
    mov  QWORD PTR [rbx+SK_T0], 32
    mov  rax, 0C400000000000000h       ; CFG | FIRST | FINAL
    mov  [rbx+SK_T1], rax
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call rsi
    xor  eax, eax
    mov  [rbx+CX_BUF], rax
    mov  [rbx+CX_BUF+8], rax
    mov  [rbx+SK_T0], rax
    mov  rax, 7000000000000000h        ; MSG | FIRST
    mov  [rbx+SK_T1], rax
    RESTORE_ALL 28h
    ret
crypto_sk_init ENDP

crypto_sk256_init PROC
    lea  rdx, crypto_sk256_core
    mov  r8d, 32
    mov  r9d, 32
    jmp  crypto_sk_init
crypto_sk256_init ENDP
crypto_sk512_256_init PROC
    lea  rdx, crypto_sk512_core
    mov  r8d, 64
    mov  r9d, 32
    jmp  crypto_sk_init
crypto_sk512_256_init ENDP
crypto_sk512_init PROC
    lea  rdx, crypto_sk512_core
    mov  r8d, 64
    mov  r9d, 64
    jmp  crypto_sk_init
crypto_sk512_init ENDP
crypto_sk1024_init PROC
    lea  rdx, crypto_sk1024_core
    mov  r8d, 128
    mov  r9d, 128
    jmp  crypto_sk_init
crypto_sk1024_init ENDP

crypto_sk_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  rax, [rbx+CX_N]
    add  [rbx+SK_T0], rax
    bts  QWORD PTR [rbx+SK_T1], 63
    lea  rdi, [rbx+CX_BUF+rax]
    mov  rcx, [rbx+CX_BS]
    sub  rcx, rax
    xor  eax, eax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call QWORD PTR [rbx+CX_P1]
    ; output stage: UBI(G, counter 0, OUT)
    lea  rdi, [rbx+CX_BUF]
    mov  rcx, [rbx+CX_BS]
    xor  eax, eax
    rep  stosb
    mov  QWORD PTR [rbx+SK_T0], 8
    mov  rax, 0FF00000000000000h       ; OUT | FIRST | FINAL
    mov  [rbx+SK_T1], rax
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call QWORD PTR [rbx+CX_P1]
    lea  rsi, [rbx+CST]
    mov  rdi, r12
    mov  rcx, [rbx+CX_P0]
    rep  movsb
    RESTORE_ALL 28h
    ret
crypto_sk_final ENDP

; ======================================================================
; Grøstl / Kupyna : table-driven 8x8 / 8x16 byte permutations
; ======================================================================
; new column j = XOR_k T_k[ byte k of A[(j + o_k) mod C] ]
TCOL MACRO src, dst, NC, j, o0,o1,o2,o3,o4,o5,o6,o7
    IF ((j) AND 1) EQ 0
    movzx eax, BYTE PTR [src + 8*(((j)+o0) MOD NC) + 0]
    mov   rdx, QWORD PTR [r10 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o1) MOD NC) + 1]
    xor   rdx, QWORD PTR [r10 + 2048 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o2) MOD NC) + 2]
    xor   rdx, QWORD PTR [r10 + 4096 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o3) MOD NC) + 3]
    xor   rdx, QWORD PTR [r10 + 6144 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o4) MOD NC) + 4]
    xor   rdx, QWORD PTR [r10 + 8192 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o5) MOD NC) + 5]
    xor   rdx, QWORD PTR [r10 + 10240 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o6) MOD NC) + 6]
    xor   rdx, QWORD PTR [r10 + 12288 + rax*8]
    movzx eax, BYTE PTR [src + 8*(((j)+o7) MOD NC) + 7]
    xor   rdx, QWORD PTR [r10 + 14336 + rax*8]
    mov   QWORD PTR [dst + 8*(j)], rdx
    ELSE
    movzx ecx, BYTE PTR [src + 8*(((j)+o0) MOD NC) + 0]
    mov   r8,  QWORD PTR [r10 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o1) MOD NC) + 1]
    xor   r8,  QWORD PTR [r10 + 2048 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o2) MOD NC) + 2]
    xor   r8,  QWORD PTR [r10 + 4096 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o3) MOD NC) + 3]
    xor   r8,  QWORD PTR [r10 + 6144 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o4) MOD NC) + 4]
    xor   r8,  QWORD PTR [r10 + 8192 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o5) MOD NC) + 5]
    xor   r8,  QWORD PTR [r10 + 10240 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o6) MOD NC) + 6]
    xor   r8,  QWORD PTR [r10 + 12288 + rcx*8]
    movzx ecx, BYTE PTR [src + 8*(((j)+o7) MOD NC) + 7]
    xor   r8,  QWORD PTR [r10 + 14336 + rcx*8]
    mov   QWORD PTR [dst + 8*(j)], r8
    ENDIF
ENDM

; add round constant (round number in rbx, rbx<<56 in r9)
TARK MACRO buf, NC, kind
    j = 0
    REPT NC
    IF kind EQ 0
    lea  rax, [rbx + (j SHL 4)]
    xor  QWORD PTR [buf + 8*j], rax
    ELSEIF kind EQ 1
    mov  rax, ((0Fh - j) SHL 60) OR 00FFFFFFFFFFFFFFFh
    xor  rax, r9
    xor  QWORD PTR [buf + 8*j], rax
    ELSE
    mov  rax, ((NC - 1 - j) SHL 60) OR 00F0F0F0F0F0F0F3h
    xor  rax, r9
    add  QWORD PTR [buf + 8*j], rax
    ENDIF
    j = j + 1
    ENDM
ENDM

TROUND MACRO src, dst, NC, kind, o0,o1,o2,o3,o4,o5,o6,o7
    mov  r9, rbx
    shl  r9, 56
    TARK src, NC, kind
    j = 0
    REPT NC
    TCOL src, dst, NC, j, o0,o1,o2,o3,o4,o5,o6,o7
    j = j + 1
    ENDM
    inc  ebx
ENDM

; permutation PROC on rcx = C words (in place)
TPERM MACRO name, NC, NR, kind, tbl, o0,o1,o2,o3,o4,o5,o6,o7
name PROC FRAME
    SAVE_ALL (16*NC+8)
    mov  rsi, rcx
    j = 0
    REPT NC
    mov  rax, [rsi+8*j]
    mov  [rsp+8*j], rax
    j = j + 1
    ENDM
    lea  r10, tbl
    xor  ebx, ebx
@@: TROUND rsp, rsp+8*NC, NC, kind, o0,o1,o2,o3,o4,o5,o6,o7
    TROUND rsp+8*NC, rsp, NC, kind, o0,o1,o2,o3,o4,o5,o6,o7
    cmp  ebx, NR
    jb   @B
    j = 0
    REPT NC
    mov  rax, [rsp+8*j]
    mov  [rsi+8*j], rax
    j = j + 1
    ENDM
    RESTORE_ALL (16*NC+8)
    ret
name ENDP
ENDM

TPERM crypto_gr_p8,  8, 10, 0, crypto_gr_t, 0,1,2,3,4,5,6,7
TPERM crypto_gr_q8,  8, 10, 1, crypto_gr_t, 1,3,5,7,0,2,4,6
TPERM crypto_gr_p16, 16, 14, 0, crypto_gr_t, 0,1,2,3,4,5,6,11
TPERM crypto_gr_q16, 16, 14, 1, crypto_gr_t, 1,3,5,11,0,2,4,6
TPERM crypto_ku_x8,  8, 10, 0, crypto_ku_t, 0,7,6,5,4,3,2,1
TPERM crypto_ku_a8,  8, 10, 2, crypto_ku_t, 0,7,6,5,4,3,2,1
TPERM crypto_ku_x16, 16, 14, 0, crypto_ku_t, 0,15,14,13,12,11,10,5
TPERM crypto_ku_a16, 16, 14, 2, crypto_ku_t, 0,15,14,13,12,11,10,5

; h = P(h ^ m) ^ Q(m) ^ h      (P = [CX_P1], Q = [CX_P2])
crypto_gk_compress PROC FRAME
    SAVE_ALL 264                       ; a @0, b @128
    mov  r12, rcx
    mov  r13, [r12+CX_BS]
    shr  r13, 3
    xor  ecx, ecx
@@: mov  rax, [rdx+8*rcx]
    mov  [rsp+128+8*rcx], rax
    xor  rax, [r12+CST+8*rcx]
    mov  [rsp+8*rcx], rax
    inc  ecx
    cmp  rcx, r13
    jb   @B
    lea  rcx, [rsp]
    call QWORD PTR [r12+CX_P1]
    lea  rcx, [rsp+128]
    call QWORD PTR [r12+CX_P2]
    xor  ecx, ecx
@@: mov  rax, [rsp+8*rcx]
    xor  rax, [rsp+128+8*rcx]
    xor  [r12+CST+8*rcx], rax
    inc  ecx
    cmp  rcx, r13
    jb   @B
    RESTORE_ALL 264
    ret
crypto_gk_compress ENDP

; rcx = ctx, rdx = out: h ^= P(h), write the last digest bytes
crypto_gk_omega PROC FRAME
    SAVE_ALL 138h
    mov  r12, rcx
    mov  r14, rdx
    mov  r13, [r12+CX_BS]
    lea  rsi, [r12+CST]
    lea  rdi, [rsp+20h]
    mov  rcx, r13
    rep  movsb
    lea  rcx, [rsp+20h]
    call QWORD PTR [r12+CX_P1]
    shr  r13, 3
    xor  ecx, ecx
@@: mov  rax, [rsp+20h+8*rcx]
    xor  [r12+CST+8*rcx], rax
    inc  ecx
    cmp  rcx, r13
    jb   @B
    mov  rcx, [r12+CX_P0]
    lea  rsi, [r12+CST+8*r13]
    sub  rsi, rcx
    mov  rdi, r14
    rep  movsb
    RESTORE_ALL 138h
    ret
crypto_gk_omega ENDP

; rcx = ctx, rdx = P, r8 = Q, r9 = digest bytes
crypto_gk_init PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  r12, r9
    lea  rdx, crypto_gk_compress
    mov  r8d, 64
    cmp  r12, 32
    jbe  @F
    mov  r8d, 128
@@: call crypto_hdr
    mov  [rbx+CX_P0], r12
    mov  [rbx+CX_P1], rsi
    mov  [rbx+CX_P2], rdi
    RESTORE_ALL 28h
    ret
crypto_gk_init ENDP

; Grøstl IV: digest bits, big-endian, in the last bytes of the state
crypto_gr_iv PROC
    mov  rax, [rcx+CX_P0]
    shl  eax, 3
    xchg al, ah
    shl  rax, 48
    mov  rdx, [rcx+CX_BS]
    mov  [rcx+CST+rdx-8], rax
    ret
crypto_gr_iv ENDP

GRINIT MACRO name, pp, qq, ob
name PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, pp
    lea  r8, qq
    mov  r9d, ob
    call crypto_gk_init
    mov  rcx, rbx
    call crypto_gr_iv
    add  rsp, 20h
    pop  rbx
    ret
name ENDP
ENDM
GRINIT crypto_gr224_init, crypto_gr_p8,  crypto_gr_q8,  28
GRINIT crypto_gr256_init, crypto_gr_p8,  crypto_gr_q8,  32
GRINIT crypto_gr384_init, crypto_gr_p16, crypto_gr_q16, 48
GRINIT crypto_gr512_init, crypto_gr_p16, crypto_gr_q16, 64

crypto_gr_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  edx, 8
    call crypto_pad1
    mov  rcx, [rbx+CX_BS]
    mov  rax, [rbx+CX_LEN]
    lea  rax, [rax+rcx+8]              ; ceil((len + 9) / bs)
    xor  edx, edx
    div  rcx
    bswap rax
    mov  [rbx+CX_BUF+rcx-8], rax
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_gk_compress
    mov  rcx, rbx
    mov  rdx, rsi
    call crypto_gk_omega
    RESTORE_ALL 28h
    ret
crypto_gr_final ENDP

KUINIT MACRO name, pp, qq, ob
name PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, pp
    lea  r8, qq
    mov  r9d, ob
    call crypto_gk_init
    mov  rax, [rbx+CX_BS]
    mov  [rbx+CST], rax                 ; IV: block size in bytes in the first byte
    add  rsp, 20h
    pop  rbx
    ret
name ENDP
ENDM
KUINIT crypto_ku256_init, crypto_ku_x8,  crypto_ku_a8,  32
KUINIT crypto_ku512_init, crypto_ku_x16, crypto_ku_a16, 64

crypto_ku_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  edx, 12
    call crypto_pad1
    mov  rcx, [rbx+CX_BS]
    mov  rax, [rbx+CX_LEN]
    mov  rdx, rax
    shl  rax, 3
    shr  rdx, 61
    mov  [rbx+CX_BUF+rcx-12], rax
    mov  DWORD PTR [rbx+CX_BUF+rcx-4], edx
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_gk_compress
    mov  rcx, rbx
    mov  rdx, rsi
    call crypto_gk_omega
    RESTORE_ALL 28h
    ret
crypto_ku_final ENDP

; ======================================================================
; JH (round 3, bitsliced, 42 rounds)
; ======================================================================
JHSB MACRO x0, x1, x2, x3, cm
    not  x3
    mov  rax, x2
    not  rax
    and  rax, cm
    xor  x0, rax
    mov  rdx, x0
    and  rdx, x1
    xor  rdx, cm
    mov  rax, x2
    and  rax, x3
    xor  x0, rax
    mov  rax, x1
    not  rax
    and  rax, x2
    xor  x3, rax
    mov  rax, x0
    and  rax, x2
    xor  x1, rax
    mov  rax, x3
    not  rax
    and  rax, x0
    xor  x2, rax
    mov  rax, x1
    or   rax, x3
    xor  x0, rax
    mov  rax, x1
    and  rax, x2
    xor  x3, rax
    xor  x2, rdx
    and  rdx, x0
    xor  x1, rdx
ENDM

JHLB MACRO x0, x1, x2, x3, x4, x5, x6, x7
    xor  x4, x1
    xor  x5, x2
    xor  x6, x3
    xor  x6, x0
    xor  x7, x0
    xor  x0, x5
    xor  x1, x6
    xor  x2, x7
    xor  x2, x4
    xor  x3, x4
ENDM

JHW1 MACRO x, n
    mov  rax, x
    and  rax, rcx
    shl  rax, n
    shr  x, n
    and  x, rcx
    or   x, rax
ENDM

JHWZ MACRO ro
    IF ro LT 5
    IF ro EQ 0
    mov  rcx, 5555555555555555h
    ELSEIF ro EQ 1
    mov  rcx, 3333333333333333h
    ELSEIF ro EQ 2
    mov  rcx, 0F0F0F0F0F0F0F0Fh
    ELSEIF ro EQ 3
    mov  rcx, 00FF00FF00FF00FFh
    ELSE
    mov  rcx, 0000FFFF0000FFFFh
    ENDIF
    JHW1 r9,  (1 SHL ro)
    JHW1 r11, (1 SHL ro)
    JHW1 r13, (1 SHL ro)
    JHW1 r15, (1 SHL ro)
    ELSEIF ro EQ 5
    rol  r9, 32
    rol  r11, 32
    rol  r13, 32
    rol  r15, 32
    ENDIF
ENDM

crypto_jh_compress PROC FRAME
    SAVE_ALL 280                       ; A @0, B @128, blk @256, ctx @264, group @272
    mov  [rsp+256], rdx
    mov  [rsp+264], rcx
    i = 0
    REPT 16
    mov  rax, [rcx+CST+8*i]
    IF i LT 8
    xor  rax, [rdx+8*i]
    ENDIF
    mov  [rsp+8*i], rax
    i = i + 1
    ENDM
    lea  rsi, crypto_jh_c
    lea  rdi, [rsp]
    lea  rbx, [rsp+128]
    mov  DWORD PTR [rsp+272], 6
grp:
    hl = 0
    REPT 2
    mov  r8,  [rdi+0+8*hl]
    mov  r9,  [rdi+16+8*hl]
    mov  r10, [rdi+32+8*hl]
    mov  r11, [rdi+48+8*hl]
    mov  r12, [rdi+64+8*hl]
    mov  r13, [rdi+80+8*hl]
    mov  r14, [rdi+96+8*hl]
    mov  r15, [rdi+112+8*hl]
    ro = 0
    REPT 7
    JHSB r8, r10, r12, r14, <QWORD PTR [rsi + 32*ro + 8*hl]>
    JHSB r9, r11, r13, r15, <QWORD PTR [rsi + 32*ro + 16 + 8*hl]>
    JHLB r8, r10, r12, r14, r9, r11, r13, r15
    JHWZ ro
    ro = ro + 1
    ENDM
    mov  [rbx+0+8*hl],   r8
    mov  [rbx+32+8*hl],  r10
    mov  [rbx+64+8*hl],  r12
    mov  [rbx+96+8*hl],  r14
    mov  [rbx+16+8*(1-hl)],  r9
    mov  [rbx+48+8*(1-hl)],  r11
    mov  [rbx+80+8*(1-hl)],  r13
    mov  [rbx+112+8*(1-hl)], r15
    hl = hl + 1
    ENDM
    add  rsi, 224
    xchg rdi, rbx
    dec  DWORD PTR [rsp+272]
    jnz  grp
    mov  rcx, [rsp+264]
    mov  rdx, [rsp+256]
    i = 0
    REPT 16
    mov  rax, [rsp+8*i]
    IF i GE 8
    xor  rax, [rdx+8*(i-8)]
    ENDIF
    mov  [rcx+CST+8*i], rax
    i = i + 1
    ENDM
    RESTORE_ALL 280
    ret
crypto_jh_compress ENDP

; rcx = ctx, rdx = IV, r8 = digest bytes
crypto_jh_init PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    lea  rdx, crypto_jh_compress
    mov  r8d, 64
    call crypto_hdr
    mov  [rbx+CX_P0], rdi
    i = 0
    REPT 8
    movdqu xmm0, [rsi+16*i]
    movdqu [rbx+CST+16*i], xmm0
    i = i + 1
    ENDM
    RESTORE_ALL 28h
    ret
crypto_jh_init ENDP
crypto_jh224_init PROC
    lea  rdx, crypto_jh_iv224
    mov  r8d, 28
    jmp  crypto_jh_init
crypto_jh224_init ENDP
crypto_jh256_init PROC
    lea  rdx, crypto_jh_iv256
    mov  r8d, 32
    jmp  crypto_jh_init
crypto_jh256_init ENDP
crypto_jh384_init PROC
    lea  rdx, crypto_jh_iv384
    mov  r8d, 48
    jmp  crypto_jh_init
crypto_jh384_init ENDP
crypto_jh512_init PROC
    lea  rdx, crypto_jh_iv512
    mov  r8d, 64
    jmp  crypto_jh_init
crypto_jh512_init ENDP

crypto_jh_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  r13, [rbx+CX_N]
    lea  rdi, [rbx+CX_BUF+r13]
    mov  BYTE PTR [rdi], 80h
    inc  rdi
    mov  ecx, 63
    sub  rcx, r13
    xor  eax, eax
    rep  stosb
    test r13, r13
    jz   lenblk
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_jh_compress
    lea  rdi, [rbx+CX_BUF]
    mov  ecx, 64
    xor  eax, eax
    rep  stosb
lenblk:
    mov  rax, [rbx+CX_LEN]
    mov  rdx, rax
    shl  rax, 3
    shr  rdx, 61
    bswap rax
    bswap rdx
    mov  [rbx+CX_BUF+56], rax
    mov  [rbx+CX_BUF+48], rdx
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call crypto_jh_compress
    mov  rcx, [rbx+CX_P0]
    lea  rsi, [rbx+CST+128]
    sub  rsi, rcx
    mov  rdi, r12
    rep  movsb
    RESTORE_ALL 28h
    ret
crypto_jh_final ENDP

; ======================================================================
; LSH-256 / LSH-512 (KS X 3262)
; ======================================================================
; one step: src -> dst (word permutation folded into the stores), rbp = step constants
LSHSTEP MACRO W, src, dst, msg, ra_, be
    LOCAL l
    l = 0
    REPT 8
    IF W EQ 4
    IF (l AND 1) EQ 0
    LSHPAIR eax, edx, DWORD PTR, 4, src, dst, msg, ra_, be, l
    ELSE
    LSHPAIR ecx, r8d, DWORD PTR, 4, src, dst, msg, ra_, be, l
    ENDIF
    ELSE
    IF (l AND 1) EQ 0
    LSHPAIR rax, rdx, QWORD PTR, 8, src, dst, msg, ra_, be, l
    ELSE
    LSHPAIR rcx, r8, QWORD PTR, 8, src, dst, msg, ra_, be, l
    ENDIF
    ENDIF
    l = l + 1
    ENDM
ENDM

LSHINV MACRO k
    IF k EQ 0
    EXITM <9>
    ELSEIF k EQ 1
    EXITM <10>
    ELSEIF k EQ 2
    EXITM <8>
    ELSEIF k EQ 3
    EXITM <11>
    ELSEIF k EQ 4
    EXITM <1>
    ELSEIF k EQ 5
    EXITM <2>
    ELSEIF k EQ 6
    EXITM <0>
    ELSEIF k EQ 7
    EXITM <3>
    ELSEIF k EQ 8
    EXITM <12>
    ELSEIF k EQ 9
    EXITM <15>
    ELSEIF k EQ 10
    EXITM <14>
    ELSEIF k EQ 11
    EXITM <13>
    ELSEIF k EQ 12
    EXITM <4>
    ELSEIF k EQ 13
    EXITM <7>
    ELSEIF k EQ 14
    EXITM <6>
    ELSE
    EXITM <5>
    ENDIF
ENDM

LSHPAIR MACRO X, Y, PT, W, src, dst, msg, ra_, be, l
    LOCAL ga, ix, iy
    IF W EQ 4
    ga = ((l) AND 3) * 8
    IF (l) GE 4
    ga = (7 - (l)) * 8
    ENDIF
    ELSE
    IF (l) LT 4
    ga = (l) * 16
    ELSE
    ga = ((l) - 4) * 16 + 8
    ENDIF
    ENDIF
    ix = LSHINV(l)
    iy = LSHINV((l)+8)
    mov  X, PT [src + W*(l)]
    xor  X, PT [msg + W*(l)]
    mov  Y, PT [src + W*((l)+8)]
    xor  Y, PT [msg + W*((l)+8)]
    add  X, Y
    rol  X, ra_
    xor  X, PT [rbp + W*(l)]
    add  Y, X
    rol  Y, be
    add  X, Y
    IF ga NE 0
    rol  Y, ga
    ENDIF
    mov  PT [dst + W*ix], X
    mov  PT [dst + W*iy], Y
ENDM

; dst[l] = add[l] + dst[tau(l)]   tau = 3,2,0,1 | 7,4,5,6 (per 8-word half)
LSHEXP MACRO W, PT, dst, src2, a0, a1, a2, a3
    LOCAL g
    g = 0
    REPT 4
    mov  a0, PT [dst + W*(g+0)]
    mov  a1, PT [dst + W*(g+1)]
    mov  a2, PT [dst + W*(g+2)]
    mov  a3, PT [dst + W*(g+3)]
    IF (g AND 4) EQ 0
    add  a3, PT [src2 + W*(g+0)]
    add  a2, PT [src2 + W*(g+1)]
    add  a0, PT [src2 + W*(g+2)]
    add  a1, PT [src2 + W*(g+3)]
    mov  PT [dst + W*(g+0)], a3
    mov  PT [dst + W*(g+1)], a2
    mov  PT [dst + W*(g+2)], a0
    mov  PT [dst + W*(g+3)], a1
    ELSE
    add  a3, PT [src2 + W*(g+0)]
    add  a0, PT [src2 + W*(g+1)]
    add  a1, PT [src2 + W*(g+2)]
    add  a2, PT [src2 + W*(g+3)]
    mov  PT [dst + W*(g+0)], a3
    mov  PT [dst + W*(g+1)], a0
    mov  PT [dst + W*(g+2)], a1
    mov  PT [dst + W*(g+3)], a2
    ENDIF
    g = g + 4
    ENDM
ENDM

; frame: Me @0, Mo @16W, A @32W, B @48W  (W = word bytes)
LSHCOMP MACRO name, W, PT, NIT, sc, ae, be, ao, bo, a0, a1, a2, a3
name PROC FRAME
    SAVE_ALL (64*W+8)
    mov  r12, rcx
    i = 0
    REPT (2*W)
    movdqu xmm0, [rdx+16*i]
    movdqu [rsp+16*i], xmm0
    i = i + 1
    ENDM
    i = 0
    REPT W
    movdqu xmm0, [r12+CST+16*i]
    movdqu [rsp+32*W+16*i], xmm0
    i = i + 1
    ENDM
    lea  rbp, sc
    LSHSTEP W, rsp+32*W, rsp+48*W, rsp, ae, be
    add  rbp, 8*W
    LSHSTEP W, rsp+48*W, rsp+32*W, rsp+16*W, ao, bo
    add  rbp, 8*W
    mov  r13d, NIT
@@: LSHEXP W, PT, rsp, rsp+16*W, a0, a1, a2, a3
    LSHSTEP W, rsp+32*W, rsp+48*W, rsp, ae, be
    add  rbp, 8*W
    LSHEXP W, PT, rsp+16*W, rsp, a0, a1, a2, a3
    LSHSTEP W, rsp+48*W, rsp+32*W, rsp+16*W, ao, bo
    add  rbp, 8*W
    dec  r13d
    jnz  @B
    LSHEXP W, PT, rsp, rsp+16*W, a0, a1, a2, a3
    i = 0
    REPT 16
    mov  a0, PT [rsp+32*W+W*i]
    xor  a0, PT [rsp+W*i]
    mov  PT [r12+CST+W*i], a0
    i = i + 1
    ENDM
    RESTORE_ALL (64*W+8)
    ret
name ENDP
ENDM

LSHCOMP crypto_lsh256_compress, 4, DWORD PTR, 12, crypto_lsh_sc256, 29, 1, 5, 17, eax, ecx, edx, r8d
LSHCOMP crypto_lsh512_compress, 8, QWORD PTR, 13, crypto_lsh_sc512, 23, 59, 7, 3, rax, rcx, rdx, r8

crypto_lsh256_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, crypto_lsh256_compress
    mov  r8d, 128
    call crypto_hdr
    mov  QWORD PTR [rbx+CX_P0], 32
    mov  QWORD PTR [rbx+CX_P1], 4
    i = 0
    REPT 4
    movdqu xmm0, XMMWORD PTR crypto_lsh_iv256[16*i]
    movdqu [rbx+CST+16*i], xmm0
    i = i + 1
    ENDM
    add  rsp, 20h
    pop  rbx
    ret
crypto_lsh256_init ENDP

crypto_lsh512_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rdx, crypto_lsh512_compress
    mov  r8d, 256
    call crypto_hdr
    mov  QWORD PTR [rbx+CX_P0], 64
    mov  QWORD PTR [rbx+CX_P1], 8
    i = 0
    REPT 8
    movdqu xmm0, XMMWORD PTR crypto_lsh_iv512[16*i]
    movdqu [rbx+CST+16*i], xmm0
    i = i + 1
    ENDM
    add  rsp, 20h
    pop  rbx
    ret
crypto_lsh512_init ENDP

; output word l = cv[l] ^ cv[l+8]
crypto_lsh_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    xor  edx, edx
    call crypto_pad1
    mov  rcx, rbx
    lea  rdx, [rbx+CX_BUF]
    call QWORD PTR [rbx+CX_FN]
    mov  rcx, [rbx+CX_P0]              ; digest bytes = 8 words
    lea  rdx, [rbx+CST]
    lea  r9, [rdx+rcx]
    xor  r8d, r8d
@@: mov  al, [rdx+r8]
    xor  al, [r9+r8]
    mov  [rsi+r8], al
    inc  r8
    cmp  r8, rcx
    jb   @B
    RESTORE_ALL 28h
    ret
crypto_lsh_final ENDP

; ======================================================================
; Ascon-Hash256 / Ascon-XOF128 (NIST SP 800-232)
; ======================================================================
ASCR MACRO rcon
    xor  r10, rcon
    xor  r8, r12
    xor  r12, r11
    xor  r10, r9
    mov  rax, r8
    not  rax
    and  rax, r9
    mov  rbx, r9
    not  rbx
    and  rbx, r10
    mov  rcx, r10
    not  rcx
    and  rcx, r11
    mov  rdx, r11
    not  rdx
    and  rdx, r12
    mov  rsi, r12
    not  rsi
    and  rsi, r8
    xor  r8, rbx
    xor  r9, rcx
    xor  r10, rdx
    xor  r11, rsi
    xor  r12, rax
    xor  r9, r8
    xor  r8, r12
    xor  r11, r10
    not  r10
    mov  rax, r8
    ror  rax, 19
    mov  rbx, r8
    ror  rbx, 28
    xor  r8, rax
    xor  r8, rbx
    mov  rax, r9
    ror  rax, 61
    mov  rbx, r9
    ror  rbx, 39
    xor  r9, rax
    xor  r9, rbx
    mov  rax, r10
    ror  rax, 1
    mov  rbx, r10
    ror  rbx, 6
    xor  r10, rax
    xor  r10, rbx
    mov  rax, r11
    ror  rax, 10
    mov  rbx, r11
    ror  rbx, 17
    xor  r11, rax
    xor  r11, rbx
    mov  rax, r12
    ror  rax, 7
    mov  rbx, r12
    ror  rbx, 41
    xor  r12, rax
    xor  r12, rbx
ENDM

; p12 on rcx = 5-word state
crypto_asc_p12 PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    push rsi
    .pushreg rsi
    push r12
    .pushreg r12
    .endprolog
    mov  rdi, rcx
    mov  r8,  [rcx]
    mov  r9,  [rcx+8]
    mov  r10, [rcx+16]
    mov  r11, [rcx+24]
    mov  r12, [rcx+32]
    ASCR 0f0h
    ASCR 0e1h
    ASCR 0d2h
    ASCR 0c3h
    ASCR 0b4h
    ASCR 0a5h
    ASCR 096h
    ASCR 087h
    ASCR 078h
    ASCR 069h
    ASCR 05ah
    ASCR 04bh
    mov  [rdi],    r8
    mov  [rdi+8],  r9
    mov  [rdi+16], r10
    mov  [rdi+24], r11
    mov  [rdi+32], r12
    pop  r12
    pop  rsi
    pop  rdi
    pop  rbx
    ret
crypto_asc_p12 ENDP

crypto_asc_compress PROC
    mov  rax, [rdx]
    xor  [rcx+CST], rax
    lea  rcx, [rcx+CST]
    jmp  crypto_asc_p12
crypto_asc_compress ENDP

; rcx = ctx, rdx = IV word
crypto_asc_init PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    sub  rsp, 28h
    .allocstack 28h
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    lea  rdx, crypto_asc_compress
    mov  r8d, 8
    call crypto_hdr
    mov  QWORD PTR [rbx+CX_P0], 32
    mov  [rbx+CST], rdi
    lea  rcx, [rbx+CST]
    call crypto_asc_p12
    add  rsp, 28h
    pop  rdi
    pop  rbx
    ret
crypto_asc_init ENDP
crypto_asch_init PROC
    mov  rdx, 0000080100CC0002h
    jmp  crypto_asc_init
crypto_asch_init ENDP
crypto_ascx_init PROC
    mov  rdx, 0000080000CC0003h
    jmp  crypto_asc_init
crypto_ascx_init ENDP

crypto_asc_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  rcx, [rbx+CX_N]
    lea  rdi, [rbx+CX_BUF+rcx]
    mov  BYTE PTR [rdi], 1
    inc  rdi
    neg  rcx
    add  rcx, 7
    xor  eax, eax
    rep  stosb
    mov  rax, [rbx+CX_BUF]
    xor  [rbx+CST], rax
    mov  r13d, 4
@@: lea  rcx, [rbx+CST]
    call crypto_asc_p12
    mov  rax, [rbx+CST]
    mov  [r12], rax
    add  r12, 8
    dec  r13d
    jnz  @B
    RESTORE_ALL 28h
    ret
crypto_asc_final ENDP

; ======================================================================
; tables
; ======================================================================
.const
n_wp        BYTE "Whirlpool",0
n_sb256     BYTE "Streebog-256",0
n_sb512     BYTE "Streebog-512",0
n_sm3       BYTE "SM3",0
n_sk256     BYTE "Skein-256-256",0
n_sk512_256 BYTE "Skein-512-256",0
n_sk512     BYTE "Skein-512-512",0
n_sk1024    BYTE "Skein-1024-1024",0
n_gr224     BYTE "Gr",0C3h,0B8h,"stl-224",0
n_gr256     BYTE "Gr",0C3h,0B8h,"stl-256",0
n_gr384     BYTE "Gr",0C3h,0B8h,"stl-384",0
n_gr512     BYTE "Gr",0C3h,0B8h,"stl-512",0
n_jh224     BYTE "JH-224",0
n_jh256     BYTE "JH-256",0
n_jh384     BYTE "JH-384",0
n_jh512     BYTE "JH-512",0
n_ku256     BYTE "Kupyna-256",0
n_ku512     BYTE "Kupyna-512",0
n_lsh256    BYTE "LSH-256-256",0
n_lsh512    BYTE "LSH-512-512",0
n_asch      BYTE "Ascon-Hash256",0
n_ascx      BYTE "Ascon-XOF128",0

ALIGN 8
crypto_table \
ALGO <OFFSET n_wp,        CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_wp_init,        OFFSET crypto_upd, OFFSET crypto_wp_final>
ALGO <OFFSET n_sb256,     CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_sb256_init,     OFFSET crypto_upd, OFFSET crypto_sb_final>
ALGO <OFFSET n_sb512,     CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_sb512_init,     OFFSET crypto_upd, OFFSET crypto_sb_final>
ALGO <OFFSET n_sm3,       CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_sm3_init,       OFFSET crypto_upd, OFFSET crypto_sm3_final>
ALGO <OFFSET n_sk256,     CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_sk256_init,     OFFSET crypto_upd, OFFSET crypto_sk_final>
ALGO <OFFSET n_sk512_256, CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_sk512_256_init, OFFSET crypto_upd, OFFSET crypto_sk_final>
ALGO <OFFSET n_sk512,     CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_sk512_init,     OFFSET crypto_upd, OFFSET crypto_sk_final>
ALGO <OFFSET n_sk1024,    CAT_CRYPTO, 128, CTX_SZ, 0, OFFSET crypto_sk1024_init,    OFFSET crypto_upd, OFFSET crypto_sk_final>
ALGO <OFFSET n_gr224,     CAT_CRYPTO, 28,  CTX_SZ, 0, OFFSET crypto_gr224_init,     OFFSET crypto_upd, OFFSET crypto_gr_final>
ALGO <OFFSET n_gr256,     CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_gr256_init,     OFFSET crypto_upd, OFFSET crypto_gr_final>
ALGO <OFFSET n_gr384,     CAT_CRYPTO, 48,  CTX_SZ, 0, OFFSET crypto_gr384_init,     OFFSET crypto_upd, OFFSET crypto_gr_final>
ALGO <OFFSET n_gr512,     CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_gr512_init,     OFFSET crypto_upd, OFFSET crypto_gr_final>
ALGO <OFFSET n_jh224,     CAT_CRYPTO, 28,  CTX_SZ, 0, OFFSET crypto_jh224_init,     OFFSET crypto_upd, OFFSET crypto_jh_final>
ALGO <OFFSET n_jh256,     CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_jh256_init,     OFFSET crypto_upd, OFFSET crypto_jh_final>
ALGO <OFFSET n_jh384,     CAT_CRYPTO, 48,  CTX_SZ, 0, OFFSET crypto_jh384_init,     OFFSET crypto_upd, OFFSET crypto_jh_final>
ALGO <OFFSET n_jh512,     CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_jh512_init,     OFFSET crypto_upd, OFFSET crypto_jh_final>
ALGO <OFFSET n_ku256,     CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_ku256_init,     OFFSET crypto_upd, OFFSET crypto_ku_final>
ALGO <OFFSET n_ku512,     CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_ku512_init,     OFFSET crypto_upd, OFFSET crypto_ku_final>
ALGO <OFFSET n_lsh256,    CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_lsh256_init,    OFFSET crypto_upd, OFFSET crypto_lsh_final>
ALGO <OFFSET n_lsh512,    CAT_CRYPTO, 64,  CTX_SZ, 0, OFFSET crypto_lsh512_init,    OFFSET crypto_upd, OFFSET crypto_lsh_final>
ALGO <OFFSET n_asch,      CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_asch_init,      OFFSET crypto_upd, OFFSET crypto_asc_final>
ALGO <OFFSET n_ascx,      CAT_CRYPTO, 32,  CTX_SZ, 0, OFFSET crypto_ascx_init,      OFFSET crypto_upd, OFFSET crypto_asc_final>  ; XOF, fixed 256-bit output
crypto_table_end LABEL BYTE
crypto_count DWORD (crypto_table_end - crypto_table) / SIZEOF ALGO

; Known answers (crypto_vec.inc):
;   Whirlpool: ISO/NESSIE ("", "abc", 1M 'a'); Streebog: RFC 6986 M1/M2 (+ "", 1M 'a' via BouncyCastle);
;   SM3: GB/T 32905 ("abc", "abcd"x16) + "" ; Skein 1.3: KAT-style FF / FF FE .. messages;
;   Grøstl / JH: round-3 ShortMsgKAT (Len 0, 8, 512, 1024, 2040); Kupyna: DSTU 7564 examples;
;   LSH: KISA vectors (Crypto++ TestVectors); Ascon: SP 800-232 KAT ("").
;   Long inputs that have no published answer were computed with BouncyCastle 2.6 (Streebog,
;   SM3, Skein, Kupyna, Ascon) or with an offline reference validated against the KATs (Grøstl, JH, LSH).
INCLUDE crypto_vec.inc
crypto_nvec DWORD (crypto_vecs_end - crypto_vecs) / SIZEOF VEC
END
