; HASHGEN-MASM family "fast" - Austin Appleby's Murmur hashes (smhasher reference), seed 0.
;   MurmurHash1 / MurmurHash2 / MurmurHash64A: need the length up front -> HFBUF one-shot
;   MurmurHash2A, MurmurHash3 x86_32 / x86_128 / x64_128: streaming

MM1_M  EQU 0C6A4A793h - 100000000h
MM2_M  EQU 5BD1E995h
MM64_M EQU 0C6A4A7935BD1E995h
FM32_A EQU 85EBCA6Bh - 100000000h
FM32_B EQU 0C2B2AE35h - 100000000h

; dst = little-endian value of n bytes at p (n register is destroyed; tmp is a 64-bit scratch)
LDTAIL MACRO dst, p, n, tmp
    xor  dst, dst
@@: test n, n
    jz   @F
    dec  n
    shl  dst, 8
    movzx tmp, BYTE PTR [p+n]
    or   dst, tmp
    jmp  @B
@@:
ENDM

FMIX32 MACRO hh, tt
    mov  tt, hh
    shr  tt, 16
    xor  hh, tt
    imul hh, hh, FM32_A
    mov  tt, hh
    shr  tt, 13
    xor  hh, tt
    imul hh, hh, FM32_B
    mov  tt, hh
    shr  tt, 16
    xor  hh, tt
ENDM

; FMIX64 h, t, c  (c = scratch for the constants)
FMIX64 MACRO hh, tt, cc
    mov  tt, hh
    shr  tt, 33
    xor  hh, tt
    mov  cc, 0FF51AFD7ED558CCDh
    imul hh, cc
    mov  tt, hh
    shr  tt, 33
    xor  hh, tt
    mov  cc, 0C4CEB9FE1A85EC53h
    imul hh, cc
    mov  tt, hh
    shr  tt, 33
    xor  hh, tt
ENDM

.code
;------------------------------------------------------------------ MurmurHash1 (rcx=p, rdx=len) -> eax
fast_mm1_core PROC
    mov  r8, rcx
    mov  r9, rdx
    imul eax, r9d, MM1_M
@@: cmp  r9, 4
    jb   @F
    add  eax, [r8]
    imul eax, eax, MM1_M
    mov  edx, eax
    shr  edx, 16
    xor  eax, edx
    add  r8, 4
    sub  r9, 4
    jmp  @B
@@: test r9, r9
    jz   fin
    LDTAIL rdx, r8, r9, r10
    add  eax, edx
    imul eax, eax, MM1_M
    mov  edx, eax
    shr  edx, 16
    xor  eax, edx
fin:imul eax, eax, MM1_M
    mov  edx, eax
    shr  edx, 10
    xor  eax, edx
    imul eax, eax, MM1_M
    mov  edx, eax
    shr  edx, 17
    xor  eax, edx
    ret
fast_mm1_core ENDP
FAST_ONESHOT fast_mm1_fin, fast_mm1_core, 32

;------------------------------------------------------------------ MurmurHash2
fast_mm2_core PROC
    mov  r8, rcx
    mov  r9, rdx
    mov  eax, r9d
@@: cmp  r9, 4
    jb   @F
    imul edx, DWORD PTR [r8], MM2_M
    mov  r10d, edx
    shr  r10d, 24
    xor  edx, r10d
    imul edx, edx, MM2_M
    imul eax, eax, MM2_M
    xor  eax, edx
    add  r8, 4
    sub  r9, 4
    jmp  @B
@@: test r9, r9
    jz   fin
    LDTAIL rdx, r8, r9, r10
    xor  eax, edx
    imul eax, eax, MM2_M
fin:mov  edx, eax
    shr  edx, 13
    xor  eax, edx
    imul eax, eax, MM2_M
    mov  edx, eax
    shr  edx, 15
    xor  eax, edx
    ret
fast_mm2_core ENDP
FAST_ONESHOT fast_mm2_fin, fast_mm2_core, 32

;------------------------------------------------------------------ MurmurHash64A
fast_mm64a_core PROC
    mov  r8, rcx
    mov  r9, rdx
    mov  r10, MM64_M
    mov  rax, r9
    imul rax, r10
@@: cmp  r9, 8
    jb   @F
    mov  rdx, [r8]
    imul rdx, r10
    mov  r11, rdx
    shr  r11, 47
    xor  rdx, r11
    imul rdx, r10
    xor  rax, rdx
    imul rax, r10
    add  r8, 8
    sub  r9, 8
    jmp  @B
@@: test r9, r9
    jz   fin
    LDTAIL rdx, r8, r9, r11
    xor  rax, rdx
    imul rax, r10
fin:mov  rdx, rax
    shr  rdx, 47
    xor  rax, rdx
    imul rax, r10
    mov  rdx, rax
    shr  rdx, 47
    xor  rax, rdx
    ret
fast_mm64a_core ENDP
FAST_ONESHOT fast_mm64a_fin, fast_mm64a_core, 64

;------------------------------------------------------------------ MurmurHash2A (streaming)
; ctx: +0 h, +8 total, +16 buflen, +24 buf[4]
MMIX MACRO hh, kk, tt
    imul kk, kk, MM2_M
    mov  tt, kk
    shr  tt, 24
    xor  kk, tt
    imul kk, kk, MM2_M
    imul hh, hh, MM2_M
    xor  hh, kk
ENDM

fast_mm2a_init PROC
    xor  eax, eax
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rax
    ret
fast_mm2a_init ENDP

fast_mm2a_blk PROC
    mov  eax, [rcx]
@@: mov  r9d, [rdx]
    MMIX eax, r9d, r10d
    add  rdx, 4
    dec  r8
    jnz  @B
    mov  [rcx], eax
    ret
fast_mm2a_blk ENDP

FAST_UPD fast_mm2a_upd, fast_mm2a_blk, 4, 2, 24, 16, 8, 0, 0

fast_mm2a_fin PROC
    mov  r11, rdx
    mov  eax, [rcx]
    mov  r8, [rcx+16]
    lea  r9, [rcx+24]
    LDTAIL rdx, r9, r8, r10
    MMIX eax, edx, r10d
    mov  edx, [rcx+8]
    MMIX eax, edx, r10d
    mov  edx, eax
    shr  edx, 13
    xor  eax, edx
    imul eax, eax, MM2_M
    mov  edx, eax
    shr  edx, 15
    xor  eax, edx
    bswap eax
    mov  [r11], eax
    ret
fast_mm2a_fin ENDP

;------------------------------------------------------------------ MurmurHash3 x86_32 (streaming)
; ctx: +0 h, +8 total, +16 buflen, +24 buf[4]
MM3_C1 EQU 0CC9E2D51h - 100000000h
MM3_C2 EQU 1B873593h

fast_mm3a_blk PROC
    mov  eax, [rcx]
@@: imul r9d, DWORD PTR [rdx], MM3_C1
    rol  r9d, 15
    imul r9d, r9d, MM3_C2
    xor  eax, r9d
    rol  eax, 13
    lea  eax, [rax+rax*4-19AB949Ch]     ; h*5 + 0xe6546b64
    add  rdx, 4
    dec  r8
    jnz  @B
    mov  [rcx], eax
    ret
fast_mm3a_blk ENDP

FAST_UPD fast_mm3a_upd, fast_mm3a_blk, 4, 2, 24, 16, 8, 0, 0

fast_mm3a_fin PROC
    mov  r11, rdx
    mov  eax, [rcx]
    mov  r8, [rcx+16]
    test r8, r8
    jz   notail
    lea  r9, [rcx+24]
    LDTAIL rdx, r9, r8, r10
    imul edx, edx, MM3_C1
    rol  edx, 15
    imul edx, edx, MM3_C2
    xor  eax, edx
notail:
    xor  eax, [rcx+8]
    FMIX32 eax, edx
    bswap eax
    mov  [r11], eax
    ret
fast_mm3a_fin ENDP

;------------------------------------------------------------------ MurmurHash3 x86_128 (streaming)
; ctx: +0 h1..h4 dword, +16 total, +24 buflen, +32 buf[16]
M3B_C1 EQU 239B961Bh
M3B_C2 EQU 0AB0E9789h - 100000000h
M3B_C3 EQU 38B34AE5h
M3B_C4 EQU 0A1E38B93h - 100000000h

fast_mm3_init32 PROC                    ; zero 64 bytes (h's, total, buflen) - shared by Murmur3 rows
    xor  eax, eax
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rax
    mov  [rcx+24], rax
    ret
fast_mm3_init32 ENDP

fast_mm3b_blk PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  eax, [rcx]
    mov  r9d, [rcx+4]
    mov  r10d, [rcx+8]
    mov  r11d, [rcx+12]
@@: imul ebx, DWORD PTR [rdx], M3B_C1
    rol  ebx, 15
    imul ebx, ebx, M3B_C2
    xor  eax, ebx
    rol  eax, 19
    add  eax, r9d
    lea  eax, [rax+rax*4+561CCD1Bh]
    imul ebx, DWORD PTR [rdx+4], M3B_C2
    rol  ebx, 16
    imul ebx, ebx, M3B_C3
    xor  r9d, ebx
    rol  r9d, 17
    add  r9d, r10d
    lea  r9d, [r9+r9*4+0BCAA747h]
    imul ebx, DWORD PTR [rdx+8], M3B_C3
    rol  ebx, 17
    imul ebx, ebx, M3B_C4
    xor  r10d, ebx
    rol  r10d, 15
    add  r10d, r11d
    lea  r10d, [r10+r10*4-6932E3CBh]    ; +0x96cd1c35
    imul ebx, DWORD PTR [rdx+12], M3B_C4
    rol  ebx, 18
    imul ebx, ebx, M3B_C1
    xor  r11d, ebx
    rol  r11d, 13
    add  r11d, eax
    lea  r11d, [r11+r11*4+32AC3B17h]
    add  rdx, 16
    dec  r8
    jnz  @B
    mov  [rcx], eax
    mov  [rcx+4], r9d
    mov  [rcx+8], r10d
    mov  [rcx+12], r11d
    pop  rbx
    ret
fast_mm3b_blk ENDP

FAST_UPD fast_mm3b_upd, fast_mm3b_blk, 16, 4, 32, 24, 16, 0, 0

; copy buflen (<16) tail bytes at rcx+32 to a zero-padded 16-byte block at [rsp+..]: macro for fins
TAIL16 MACRO dst
    pxor xmm0, xmm0
    movdqu XMMWORD PTR [dst], xmm0
    lea  rsi, [rbx+32]
    lea  rdi, [dst]
    mov  rcx, [rbx+24]
    rep  movsb
ENDM

fast_mm3b_fin PROC FRAME
    SAVE_ALL 18h
    mov  rbx, rcx
    mov  r15, rdx
    TAIL16 rsp
    mov  eax, [rbx]
    mov  r9d, [rbx+4]
    mov  r10d, [rbx+8]
    mov  r11d, [rbx+12]
    mov  r8, [rbx+24]
    cmp  r8, 12
    jbe  @F
    imul edx, DWORD PTR [rsp+12], M3B_C4
    rol  edx, 18
    imul edx, edx, M3B_C1
    xor  r11d, edx
@@: cmp  r8, 8
    jbe  @F
    imul edx, DWORD PTR [rsp+8], M3B_C3
    rol  edx, 17
    imul edx, edx, M3B_C4
    xor  r10d, edx
@@: cmp  r8, 4
    jbe  @F
    imul edx, DWORD PTR [rsp+4], M3B_C2
    rol  edx, 16
    imul edx, edx, M3B_C3
    xor  r9d, edx
@@: test r8, r8
    jz   @F
    imul edx, DWORD PTR [rsp], M3B_C1
    rol  edx, 15
    imul edx, edx, M3B_C2
    xor  eax, edx
@@: mov  edx, [rbx+16]
    xor  eax, edx
    xor  r9d, edx
    xor  r10d, edx
    xor  r11d, edx
    add  eax, r9d
    add  eax, r10d
    add  eax, r11d
    add  r9d, eax
    add  r10d, eax
    add  r11d, eax
    FMIX32 eax, edx
    FMIX32 r9d, edx
    FMIX32 r10d, edx
    FMIX32 r11d, edx
    add  eax, r9d
    add  eax, r10d
    add  eax, r11d
    add  r9d, eax
    add  r10d, eax
    add  r11d, eax
    bswap eax
    bswap r9d
    bswap r10d
    bswap r11d
    mov  [r15], r11d
    mov  [r15+4], r10d
    mov  [r15+8], r9d
    mov  [r15+12], eax
    RESTORE_ALL 18h
    ret
fast_mm3b_fin ENDP

;------------------------------------------------------------------ MurmurHash3 x64_128 (streaming)
; ctx: +0 h1, +8 h2, +16 total, +24 buflen, +32 buf[16]
fast_mm3c_blk PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, 87C37B91114253D5h
    mov  rsi, 4CF5AD432745937Fh
@@: mov  rax, [rdx]
    imul rax, r11
    rol  rax, 31
    imul rax, rsi
    xor  r9, rax
    rol  r9, 27
    add  r9, r10
    lea  r9, [r9+r9*4+52DCE729h]
    mov  rax, [rdx+8]
    imul rax, rsi
    rol  rax, 33
    imul rax, r11
    xor  r10, rax
    rol  r10, 31
    add  r10, r9
    lea  r10, [r10+r10*4+38495AB5h]
    add  rdx, 16
    dec  r8
    jnz  @B
    mov  [rcx], r9
    mov  [rcx+8], r10
    pop  rsi
    pop  rbx
    ret
fast_mm3c_blk ENDP

FAST_UPD fast_mm3c_upd, fast_mm3c_blk, 16, 4, 32, 24, 16, 0, 0

fast_mm3c_fin PROC FRAME
    SAVE_ALL 18h
    mov  rbx, rcx
    mov  r15, rdx
    TAIL16 rsp
    mov  r9, [rbx]
    mov  r10, [rbx+8]
    mov  r11, 87C37B91114253D5h
    mov  r12, 4CF5AD432745937Fh
    mov  r8, [rbx+24]
    cmp  r8, 8
    jbe  @F
    mov  rax, [rsp+8]
    imul rax, r12
    rol  rax, 33
    imul rax, r11
    xor  r10, rax
@@: test r8, r8
    jz   @F
    mov  rax, [rsp]
    imul rax, r11
    rol  rax, 31
    imul rax, r12
    xor  r9, rax
@@: mov  rax, [rbx+16]
    xor  r9, rax
    xor  r10, rax
    add  r9, r10
    add  r10, r9
    FMIX64 r9, rax, rdx
    FMIX64 r10, rax, rdx
    add  r9, r10
    add  r10, r9
    bswap r9
    bswap r10
    mov  [r15], r10
    mov  [r15+8], r9
    RESTORE_ALL 18h
    ret
fast_mm3c_fin ENDP
