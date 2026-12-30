; HASHGEN-MASM family "fast" - one-shot multiply-mix hashes (HFBUF buffered), all seed 0:
;   wyhash (final4, default secret _wyp), rapidhash (v1, rapidhash_withSeed(.., 0)),
;   komihash (v5), MUM hash (v3, exact 64x64->128 products as on 64-bit GCC targets),
;   PengyHash (v0.2), FastHash32/64, aHash (fallback, see below)
; Every core: rcx = p, rdx = len -> rax.

WY_S0 EQU 0A0761D6478BD642Fh
WY_S1 EQU 0E7037ED1A0B428DBh
WY_S2 EQU 08EBC6AF09C88C6E3h
WY_S3 EQU 0589965CC75374CC3h
RP_S0 EQU 2D358DCCAA6C78A5h
RP_S1 EQU 8BB84B93962EACC9h
RP_S2 EQU 4B33A62ED433D4A3h

.const
ALIGN 8
fast_mum_primes QWORD 9EBDCAE10D981691h, 32B9B9B97A27AC7Dh, 29B5584D83D35BBDh, 4B04E0E61401255Fh
                QWORD 25E8F7B1F1C9D027h, 80D4C8C000F3E881h, 0BD1255431904B9DDh, 8A3BD4485EEE6D81h

.code
; dst = mix(x ^ k1, y ^ k2) where x,y loaded from memory: rax/rdx clobbered
WYMIX_M MACRO dst, m1, k1, m2, k2
    mov  rax, [m1]
    xor  rax, k1
    mov  rdx, [m2]
    xor  rdx, k2
    mul  rdx
    xor  rax, rdx
    mov  dst, rax
ENDM

;------------------------------------------------------------------ wyhash final4
fast_wy_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    mov  r13, WY_S0
    mov  r14, WY_S1
    mov  rbx, WY_S2
    mov  rbp, WY_S3
    mov  rax, r13                       ; seed = 0 ^ wymix(0 ^ s0, s1)
    mul  r14
    xor  rax, rdx
    mov  rdi, rax
    cmp  r12, 16
    ja   long_
    cmp  r12, 4
    jb   small
    mov  rcx, r12
    shr  rcx, 3
    shl  rcx, 2                         ; (len>>3)<<2
    mov  r8d, [rsi]
    shl  r8, 32
    mov  eax, [rsi+rcx]
    or   r8, rax                        ; a
    lea  rdx, [rsi+r12-4]
    mov  r9d, [rdx]
    shl  r9, 32
    sub  rdx, rcx
    mov  eax, [rdx]
    or   r9, rax                        ; b
    jmp  fin
small:
    xor  r8d, r8d
    xor  r9d, r9d
    test r12, r12
    jz   fin
    movzx r8d, BYTE PTR [rsi]
    shl  r8d, 16
    mov  rcx, r12
    shr  rcx, 1
    movzx eax, BYTE PTR [rsi+rcx]
    shl  eax, 8
    or   r8d, eax
    movzx eax, BYTE PTR [rsi+r12-1]
    or   r8d, eax
    jmp  fin
long_:
    mov  r15, r12
    cmp  r15, 48
    jbe  l16
    mov  r10, rdi
    mov  r11, rdi
@@: WYMIX_M rdi, rsi, r14, rsi+8, rdi
    WYMIX_M r10, rsi+16, rbx, rsi+24, r10
    WYMIX_M r11, rsi+32, rbp, rsi+40, r11
    add  rsi, 48
    sub  r15, 48
    cmp  r15, 48
    ja   @B
    xor  rdi, r10
    xor  rdi, r11
l16:cmp  r15, 16
    jbe  @F
    WYMIX_M rdi, rsi, r14, rsi+8, rdi
    add  rsi, 16
    sub  r15, 16
    jmp  l16
@@: mov  r8, [rsi+r15-16]
    mov  r9, [rsi+r15-8]
fin:xor  r8, r14
    xor  r9, rdi
    mov  rax, r8
    mul  r9                             ; a = lo, b = hi
    xor  rax, r13
    xor  rax, r12
    xor  rdx, r14
    mul  rdx
    xor  rax, rdx
    RESTORE_ALL 8
    ret
fast_wy_core ENDP
FAST_ONESHOT fast_wy_fin, fast_wy_core, 64

;------------------------------------------------------------------ rapidhash v1
fast_rapid_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    mov  r13, RP_S0
    mov  r14, RP_S1
    mov  rbx, RP_S2
    mov  rax, r13
    mul  r14
    xor  rax, rdx
    xor  rax, r12
    mov  rdi, rax                       ; seed
    cmp  r12, 16
    ja   long_
    cmp  r12, 4
    jb   small
    lea  r10, [rsi+r12-4]               ; plast
    mov  r8d, [rsi]
    shl  r8, 32
    mov  eax, [r10]
    or   r8, rax                        ; a
    mov  rcx, r12
    shr  rcx, 3
    mov  rax, r12
    and  rax, 24
    shr  rax, cl                        ; delta
    mov  r9d, [rsi+rax]
    shl  r9, 32
    sub  r10, rax
    mov  eax, [r10]
    or   r9, rax                        ; b
    jmp  fin
small:
    xor  r8d, r8d
    xor  r9d, r9d
    test r12, r12
    jz   fin
    movzx r8d, BYTE PTR [rsi]
    shl  r8, 56
    mov  rcx, r12
    shr  rcx, 1
    movzx eax, BYTE PTR [rsi+rcx]
    shl  rax, 32
    or   r8, rax
    movzx eax, BYTE PTR [rsi+r12-1]
    or   r8, rax
    jmp  fin
long_:
    mov  r15, r12
    cmp  r15, 48
    jbe  l16
    mov  r10, rdi
    mov  r11, rdi
@@: WYMIX_M rdi, rsi, r13, rsi+8, rdi
    WYMIX_M r10, rsi+16, r14, rsi+24, r10
    WYMIX_M r11, rsi+32, rbx, rsi+40, r11
    add  rsi, 48
    sub  r15, 48
    cmp  r15, 48
    jae  @B
    xor  rdi, r10
    xor  rdi, r11
l16:cmp  r15, 16
    jbe  last
    mov  rax, [rsi]
    xor  rax, rbx
    mov  rdx, [rsi+8]
    xor  rdx, rdi
    xor  rdx, r14
    mul  rdx
    xor  rax, rdx
    mov  rdi, rax
    cmp  r15, 32
    jbe  last
    WYMIX_M rdi, rsi+16, rbx, rsi+24, rdi
last:
    mov  r8, [rsi+r15-16]
    mov  r9, [rsi+r15-8]
fin:xor  r8, r14
    xor  r9, rdi
    mov  rax, r8
    mul  r9
    xor  rax, r13
    xor  rax, r12
    xor  rdx, r14
    mul  rdx
    xor  rax, rdx
    RESTORE_ALL 8
    ret
fast_rapid_core ENDP
FAST_ONESHOT fast_rapid_fin, fast_rapid_core, 64

;------------------------------------------------------------------ komihash v5
; KM u, v, L, H : (L, H) = (lo(u*v), H + hi(u*v)); u in rax already, v register; clobbers rdx
KMR MACRO v, L, H
    mul  v
    mov  L, rax
    add  H, rdx
ENDM
; KH16 m : S1/S5 (rbx/rbp) absorb 16 bytes at [m]
KH16 MACRO m
    mov  rax, [m]
    xor  rax, rbx
    mov  rcx, [m+8]
    xor  rcx, rbp
    KMR  rcx, rbx, rbp
    xor  rbx, rbp
ENDM

fast_komi_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    mov  rax, 243F6A8885A308D3h
    mov  rbp, 452821E638D01377h
    mul  rbp
    mov  rbx, rax
    add  rbp, rdx
    xor  rbx, rbp                       ; preseed
    cmp  r12, 16
    jae  ge16
    mov  r8, rbx                        ; r1h
    mov  r9, rbp                        ; r2h
    cmp  r12, 7
    jbe  le7
    xor  r8, [rsi]
    lea  rcx, [r12*8]
    cmp  r12, 12
    jae  m12
    xor  rcx, 88
    movzx eax, BYTE PTR [rsi+r12-3]
    movzx edx, BYTE PTR [rsi+r12-1]
    shl  edx, 16
    or   eax, edx
    movzx edx, BYTE PTR [rsi+r12-2]
    shl  edx, 8
    or   eax, edx
    or   eax, 1000000h
    shr  rax, cl
    xor  r9, rax
    jmp  fin
m12:neg  rcx
    add  rcx, 128                       ; mhs
    mov  eax, [rsi+r12-4]
    bts  rax, 32
    shr  rax, cl
    shl  rax, 32
    mov  edx, [rsi+8]
    or   rax, rdx
    xor  r9, rax
    jmp  fin
le7:test r12, r12
    jz   fin
    lea  rcx, [r12*8]
    cmp  r12, 4
    jae  m4
    movzx eax, BYTE PTR [rsi]
    xor  r8, rax
    xor  eax, eax
    bts  rax, rcx
    xor  r8, rax
    cmp  r12, 1
    je   fin
    movzx eax, BYTE PTR [rsi+1]
    shl  eax, 8
    xor  r8, rax
    cmp  r12, 2
    je   fin
    movzx eax, BYTE PTR [rsi+2]
    shl  eax, 16
    xor  r8, rax
    jmp  fin
m4: neg  rcx
    add  rcx, 64
    mov  eax, [rsi+r12-4]
    bts  rax, 32
    shr  rax, cl
    shl  rax, 32
    mov  edx, [rsi]
    or   rax, rdx
    xor  r8, rax
    jmp  fin
ge16:
    cmp  r12, 31
    ja   longmsg
    KH16 rsi
    lea  rcx, [r12*8]
    cmp  r12, 24
    jae  m24
    xor  rcx, 184
    mov  r8, [rsi+r12-8]
    shr  r8, 8
    bts  r8, 56
    shr  r8, cl
    xor  r8, rbx
    mov  r9, rbp
    jmp  fin
m24:mov  r9, [rsi+r12-8]
    shr  r9, 8
    bts  r9, 56
    xor  rcx, 248
    shr  r9, cl
    xor  r9, rbp
    mov  r8, [rsi+16]
    xor  r8, rbx
    jmp  fin
longmsg:
    cmp  r12, 63
    jbe  epi
    mov  rdi, 13198A2E03707344h
    xor  rdi, rbx                       ; S2
    mov  r13, 0A4093822299F31D0h
    xor  r13, rbx                       ; S3
    mov  r14, 082EFA98EC4E6C89h
    xor  r14, rbx                       ; S4
    mov  r15, 0BE5466CF34E90C6Ch
    xor  r15, rbp                       ; S6
    mov  r10, 0C0AC29B7C97C50DDh
    xor  r10, rbp                       ; S7
    mov  r11, 3F84D5B5B5470917h
    xor  r11, rbp                       ; S8
@@: mov  rax, [rsi]
    xor  rax, rbx
    mov  rcx, [rsi+32]
    xor  rcx, rbp
    KMR  rcx, rbx, rbp
    mov  rax, [rsi+8]
    xor  rax, rdi
    mov  rcx, [rsi+40]
    xor  rcx, r15
    KMR  rcx, rdi, r15
    mov  rax, [rsi+16]
    xor  rax, r13
    mov  rcx, [rsi+48]
    xor  rcx, r10
    KMR  rcx, r13, r10
    mov  rax, [rsi+24]
    xor  rax, r14
    mov  rcx, [rsi+56]
    xor  rcx, r11
    KMR  rcx, r14, r11
    add  rsi, 64
    sub  r12, 64
    xor  r14, r10
    xor  rbx, r11
    xor  rdi, rbp
    xor  r13, r15
    cmp  r12, 63
    ja   @B
    xor  rbp, r15
    xor  rbp, r10
    xor  rbp, r11
    xor  rbx, rdi
    xor  rbx, r13
    xor  rbx, r14
epi:cmp  r12, 31
    jbe  @F
    KH16 rsi
    KH16 rsi+16
    add  rsi, 32
    sub  r12, 32
@@: cmp  r12, 15
    jbe  @F
    KH16 rsi
    add  rsi, 16
    sub  r12, 16
@@: lea  rcx, [r12*8]
    cmp  r12, 8
    jae  e8
    xor  rcx, 56
    mov  r8, [rsi+r12-8]
    shr  r8, 8
    bts  r8, 56
    shr  r8, cl
    xor  r8, rbx
    mov  r9, rbp
    jmp  fin
e8: mov  r9, [rsi+r12-8]
    shr  r9, 8
    bts  r9, 56
    xor  rcx, 120
    shr  r9, cl
    xor  r9, rbp
    mov  r8, [rsi]
    xor  r8, rbx
fin:mov  rax, r8
    KMR  r9, rbx, rbp
    xor  rbx, rbp
    mov  rax, rbx
    KMR  rbp, rbx, rbp
    xor  rbx, rbp
    mov  rax, rbx
    RESTORE_ALL 8
    ret
fast_komi_core ENDP
FAST_ONESHOT fast_komi_fin, fast_komi_core, 64

;------------------------------------------------------------------ MUM v3
; rax = hi + lo of (a * b); a in rax
MUMR MACRO b
    mul  b
    add  rax, rdx
ENDM

fast_mum_core PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog
    mov  rsi, rcx
    mov  r8, rdx                        ; len left
    lea  r10, fast_mum_primes
    mov  rax, rdx                       ; seed 0 + len
    mov  rcx, 0C42B5E2E6480B23Bh
    MUMR rcx
    mov  r9, rax                        ; result
    mov  r11, 7B51EC3D22F7096Fh
blk:cmp  r8, 64
    jbe  words
    i = 0
    REPT 4
    mov  rax, [rsi+16*i]
    xor  rax, [r10+16*i]
    mov  rcx, [rsi+16*i+8]
    xor  rcx, [r10+16*i+8]
    MUMR rcx
    xor  r9, rax
    i = i + 1
    ENDM
    add  rsi, 64
    sub  r8, 64
    mov  rax, r9
    MUMR r11
    mov  r9, rax
    jmp  blk
words:
    xor  ebx, ebx
@@: lea  rax, [rbx*8+8]
    cmp  rax, r8
    ja   tail
    mov  rax, [rsi+rbx*8]
    MUMR QWORD PTR [r10+rbx*8]
    xor  r9, rax
    inc  rbx
    jmp  @B
tail:
    lea  rsi, [rsi+rbx*8]
    and  r8, 7
    jz   done
    LDTAIL rax, rsi, r8, rcx
    mov  rcx, 0AF47D47C99B1461Bh
    MUMR rcx
    xor  r9, rax
done:
    mov  rax, r9
    MUMR r9
    pop  rsi
    pop  rbx
    ret
fast_mum_core ENDP
FAST_ONESHOT fast_mum_fin, fast_mum_core, 64

;------------------------------------------------------------------ PengyHash v0.2
PENGY_RND MACRO
    lea  rax, [r9+r15]
    add  r8, rax                        ; s0 += s1 + b3
    rol  r9, 14
    add  r9, r8                         ; s1 = s0 + rotl(s1,14)
    lea  rax, [r11+r14]
    add  r10, rax                       ; s2 += s3 + b2
    rol  r11, 23
    add  r11, r10                       ; s3 = s2 + rotl(s3,23)
    lea  rax, [r11+r13]
    add  r8, rax                        ; s0 += s3 + b1
    rol  r11, 16
    xor  r11, r8                        ; s3 = s0 ^ rotl(s3,16)
    lea  rax, [r9+r12]
    add  r10, rax                       ; s2 += s1 + b0
    rol  r9, 40
    xor  r9, r10                        ; s1 = s2 ^ rotl(s1,40)
ENDM

fast_pengy_core PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    mov  rbx, rdx                       ; size left
    xor  r8d, r8d
    xor  r9d, r9d
    xor  r10d, r10d
    mov  r11, rdx
    xor  eax, eax
    mov  [rsp], rax
    mov  [rsp+8], rax
    mov  [rsp+16], rax
    mov  [rsp+24], rax
    cmp  rbx, 32
    jb   tail
@@: mov  r12, [rsi]
    mov  r13, [rsi+8]
    mov  r14, [rsi+16]
    mov  r15, [rsi+24]
    PENGY_RND
    add  rsi, 32
    sub  rbx, 32
    cmp  rbx, 32
    jae  @B
    mov  [rsp], r12
    mov  [rsp+8], r13
    mov  [rsp+16], r14
    mov  [rsp+24], r15
tail:
    mov  rdi, rsp
    mov  rcx, rbx
    rep  movsb
    mov  r12, [rsp]
    mov  r13, [rsp+8]
    mov  r14, [rsp+16]
    mov  r15, [rsp+24]
    REPT 6
    PENGY_RND
    ENDM
    lea  rax, [r8+r9]
    add  rax, r10
    add  rax, r11
    RESTORE_ALL 28h
    ret
fast_pengy_core ENDP
FAST_ONESHOT fast_pengy_fin, fast_pengy_core, 64

;------------------------------------------------------------------ FastHash64 / FastHash32
FH_M EQU 880355F21E6D1965h
FHMIX MACRO v, t
    mov  t, v
    shr  t, 23
    xor  v, t
    imul v, r11
    mov  t, v
    shr  t, 47
    xor  v, t
ENDM

fast_fh64_core PROC
    mov  r8, rcx
    mov  r9, rdx
    mov  r10, FH_M
    mov  r11, 2127599BF4325C37h
    mov  rax, rdx
    imul rax, r10                       ; h = seed ^ len*m
@@: cmp  r9, 8
    jb   @F
    mov  rdx, [r8]
    FHMIX rdx, rcx
    xor  rax, rdx
    imul rax, r10
    add  r8, 8
    sub  r9, 8
    jmp  @B
@@: test r9, r9
    jz   fin
    LDTAIL rdx, r8, r9, rcx
    FHMIX rdx, rcx
    xor  rax, rdx
    imul rax, r10
fin:FHMIX rax, rcx
    ret
fast_fh64_core ENDP
FAST_ONESHOT fast_fh64_fin, fast_fh64_core, 64

fast_fh32_core PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    call fast_fh64_core
    mov  rdx, rax
    shr  rdx, 32
    sub  eax, edx
    add  rsp, 40
    ret
fast_fh32_core ENDP
FAST_ONESHOT fast_fh32_fin, fast_fh32_core, 32

;------------------------------------------------------------------ aHash fallback
; aHash has no stable specification. Fixed choice (documented in fam_fast.asm): AHasher (fallback
; algorithm, folded 64x64->128 multiply) built from RandomState::with_seeds(0,0,0,0), i.e.
; k0..k3 = PI2 = {452821E638D01377, BE5466CF34E90C6C, C0AC29B7C97C50DD, 3F84D5B5B5470917}
; (pad = k0, buffer = k1, extra_keys = {k2, k3}); the message is fed with Hasher::write(bytes)
; (no length prefix) and the result is finish().
AH_PAD EQU 452821E638D01377h
AH_BUF EQU 0BE5466CF34E90C6Ch
AH_E0  EQU 0C0AC29B7C97C50DDh
AH_E1  EQU 3F84D5B5B5470917h

; large_update(a = rax, b = rcx): buf (r9) = rotl((buf + pad) ^ fm(a ^ e0, b ^ e1), 23)
AHLU MACRO
    xor  rax, r10
    xor  rcx, r11
    mul  rcx
    xor  rax, rdx
    lea  rdx, [r9+rbx]
    xor  rax, rdx
    rol  rax, 23
    mov  r9, rax
ENDM

fast_ah_core PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog
    mov  rsi, rcx
    mov  r8, rdx
    mov  rbx, AH_PAD
    mov  r10, AH_E0
    mov  r11, AH_E1
    mov  rax, AH_BUF
    add  rax, r8
    mov  rcx, 5851F42D4C957F2Dh
    imul rax, rcx
    mov  r9, rax                        ; buffer
    cmp  r8, 8
    jbe  small
    cmp  r8, 16
    jbe  mid
    mov  rax, [rsi+r8-16]
    mov  rcx, [rsi+r8-8]
    AHLU
@@: mov  rax, [rsi]
    mov  rcx, [rsi+8]
    AHLU
    add  rsi, 16
    sub  r8, 16
    cmp  r8, 16
    ja   @B
    jmp  fin
mid:mov  rax, [rsi]
    mov  rcx, [rsi+r8-8]
    AHLU
    jmp  fin
small:
    xor  eax, eax
    xor  ecx, ecx
    cmp  r8, 2
    jb   s01
    cmp  r8, 4
    jb   s23
    mov  eax, [rsi]
    mov  ecx, [rsi+r8-4]
    jmp  slu
s23:movzx eax, WORD PTR [rsi]
    movzx ecx, BYTE PTR [rsi+r8-1]
    jmp  slu
s01:test r8, r8
    jz   slu
    movzx eax, BYTE PTR [rsi]
    mov  ecx, eax
slu:AHLU
fin:mov  rax, r9
    mul  rbx
    xor  rax, rdx
    mov  ecx, r9d
    and  ecx, 63
    rol  rax, cl
    pop  rsi
    pop  rbx
    ret
fast_ah_core ENDP
FAST_ONESHOT fast_ah_fin, fast_ah_core, 64
