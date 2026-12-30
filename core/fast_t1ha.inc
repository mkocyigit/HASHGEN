; HASHGEN-MASM family "fast" - t1ha (Fast Positive Hash, erthink/t1ha v2.1), seed 0, one-shot (HFBUF):
;   "t1ha0" = t1ha0_32le (the portable t1ha0 variant; the AES-NI t1ha0_ia32aes_* variants that the
;             library's runtime dispatcher may pick on x86 give different values)
;   "t1ha1" = t1ha1_le,  "t1ha2" = t1ha2_atonce (64-bit result)

TP0 EQU 0EC99BF0D8372CAABh
TP1 EQU 82434FE90EDCEF39h
TP2 EQU 0D4F06DB99D67BE4Bh
TP3 EQU 0BD9CACC22C6E9571h
TP4 EQU 9C06FAF4D023E3ABh
TP5 EQU 0C060724A8424F345h
TP6 EQU 0CB5AF53AE3AAAC31h
T32P0 EQU 92D78269h
T32P1 EQU 0CA9B4735h
T32P2 EQU 0A4ABA1C3h
T32P3 EQU 0F6499843h
T32P4 EQU 86F0FD61h
T32P5 EQU 0CA2DA6FBh
T32P6 EQU 0C4BB3575h
T32S0 EQU T32P0 - 100000000h
T32S1 EQU T32P1 - 100000000h
T32S5 EQU T32P5 - 100000000h
T32S6 EQU T32P6 - 100000000h

.code
; mixup32 a, b, v(reg32, destroyed), prime : l = (b+v)*prime ; a ^= lo32 ; b += hi32   (uses rax, rdx)
MIXUP32 MACRO aa, bb, vv, prime
    add  vv, bb
    mov  eax, vv
    mov  edx, prime
    mul  edx                            ; edx:eax
    xor  aa, eax
    add  bb, edx
ENDM

;------------------------------------------------------------------ t1ha0_32le
fast_t1ha0_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    mov  ebx, r12d
    ror  ebx, 17                        ; a
    mov  ebp, r12d                      ; b
    cmp  r12, 16
    jbe  sw
    mov  edi, ebx
    not  edi                            ; c
    mov  r13d, ebp
    ror  r13d, 5                        ; d
    lea  r14, [rsi+r12-15]              ; detent
lp: mov  r8d, [rsi]
    mov  r9d, [rsi+4]
    mov  r10d, [rsi+8]
    mov  r11d, [rsi+12]
    add  rsi, 16
    lea  eax, [r11+r13]
    ror  eax, 17
    add  eax, r9d                       ; d13
    lea  ecx, [r10+rdi]
    ror  ecx, 11
    xor  ecx, r8d                       ; c02
    lea  edx, [rbx+r8]
    ror  edx, 3
    xor  r13d, edx                      ; d ^= rot(a + w0, 3)
    lea  edx, [rbp+r9]
    ror  edx, 7
    xor  edi, edx                       ; c ^= rot(b + w1, 7)
    add  ecx, r11d
    imul ebp, ecx, T32S1   ; b
    xor  eax, r10d
    imul ebx, eax, T32S0   ; a
    cmp  rsi, r14
    jb   lp
    add  edi, ebx                       ; c += a
    add  r13d, ebp                      ; d += b
    mov  eax, edi
    ror  eax, 16
    add  eax, r13d
    imul eax, eax, T32S6
    xor  ebx, eax
    mov  eax, r13d
    ror  eax, 16
    add  eax, edi
    imul eax, eax, T32S5
    xor  ebp, eax
    and  r12, 15
sw: cmp  r12, 12
    ja   s16
    cmp  r12, 8
    ja   s12
    cmp  r12, 4
    ja   s8
    test r12, r12
    jz   fin
    jmp  s4
s16:mov  ecx, [rsi]
    add  rsi, 4
    MIXUP32 ebx, ebp, ecx, T32P4
s12:mov  ecx, [rsi]
    add  rsi, 4
    MIXUP32 ebp, ebx, ecx, T32P3
s8: mov  ecx, [rsi]
    add  rsi, 4
    MIXUP32 ebx, ebp, ecx, T32P2
s4: lea  r8, [r12-1]
    and  r8, 3
    inc  r8
    LDTAIL rcx, rsi, r8, r9
    MIXUP32 ebp, ebx, ecx, T32P1
fin:mov  eax, ebx
    ror  eax, 13
    xor  eax, ebp
    mov  rdx, rbx
    shl  rdx, 32
    or   rax, rdx
    mov  rdx, TP0
    imul rax, rdx
    mov  rdx, rax
    shr  rdx, 41
    xor  rax, rdx
    mov  rdx, TP4
    imul rax, rdx
    mov  rdx, rax
    shr  rdx, 47
    xor  rax, rdx
    mov  rdx, TP6
    imul rax, rdx
    RESTORE_ALL 8
    ret
fast_t1ha0_core ENDP
FAST_ONESHOT fast_t1ha0_fin, fast_t1ha0_core, 64

; rax = mux64(src, prime-reg) = lo ^ hi   (clobbers rdx)
TMUX MACRO src, pr
    mov  rax, src
    mul  pr
    xor  rax, rdx
ENDM
; tail64 (rsi = v, r12 = len 1..8 mod) -> rcx  (r8, r9 scratch)
TTAIL64 MACRO
    lea  r8, [r12-1]
    and  r8, 7
    inc  r8
    LDTAIL rcx, rsi, r8, r9
ENDM

;------------------------------------------------------------------ t1ha1_le
fast_t1ha1_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    xor  ebx, ebx                       ; a = seed
    mov  rbp, r12                       ; b = len
    cmp  r12, 32
    jbe  sw
    mov  rdi, r12
    ror  rdi, 17                        ; c = rot(len,17) + seed
    mov  r13, r12                       ; d = len ^ rot(seed,17)
    lea  r14, [rsi+r12-31]
    mov  r15, TP0
lp: mov  r8, [rsi]
    mov  r9, [rsi+8]
    mov  r10, [rsi+16]
    mov  r11, [rsi+24]
    add  rsi, 32
    lea  rax, [r10+r13]
    ror  rax, 17
    xor  rax, r8                        ; d02
    lea  rcx, [r11+rdi]
    ror  rcx, 17
    xor  rcx, r9                        ; c13
    mov  rdx, r9
    ror  rdx, 31
    xor  rdx, rbp
    sub  r13, rdx                       ; d -= b ^ rot(w1,31)
    mov  rdx, r8
    ror  rdx, 41
    xor  rdx, rbx
    add  rdi, rdx                       ; c += a ^ rot(w0,41)
    add  rcx, r10
    imul rcx, r15
    xor  rbp, rcx                       ; b ^= p0*(c13 + w2)
    add  rax, r11
    mov  rdx, TP1
    imul rax, rdx
    xor  rbx, rax                       ; a ^= p1*(d02 + w3)
    cmp  rsi, r14
    jb   lp
    mov  rax, rdi
    ror  rax, 17
    add  rax, r13
    mov  rdx, TP6
    imul rax, rdx
    xor  rbx, rax
    mov  rax, r13
    ror  rax, 17
    add  rax, rdi
    mov  rdx, TP5
    imul rax, rdx
    xor  rbp, rax
    and  r12, 31
sw: cmp  r12, 24
    ja   s32
    cmp  r12, 16
    ja   s24
    cmp  r12, 8
    ja   s16
    test r12, r12
    jz   fin
    jmp  s8
s32:mov  r10, TP4
    TMUX QWORD PTR [rsi], r10
    add  rbp, rax
    add  rsi, 8
s24:mov  r10, TP3
    TMUX QWORD PTR [rsi], r10
    add  rbx, rax
    add  rsi, 8
s16:mov  r10, TP2
    TMUX QWORD PTR [rsi], r10
    add  rbp, rax
    add  rsi, 8
s8: TTAIL64
    mov  r10, TP1
    TMUX rcx, r10
    add  rbx, rax
fin:lea  rcx, [rbx+rbp]
    ror  rcx, 17
    mov  r10, TP4
    TMUX rcx, r10
    mov  rcx, rax                       ; mux64(rot(a+b,17), p4)
    mov  rax, rbx
    xor  rax, rbp
    mov  rdx, TP0
    imul rax, rdx
    mov  rdx, rax
    ror  rdx, 41
    xor  rax, rdx                       ; mix64(a^b, p0)
    add  rax, rcx
    RESTORE_ALL 8
    ret
fast_t1ha1_core ENDP
FAST_ONESHOT fast_t1ha1_fin, fast_t1ha1_core, 64

;------------------------------------------------------------------ t1ha2_atonce
; mixup64 a, b, v(reg), prime-reg : (lo,hi) = (b+v)*p ; a ^= lo ; b += hi
MIXUP64 MACRO aa, bb, vv, pr
    lea  rax, [bb+vv]
    mul  pr
    xor  aa, rax
    add  bb, rdx
ENDM

fast_t1ha2_core PROC FRAME
    SAVE_ALL 8
    mov  rsi, rcx
    mov  r12, rdx
    xor  ebx, ebx                       ; a = seed
    mov  rbp, r12                       ; b = len
    cmp  r12, 32
    jbe  sw
    mov  rdi, r12
    ror  rdi, 23
    dec  rdi                            ; c = rot(len,23) + ~seed  (~0 = -1)
    mov  r13, r12
    not  r13                            ; d = ~len + rot(seed,19)
    lea  r14, [rsi+r12-31]
    mov  r15, TP6
lp: mov  r8, [rsi]
    mov  r9, [rsi+8]
    mov  r10, [rsi+16]
    mov  r11, [rsi+24]
    add  rsi, 32
    lea  rax, [r10+r13]
    ror  rax, 56
    add  rax, r8                        ; d02
    lea  rcx, [r11+rdi]
    ror  rcx, 19
    add  rcx, r9                        ; c13
    mov  rdx, r9
    ror  rdx, 38
    add  rdx, rbp
    xor  r13, rdx                       ; d ^= b + rot(w1,38)
    mov  rdx, r8
    ror  rdx, 57
    add  rdx, rbx
    xor  rdi, rdx                       ; c ^= a + rot(w0,57)
    add  rcx, r10
    imul rcx, r15
    xor  rbp, rcx                       ; b ^= p6*(c13 + w2)
    add  rax, r11
    mov  rdx, TP5
    imul rax, rdx
    xor  rbx, rax                       ; a ^= p5*(d02 + w3)
    cmp  rsi, r14
    jb   lp
    mov  rax, r13
    ror  rax, 23
    add  rax, rdi
    imul rax, r15
    xor  rbx, rax                       ; a ^= p6*(c + rot(d,23))
    mov  rax, rdi
    ror  rax, 19
    add  rax, r13
    mov  rdx, TP5
    imul rax, rdx
    xor  rbp, rax                       ; b ^= p5*(rot(c,19) + d)
    and  r12, 31
sw: cmp  r12, 24
    ja   s32
    cmp  r12, 16
    ja   s24
    cmp  r12, 8
    ja   s16
    test r12, r12
    jz   fin
    jmp  s8
s32:mov  rcx, [rsi]
    mov  r10, TP4
    MIXUP64 rbx, rbp, rcx, r10
    add  rsi, 8
s24:mov  rcx, [rsi]
    mov  r10, TP3
    MIXUP64 rbp, rbx, rcx, r10
    add  rsi, 8
s16:mov  rcx, [rsi]
    mov  r10, TP2
    MIXUP64 rbx, rbp, rcx, r10
    add  rsi, 8
s8: TTAIL64
    mov  r10, TP1
    MIXUP64 rbp, rbx, rcx, r10
fin:mov  rax, rbp
    ror  rax, 41
    add  rax, rbx
    mov  rdx, TP0
    imul rax, rdx                       ; x
    mov  rcx, rbx
    ror  rcx, 23
    add  rcx, rbp
    mov  rdx, TP6
    imul rcx, rdx                       ; y
    xor  rax, rcx
    mov  r10, TP5
    mul  r10
    xor  rax, rdx
    RESTORE_ALL 8
    ret
fast_t1ha2_core ENDP
FAST_ONESHOT fast_t1ha2_fin, fast_t1ha2_core, 64
