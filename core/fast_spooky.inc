; HASHGEN-MASM family "fast" - SpookyHash V2 (32/64/128, seeds 0) and MetroHash64/128 (seed 0).
; Both streaming. MetroHash output = the reference's byte array (little-endian words).

SP_C EQU 0DEADBEEFDEADBEEFh

; state registers s0..s11
SP_MIX MACRO dp
    add  rax, [dp]
    xor  rcx, r11
    xor  r12, rax
    rol  rax, 11
    add  r12, rbx
    add  rbx, [dp+8]
    xor  rdx, r12
    xor  rax, rbx
    rol  rbx, 32
    add  rax, rcx
    add  rcx, [dp+16]
    xor  rsi, rax
    xor  rbx, rcx
    rol  rcx, 43
    add  rbx, rdx
    add  rdx, [dp+24]
    xor  rdi, rbx
    xor  rcx, rdx
    rol  rdx, 31
    add  rcx, rsi
    add  rsi, [dp+32]
    xor  rbp, rcx
    xor  rdx, rsi
    rol  rsi, 17
    add  rdx, rdi
    add  rdi, [dp+40]
    xor  r8, rdx
    xor  rsi, rdi
    rol  rdi, 28
    add  rsi, rbp
    add  rbp, [dp+48]
    xor  r9, rsi
    xor  rdi, rbp
    rol  rbp, 39
    add  rdi, r8
    add  r8, [dp+56]
    xor  r10, rdi
    xor  rbp, r8
    rol  r8, 57
    add  rbp, r9
    add  r9, [dp+64]
    xor  r11, rbp
    xor  r8, r9
    rol  r9, 55
    add  r8, r10
    add  r10, [dp+72]
    xor  r12, r8
    xor  r9, r10
    rol  r10, 54
    add  r9, r11
    add  r11, [dp+80]
    xor  rax, r9
    xor  r10, r11
    rol  r11, 22
    add  r10, r12
    add  r12, [dp+88]
    xor  rbx, r10
    xor  r11, r12
    rol  r12, 46
    add  r11, rax
ENDM

SP_ENDP MACRO
    add  r12, rbx
    xor  rcx, r12
    rol  rbx, 44
    add  rax, rcx
    xor  rdx, rax
    rol  rcx, 15
    add  rbx, rdx
    xor  rsi, rbx
    rol  rdx, 34
    add  rcx, rsi
    xor  rdi, rcx
    rol  rsi, 21
    add  rdx, rdi
    xor  rbp, rdx
    rol  rdi, 38
    add  rsi, rbp
    xor  r8, rsi
    rol  rbp, 33
    add  rdi, r8
    xor  r9, rdi
    rol  r8, 10
    add  rbp, r9
    xor  r10, rbp
    rol  r9, 13
    add  r8, r10
    xor  r11, r8
    rol  r10, 38
    add  r9, r11
    xor  r12, r9
    rol  r11, 53
    add  r10, r12
    xor  rax, r10
    rol  r12, 42
    add  r11, rax
    xor  rbx, r11
    rol  rax, 54
ENDM

SP_LOAD MACRO st
    mov  rax, [st]
    mov  rbx, [st+8]
    mov  rcx, [st+16]
    mov  rdx, [st+24]
    mov  rsi, [st+32]
    mov  rdi, [st+40]
    mov  rbp, [st+48]
    mov  r8,  [st+56]
    mov  r9,  [st+64]
    mov  r10, [st+72]
    mov  r11, [st+80]
    mov  r12, [st+88]
ENDM
SP_STORE MACRO st
    mov  [st], rax
    mov  [st+8], rbx
    mov  [st+16], rcx
    mov  [st+24], rdx
    mov  [st+32], rsi
    mov  [st+40], rdi
    mov  [st+48], rbp
    mov  [st+56], r8
    mov  [st+64], r9
    mov  [st+72], r10
    mov  [st+80], r11
    mov  [st+88], r12
ENDM

.code
;------------------------------------------------------------------ SpookyHash V2
; ctx: +0 h[12], +96 total, +104 buflen, +128 buf[192]
fast_sp_init PROC
    xor  eax, eax
    mov  rdx, SP_C
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rdx
    mov  [rcx+24], rax
    mov  [rcx+32], rax
    mov  [rcx+40], rdx
    mov  [rcx+48], rax
    mov  [rcx+56], rax
    mov  [rcx+64], rdx
    mov  [rcx+72], rax
    mov  [rcx+80], rax
    mov  [rcx+88], rdx
    mov  [rcx+96], rax
    mov  [rcx+104], rax
    ret
fast_sp_init ENDP

; rcx = state (h[12]), rdx = p, r8 = number of 96-byte blocks (>0)
fast_sp_mixn PROC FRAME
    SAVE_ALL 18h
    mov  r13, rdx
    mov  r14, r8
    mov  r15, rcx
    SP_LOAD r15
@@: SP_MIX r13
    add  r13, 96
    dec  r14
    jnz  @B
    SP_STORE r15
    RESTORE_ALL 18h
    ret
fast_sp_mixn ENDP

; FAST_UPD block = 192 bytes = 2 Spooky blocks (never processed before 192 bytes exist)
fast_sp_blk PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    add  r8, r8
    call fast_sp_mixn
    add  rsp, 40
    ret
fast_sp_blk ENDP

FAST_UPD fast_sp_upd, fast_sp_blk, 192, 0, 128, 104, 96, 0, 0

; rcx = state, rdx = 96-byte final block : h += block; 3 x EndPartial
fast_sp_end PROC FRAME
    SAVE_ALL 18h
    mov  r13, rdx
    mov  r15, rcx
    SP_LOAD r15
    add  rax, [r13]
    add  rbx, [r13+8]
    add  rcx, [r13+16]
    add  rdx, [r13+24]
    add  rsi, [r13+32]
    add  rdi, [r13+40]
    add  rbp, [r13+48]
    add  r8,  [r13+56]
    add  r9,  [r13+64]
    add  r10, [r13+72]
    add  r11, [r13+80]
    add  r12, [r13+88]
    SP_ENDP
    SP_ENDP
    SP_ENDP
    SP_STORE r15
    RESTORE_ALL 18h
    ret
fast_sp_end ENDP

SP_SMIX MACRO
    rol  r10, 50
    add  r10, r11
    xor  r8, r10
    rol  r11, 52
    add  r11, r8
    xor  r9, r11
    rol  r8, 30
    add  r8, r9
    xor  r10, r8
    rol  r9, 41
    add  r9, r10
    xor  r11, r9
    rol  r10, 54
    add  r10, r11
    xor  r8, r10
    rol  r11, 48
    add  r11, r8
    xor  r9, r11
    rol  r8, 38
    add  r8, r9
    xor  r10, r8
    rol  r9, 37
    add  r9, r10
    xor  r11, r9
    rol  r10, 62
    add  r10, r11
    xor  r8, r10
    rol  r11, 34
    add  r11, r8
    xor  r9, r11
    rol  r8, 5
    add  r8, r9
    xor  r10, r8
    rol  r9, 36
    add  r9, r10
    xor  r11, r9
ENDM
SP_SEND_STEP MACRO x, y, r
    xor  x, y
    rol  y, r
    add  x, y
ENDM

; Short (len < 192): rcx = p, rdx = len -> rax = h1, rdx = h2   (seeds 0)
fast_sp_short PROC FRAME
    SAVE_ALL 18h
    mov  rsi, rcx
    mov  r12, rdx
    xor  r8d, r8d                       ; a
    xor  r9d, r9d                       ; b
    mov  r10, SP_C                      ; c
    mov  r11, r10                       ; d
    mov  r13, r12
    and  r13, 31                        ; remainder
    cmp  r12, 15
    jbe  tail
    mov  r14, r12
    shr  r14, 5
    jz   rem16
@@: add  r10, [rsi]
    add  r11, [rsi+8]
    SP_SMIX
    add  r8, [rsi+16]
    add  r9, [rsi+24]
    add  rsi, 32
    dec  r14
    jnz  @B
rem16:
    cmp  r13, 16
    jb   tail
    add  r10, [rsi]
    add  r11, [rsi+8]
    SP_SMIX
    add  rsi, 16
    sub  r13, 16
tail:
    mov  rax, r12
    shl  rax, 56
    add  r11, rax
    test r13, r13
    jnz  part
    mov  rax, SP_C
    add  r10, rax
    add  r11, rax
    jmp  fend
part:
    xor  eax, eax
    mov  [rsp], rax
    mov  [rsp+8], rax
    mov  rdi, rsp
    mov  rcx, r13
    rep  movsb
    add  r10, [rsp]
    cmp  r13, 8
    jb   fend
    add  r11, [rsp+8]
fend:
    SP_SEND_STEP r11, r10, 15
    SP_SEND_STEP r8, r11, 52
    SP_SEND_STEP r9, r8, 26
    SP_SEND_STEP r10, r9, 51
    SP_SEND_STEP r11, r10, 28
    SP_SEND_STEP r8, r11, 9
    SP_SEND_STEP r9, r8, 47
    SP_SEND_STEP r10, r9, 54
    SP_SEND_STEP r11, r10, 32
    SP_SEND_STEP r8, r11, 25
    SP_SEND_STEP r9, r8, 63
    mov  rax, r8
    mov  rdx, r9
    RESTORE_ALL 18h
    ret
fast_sp_short ENDP

; finals: kind 32 / 64 / 128
SP_FIN MACRO name, kind
name PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 96+40
    .allocstack 96+40
    .endprolog
    mov  rbx, rcx
    mov  r12, rdx
    mov  rdx, [rbx+96]
    cmp  rdx, 192
    jae  long_
    lea  rcx, [rbx+128]
    call fast_sp_short
    jmp  st_
long_:
    lea  rsi, [rbx+128]
    mov  r8, [rbx+104]                  ; remainder (< 192)
    cmp  r8, 96
    jb   @F
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8d, 1
    call fast_sp_mixn
    add  rsi, 96
    mov  r8, [rbx+104]
    sub  r8, 96
@@: lea  rdi, [rsp+32]
    xor  eax, eax
    mov  ecx, 12
    rep  stosq
    lea  rdi, [rsp+32]
    mov  rcx, r8
    rep  movsb
    mov  BYTE PTR [rsp+32+95], r8b
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call fast_sp_end
    mov  rax, [rbx]
    mov  rdx, [rbx+8]
st_:
  IF kind EQ 32
    bswap eax
    mov  [r12], eax
  ELSEIF kind EQ 64
    bswap rax
    mov  [r12], rax
  ELSE
    bswap rax
    bswap rdx
    mov  [r12], rdx
    mov  [r12+8], rax
  ENDIF
    add  rsp, 96+40
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
name ENDP
ENDM
SP_FIN fast_sp32_fin, 32
SP_FIN fast_sp64_fin, 64
SP_FIN fast_sp128_fin, 128

;------------------------------------------------------------------ MetroHash64
; ctx: +0 v0..v3, +32 total, +40 buflen, +48 buf[32]
M64_K0 EQU 0D6D018F5h
M64_K1 EQU 0A2AA033Bh
M64_K2 EQU 62992FC1h
M64_K3 EQU 30BC5B29h
M128_K0 EQU 0C83A91E1h
M128_K1 EQU 8648DBDBh
M128_K2 EQU 7BDEC03Bh
M128_K3 EQU 2F5870A5h

fast_m64_init PROC
    mov  eax, M64_K2
    mov  edx, M64_K0
    imul rax, rdx
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rax
    mov  [rcx+24], rax
    xor  eax, eax
    mov  [rcx+32], rax
    mov  [rcx+40], rax
    ret
fast_m64_init ENDP

fast_m128_init PROC
    mov  eax, M128_K0
    neg  rax
    mov  edx, M128_K3
    imul rax, rdx
    mov  [rcx], rax                     ; (0-k0)*k3
    mov  eax, M128_K1
    mov  edx, M128_K2
    imul rax, rdx
    mov  [rcx+8], rax                   ; k1*k2
    mov  eax, M128_K0
    imul rax, rdx
    mov  [rcx+16], rax                  ; k0*k2
    mov  eax, M128_K1
    neg  rax
    mov  edx, M128_K3
    imul rax, rdx
    mov  [rcx+24], rax                  ; (0-k1)*k3
    xor  eax, eax
    mov  [rcx+32], rax
    mov  [rcx+40], rax
    ret
fast_m128_init ENDP

; shared 32-byte block loop (same for Metro64 and Metro128, constants differ)
METRO_BLK MACRO name, K0, K1, K2, K3
name PROC FRAME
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
    .endprolog
    mov  esi, K0
    mov  edi, K1
    mov  r12d, K2
    mov  r13d, K3
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, [rcx+16]
    mov  rbx, [rcx+24]
@@: mov  rax, [rdx]
    imul rax, rsi
    add  r9, rax
    ror  r9, 29
    add  r9, r11
    mov  rax, [rdx+8]
    imul rax, rdi
    add  r10, rax
    ror  r10, 29
    add  r10, rbx
    mov  rax, [rdx+16]
    imul rax, r12
    add  r11, rax
    ror  r11, 29
    add  r11, r9
    mov  rax, [rdx+24]
    imul rax, r13
    add  rbx, rax
    ror  rbx, 29
    add  rbx, r10
    add  rdx, 32
    dec  r8
    jnz  @B
    mov  [rcx], r9
    mov  [rcx+8], r10
    mov  [rcx+16], r11
    mov  [rcx+24], rbx
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
name ENDP
ENDM
METRO_BLK fast_m64_blk, M64_K0, M64_K1, M64_K2, M64_K3
METRO_BLK fast_m128_blk, M128_K0, M128_K1, M128_K2, M128_K3
FAST_UPD fast_m64_upd, fast_m64_blk, 32, 5, 48, 40, 32, 0, 0
FAST_UPD fast_m128_upd, fast_m128_blk, 32, 5, 48, 40, 32, 0, 0

; dst ^= ror(((a + b) * ka) + c, r) * kb     (clobbers rax)
M_FINV MACRO dst, a, b, ka, c, r, kb
    lea  rax, [a+b]
    imul rax, ka
    add  rax, c
    ror  rax, r
    imul rax, kb
    xor  dst, rax
ENDM

fast_m64_fin PROC FRAME
    SAVE_ALL 8
    mov  rbx, rcx
    mov  r15, rdx
    mov  esi, M64_K0
    mov  edi, M64_K1
    mov  r12d, M64_K2
    mov  r13d, M64_K3
    mov  r14, r12
    imul r14, rsi                       ; h = (seed + k2) * k0
    cmp  QWORD PTR [rbx+32], 32
    jb   tail
    mov  r8, [rbx]
    mov  r9, [rbx+8]
    mov  r10, [rbx+16]
    mov  r11, [rbx+24]
    M_FINV r10, r8, r11, rsi, r9, 37, rdi
    M_FINV r11, r9, r10, rdi, r8, 37, rsi
    M_FINV r8, r8, r10, rsi, r11, 37, rdi
    M_FINV r9, r9, r11, rdi, r10, 37, rsi
    xor  r8, r9
    add  r14, r8
tail:
    lea  rbp, [rbx+48]
    mov  rcx, [rbx+40]
    cmp  rcx, 16
    jb   t8
    mov  r8, [rbp]
    imul r8, r12
    add  r8, r14
    ror  r8, 29
    imul r8, r13                        ; v0
    mov  r9, [rbp+8]
    imul r9, r12
    add  r9, r14
    ror  r9, 29
    imul r9, r13                        ; v1
    mov  rax, r8
    imul rax, rsi
    ror  rax, 21
    add  rax, r9
    xor  r8, rax
    mov  rax, r9
    imul rax, r13
    ror  rax, 21
    add  rax, r8
    xor  r9, rax
    add  r14, r9
    add  rbp, 16
    sub  rcx, 16
t8: cmp  rcx, 8
    jb   t4
    mov  rax, [rbp]
    imul rax, r13
    add  r14, rax
    mov  rax, r14
    ror  rax, 55
    imul rax, rdi
    xor  r14, rax
    add  rbp, 8
    sub  rcx, 8
t4: cmp  rcx, 4
    jb   t2
    mov  eax, [rbp]
    imul rax, r13
    add  r14, rax
    mov  rax, r14
    ror  rax, 26
    imul rax, rdi
    xor  r14, rax
    add  rbp, 4
    sub  rcx, 4
t2: cmp  rcx, 2
    jb   t1
    movzx eax, WORD PTR [rbp]
    imul rax, r13
    add  r14, rax
    mov  rax, r14
    ror  rax, 48
    imul rax, rdi
    xor  r14, rax
    add  rbp, 2
    sub  rcx, 2
t1: test rcx, rcx
    jz   fin
    movzx eax, BYTE PTR [rbp]
    imul rax, r13
    add  r14, rax
    mov  rax, r14
    ror  rax, 37
    imul rax, rdi
    xor  r14, rax
fin:mov  rax, r14
    ror  rax, 28
    xor  r14, rax
    imul r14, rsi
    mov  rax, r14
    ror  rax, 29
    xor  r14, rax
    mov  [r15], r14
    RESTORE_ALL 8
    ret
fast_m64_fin ENDP

; v ^= ror((v * ka) + w, r) * kb   (clobbers rax)
M_V1 MACRO v, ka, w, r, kb
    mov  rax, v
    imul rax, ka
    add  rax, w
    ror  rax, r
    imul rax, kb
    xor  v, rax
ENDM
; v += ror((v * ka) + w, r)
M_V2 MACRO v, ka, w, r
    mov  rax, v
    imul rax, ka
    add  rax, w
    ror  rax, r
    add  v, rax
ENDM

fast_m128_fin PROC FRAME
    SAVE_ALL 8
    mov  rbx, rcx
    mov  r15, rdx
    mov  esi, M128_K0
    mov  edi, M128_K1
    mov  r12d, M128_K2
    mov  r13d, M128_K3
    mov  r8, [rbx]
    mov  r9, [rbx+8]
    cmp  QWORD PTR [rbx+32], 32
    jb   tail
    mov  r10, [rbx+16]
    mov  r11, [rbx+24]
    M_FINV r10, r8, r11, rsi, r9, 21, rdi
    M_FINV r11, r9, r10, rdi, r8, 21, rsi
    M_FINV r8, r8, r10, rsi, r11, 21, rdi
    M_FINV r9, r9, r11, rdi, r10, 21, rsi
tail:
    lea  rbp, [rbx+48]
    mov  rcx, [rbx+40]
    cmp  rcx, 16
    jb   t8
    mov  rax, [rbp]
    imul rax, r12
    add  r8, rax
    ror  r8, 33
    imul r8, r13
    mov  rax, [rbp+8]
    imul rax, r12
    add  r9, rax
    ror  r9, 33
    imul r9, r13
    M_V1 r8, r12, r9, 45, rdi
    M_V1 r9, r13, r8, 45, rsi
    add  rbp, 16
    sub  rcx, 16
t8: cmp  rcx, 8
    jb   t4
    mov  rax, [rbp]
    imul rax, r12
    add  r8, rax
    ror  r8, 33
    imul r8, r13
    M_V1 r8, r12, r9, 27, rdi
    add  rbp, 8
    sub  rcx, 8
t4: cmp  rcx, 4
    jb   t2
    mov  eax, [rbp]
    imul rax, r12
    add  r9, rax
    ror  r9, 33
    imul r9, r13
    M_V1 r9, r13, r8, 46, rsi
    add  rbp, 4
    sub  rcx, 4
t2: cmp  rcx, 2
    jb   t1
    movzx eax, WORD PTR [rbp]
    imul rax, r12
    add  r8, rax
    ror  r8, 33
    imul r8, r13
    M_V1 r8, r12, r9, 22, rdi
    add  rbp, 2
    sub  rcx, 2
t1: test rcx, rcx
    jz   fin
    movzx eax, BYTE PTR [rbp]
    imul rax, r12
    add  r9, rax
    ror  r9, 33
    imul r9, r13
    M_V1 r9, r13, r8, 58, rsi
fin:M_V2 r8, rsi, r9, 13
    M_V2 r9, rdi, r8, 37
    M_V2 r8, r12, r9, 13
    M_V2 r9, r13, r8, 37
    mov  [r15], r8
    mov  [r15+8], r9
    RESTORE_ALL 8
    ret
fast_m128_fin ENDP
