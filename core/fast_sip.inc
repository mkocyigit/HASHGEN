; HASHGEN-MASM family "fast" - SipHash-2-4, SipHash-1-3, HalfSipHash-2-4 (key = bytes 00..0F,
; output = the reference's little-endian bytes), SeaHash (default seeds). All streaming.

SIP_K0 EQU 0706050403020100h
SIP_K1 EQU 0F0E0D0C0B0A0908h

SIPROUND MACRO a, b, c, d
    add  a, b
    rol  b, 13
    xor  b, a
    rol  a, 32
    add  c, d
    rol  d, 16
    xor  d, c
    add  a, d
    rol  d, 21
    xor  d, a
    add  c, b
    rol  b, 17
    xor  b, c
    rol  c, 32
ENDM

HSIPROUND MACRO a, b, c, d
    add  a, b
    rol  b, 5
    xor  b, a
    rol  a, 16
    add  c, d
    rol  d, 8
    xor  d, c
    add  a, d
    rol  d, 7
    xor  d, a
    add  c, b
    rol  b, 13
    xor  b, c
    rol  c, 16
ENDM

.code
;------------------------------------------------------------------ SipHash
; ctx: +0 v0..v3, +32 total, +40 buflen, +48 buf[8]
fast_sip_init PROC
    mov  rax, SIP_K0
    mov  rdx, 736F6D6570736575h
    xor  rdx, rax
    mov  [rcx], rdx
    mov  rdx, 6C7967656E657261h
    xor  rdx, rax
    mov  [rcx+16], rdx
    mov  rax, SIP_K1
    mov  rdx, 646F72616E646F6Dh
    xor  rdx, rax
    mov  [rcx+8], rdx
    mov  rdx, 7465646279746573h
    xor  rdx, rax
    mov  [rcx+24], rdx
    xor  eax, eax
    mov  [rcx+32], rax
    mov  [rcx+40], rax
    ret
fast_sip_init ENDP

SIP_BLK MACRO name, crounds
name PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, [rcx+16]
    mov  rax, [rcx+24]
@@: mov  rbx, [rdx]
    xor  rax, rbx
    REPT crounds
    SIPROUND r9, r10, r11, rax
    ENDM
    xor  r9, rbx
    add  rdx, 8
    dec  r8
    jnz  @B
    mov  [rcx], r9
    mov  [rcx+8], r10
    mov  [rcx+16], r11
    mov  [rcx+24], rax
    pop  rbx
    ret
name ENDP
ENDM

SIP_FIN MACRO name, crounds, drounds
name PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  r8, rdx
    mov  rbx, [rcx+40]
    lea  rdx, [rcx+48]
    LDTAIL r11, rdx, rbx, rax
    mov  rbx, [rcx+32]
    shl  rbx, 56
    or   rbx, r11
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, [rcx+16]
    mov  rax, [rcx+24]
    xor  rax, rbx
    REPT crounds
    SIPROUND r9, r10, r11, rax
    ENDM
    xor  r9, rbx
    xor  r11, 0FFh
    REPT drounds
    SIPROUND r9, r10, r11, rax
    ENDM
    xor  r9, r10
    xor  r9, r11
    xor  r9, rax
    mov  [r8], r9
    pop  rbx
    ret
name ENDP
ENDM

SIP_BLK fast_sip24_blk, 2
SIP_BLK fast_sip13_blk, 1
FAST_UPD fast_sip24_upd, fast_sip24_blk, 8, 3, 48, 40, 32, 0, 0
FAST_UPD fast_sip13_upd, fast_sip13_blk, 8, 3, 48, 40, 32, 0, 0
SIP_FIN fast_sip24_fin, 2, 4
SIP_FIN fast_sip13_fin, 1, 3

;------------------------------------------------------------------ HalfSipHash-2-4 (32-bit output)
; ctx: +0 v0..v3 dword, +16 total, +24 buflen, +32 buf[4]
fast_hsip_init PROC
    mov  DWORD PTR [rcx], 03020100h
    mov  DWORD PTR [rcx+4], 07060504h
    mov  DWORD PTR [rcx+8], 6C796765h XOR 03020100h
    mov  DWORD PTR [rcx+12], 74656462h XOR 07060504h
    xor  eax, eax
    mov  [rcx+16], rax
    mov  [rcx+24], rax
    ret
fast_hsip_init ENDP

fast_hsip_blk PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  r9d, [rcx]
    mov  r10d, [rcx+4]
    mov  r11d, [rcx+8]
    mov  eax, [rcx+12]
@@: mov  ebx, [rdx]
    xor  eax, ebx
    HSIPROUND r9d, r10d, r11d, eax
    HSIPROUND r9d, r10d, r11d, eax
    xor  r9d, ebx
    add  rdx, 4
    dec  r8
    jnz  @B
    mov  [rcx], r9d
    mov  [rcx+4], r10d
    mov  [rcx+8], r11d
    mov  [rcx+12], eax
    pop  rbx
    ret
fast_hsip_blk ENDP

FAST_UPD fast_hsip_upd, fast_hsip_blk, 4, 2, 32, 24, 16, 0, 0

fast_hsip_fin PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    mov  r8, rdx
    mov  rbx, [rcx+24]
    lea  rdx, [rcx+32]
    LDTAIL r11, rdx, rbx, rax
    mov  ebx, [rcx+16]
    shl  ebx, 24
    or   ebx, r11d
    mov  r9d, [rcx]
    mov  r10d, [rcx+4]
    mov  r11d, [rcx+8]
    mov  eax, [rcx+12]
    xor  eax, ebx
    HSIPROUND r9d, r10d, r11d, eax
    HSIPROUND r9d, r10d, r11d, eax
    xor  r9d, ebx
    xor  r11d, 0FFh
    REPT 4
    HSIPROUND r9d, r10d, r11d, eax
    ENDM
    xor  r10d, eax
    mov  [r8], r10d
    pop  rbx
    ret
fast_hsip_fin ENDP

;------------------------------------------------------------------ SeaHash
; ctx: +0 a,b,c,d, +32 total, +40 buflen, +48 buf[32]
SEA_P EQU 6EED0E9DA4D94A4Fh

; x = diffuse(x); p = prime register, t = scratch; uses rcx (cl)
SEADIFF MACRO x, p, t
    imul x, p
    mov  t, x
    shr  t, 32
    mov  rcx, x
    shr  rcx, 60
    shr  t, cl
    xor  x, t
    imul x, p
ENDM

fast_sea_init PROC
    mov  rax, 16F11FE89B0D677Ch
    mov  [rcx], rax
    mov  rax, 0B480A793D8E6C86Ch
    mov  [rcx+8], rax
    mov  rax, 6FE2E5AAF078EBC9h
    mov  [rcx+16], rax
    mov  rax, 14F994A4C5259381h
    mov  [rcx+24], rax
    xor  eax, eax
    mov  [rcx+32], rax
    mov  [rcx+40], rax
    ret
fast_sea_init ENDP

fast_sea_blk PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    .endprolog
    mov  r12, rcx
    mov  r9, [rcx]
    mov  r10, [rcx+8]
    mov  r11, [rcx+16]
    mov  rsi, [rcx+24]
    mov  rdi, SEA_P
@@: xor  r9, [rdx]
    SEADIFF r9, rdi, rax
    xor  r10, [rdx+8]
    SEADIFF r10, rdi, rax
    xor  r11, [rdx+16]
    SEADIFF r11, rdi, rax
    xor  rsi, [rdx+24]
    SEADIFF rsi, rdi, rax
    add  rdx, 32
    dec  r8
    jnz  @B
    mov  [r12], r9
    mov  [r12+8], r10
    mov  [r12+16], r11
    mov  [r12+24], rsi
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_sea_blk ENDP

FAST_UPD fast_sea_upd, fast_sea_blk, 32, 5, 48, 40, 32, 0, 0

fast_sea_fin PROC FRAME
    SAVE_ALL 8
    mov  rbx, rcx
    mov  r15, rdx
    mov  r9, [rbx]
    mov  r10, [rbx+8]
    mov  r11, [rbx+16]
    mov  rsi, [rbx+24]
    mov  rdi, SEA_P
    lea  r12, [rbx+48]                  ; tail ptr
    mov  r13, [rbx+40]                  ; tail bytes left
wl: test r13, r13
    jz   wd
    cmp  r13, 8
    jb   part
    mov  rax, [r12]
    add  r12, 8
    sub  r13, 8
    jmp  mix
part:
    mov  r14, r13
    LDTAIL rax, r12, r14, rdx
    xor  r13d, r13d
mix:xor  rax, r9
    SEADIFF rax, rdi, rdx
    mov  r9, r10
    mov  r10, r11
    mov  r11, rsi
    mov  rsi, rax
    jmp  wl
wd: mov  rax, r9
    xor  rax, r10
    xor  rax, r11
    xor  rax, rsi
    xor  rax, [rbx+32]
    SEADIFF rax, rdi, rdx
    bswap rax
    mov  [r15], rax
    RESTORE_ALL 8
    ret
fast_sea_fin ENDP
