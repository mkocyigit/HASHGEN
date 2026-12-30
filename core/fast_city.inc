; HASHGEN-MASM family "fast" - Google CityHash v1.1 (CityHash32 / CityHash64 / CityHash128, unseeded)
; and FarmHash (FarmHash64 = farmhash::Fingerprint64 = farmhashna::Hash64,
; FarmHash32 = farmhash::Fingerprint32 = farmhashmk::Hash32). One-shot (HFBUF).
; CityHash128 output: high 64 bits first (Uint128High64, Uint128Low64), big-endian.

CK0 EQU 0C3A5C85C97CB3127h
CK1 EQU 0B492B66FBE98F273h
CK2 EQU 9AE16A3B2F90404Fh
CKMUL EQU 9DDFEA08EB382D69h

; uu = HashLen16(uu, vv, mul) ; vv preserved ; tt scratch
HL16M MACRO uu, vv, mul, tt
    xor  uu, vv
    imul uu, mul
    mov  tt, uu
    shr  tt, 47
    xor  uu, tt
    xor  uu, vv
    imul uu, mul
    mov  tt, uu
    shr  tt, 47
    xor  uu, tt
    imul uu, mul
ENDM
; uu = HashLen16(uu, vv) (Hash128to64) ; kr, tt scratch
HL16K MACRO uu, vv, kr, tt
    mov  kr, CKMUL
    HL16M uu, vv, kr, tt
ENDM
; o1, o2 = WeakHashLen32WithSeeds(sp, aa, bb)   aa, bb destroyed; tt, cc scratch
; o1 must differ from bb/cc, o2 from aa/bb/cc/tt
WH32 MACRO sp, aa, bb, o1, o2, tt, cc
    add  aa, [sp]
    mov  tt, [sp+24]
    add  bb, aa
    add  bb, tt
    ror  bb, 21
    mov  cc, aa
    add  aa, [sp+8]
    add  aa, [sp+16]
    mov  o2, aa
    ror  o2, 44
    add  bb, o2
    lea  o1, [aa+tt]
    lea  o2, [bb+cc]
ENDM
; hh = Mur(aa, hh)   (32-bit regs; aa destroyed)
MUR MACRO aa, hh
    imul aa, aa, MM3_C1
    ror  aa, 17
    imul aa, aa, MM3_C2
    xor  hh, aa
    ror  hh, 19
    imul hh, hh, 5
    sub  hh, 19AB949Ch                  ; + 0xe6546b64
ENDM

.code
;------------------------------------------------------------------ shared 64-bit pieces
; HashLen0to16: rcx = s, rdx = len (<= 16) -> rax ; clobbers r8-r11
fast_c_0to16 PROC
    cmp  rdx, 8
    jb   lt8
    mov  r8, CK2
    mov  r9, [rcx]
    add  r9, r8                         ; a
    lea  r8, [r8+rdx*2]                 ; mul
    mov  r10, [rcx+rdx-8]               ; b
    mov  r11, r10
    ror  r11, 37
    imul r11, r8
    add  r11, r9                        ; c
    mov  rax, r9
    ror  rax, 25
    add  rax, r10
    imul rax, r8                        ; d
    HL16M r11, rax, r8, r9
    mov  rax, r11
    ret
lt8:cmp  rdx, 4
    jb   lt4
    mov  r8, CK2
    lea  r8, [r8+rdx*2]
    mov  r9d, [rcx]
    lea  r9, [rdx+r9*8]
    mov  r10d, [rcx+rdx-4]
    HL16M r9, r10, r8, r11
    mov  rax, r9
    ret
lt4:mov  rax, CK2
    test rdx, rdx
    jz   done
    movzx r8d, BYTE PTR [rcx]
    mov  r9, rdx
    shr  r9, 1
    movzx r9d, BYTE PTR [rcx+r9]
    shl  r9d, 8
    add  r8d, r9d                       ; y
    movzx r9d, BYTE PTR [rcx+rdx-1]
    shl  r9d, 2
    add  r9d, edx                       ; z
    imul r8, rax
    mov  r10, CK0
    imul r9, r10
    xor  r8, r9
    mov  r9, r8
    shr  r9, 47
    xor  r8, r9
    imul rax, r8
done:
    ret
fast_c_0to16 ENDP

; HashLen17to32: rcx = s, rdx = len -> rax ; clobbers rcx, rdx, r8-r11
fast_c_17to32 PROC
    mov  r8, CK2
    lea  r8, [r8+rdx*2]                 ; mul
    mov  r9, CK1
    imul r9, [rcx]                      ; a
    mov  r10, [rcx+8]                   ; b
    mov  r11, [rcx+rdx-8]
    imul r11, r8                        ; c
    mov  rax, CK2
    imul rax, [rcx+rdx-16]              ; d
    lea  rcx, [r9+r10]
    ror  rcx, 43
    add  rax, rcx
    mov  rcx, r11
    ror  rcx, 30
    add  rax, rcx                       ; u
    mov  rcx, CK2
    add  rcx, r10
    ror  rcx, 18
    add  rcx, r9
    add  rcx, r11                       ; v
    HL16M rax, rcx, r8, rdx
    ret
fast_c_17to32 ENDP

;------------------------------------------------------------------ CityHash64
fast_city64_core PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    mov  r12, rdx
    cmp  r12, 16
    ja   @F
    call fast_c_0to16
    jmp  done
@@: cmp  r12, 32
    ja   @F
    call fast_c_17to32
    jmp  done
@@: cmp  r12, 64
    ja   long_
    ; HashLen33to64
    mov  r8, CK2
    lea  r8, [r8+r12*2]                 ; mul
    mov  r9, CK2
    mov  rbx, [rsi]
    imul rbx, r9                        ; a
    mov  rbp, [rsi+8]                   ; b
    mov  rdi, [rsi+r12-24]              ; c
    mov  r13, [rsi+r12-32]              ; d
    mov  r14, [rsi+16]
    imul r14, r9                        ; e
    imul r15, QWORD PTR [rsi+24], 9     ; f
    mov  r10, [rsi+r12-8]               ; g
    mov  r11, [rsi+r12-16]
    imul r11, r8                        ; h
    lea  rax, [rbx+r10]
    ror  rax, 43
    mov  rcx, rbp
    ror  rcx, 30
    add  rcx, rdi
    lea  rcx, [rcx+rcx*8]
    add  rax, rcx                       ; u
    lea  rcx, [rbx+r10]
    xor  rcx, r13
    add  rcx, r15
    inc  rcx                            ; v
    lea  rdx, [rax+rcx]
    imul rdx, r8
    bswap rdx
    add  rdx, r11                       ; w
    lea  r9, [r14+r15]
    ror  r9, 42
    add  r9, rdi                        ; x
    add  rcx, rdx
    imul rcx, r8
    bswap rcx
    add  rcx, r10
    imul rcx, r8                        ; y
    lea  rdx, [r14+r15]
    add  rdx, rdi                       ; z
    lea  rax, [r9+rdx]
    imul rax, r8
    add  rax, rcx
    bswap rax
    add  rax, rbp                       ; a
    add  rax, rdx
    imul rax, r8
    add  rax, r13
    add  rax, r11
    mov  rdx, rax
    shr  rdx, 47
    xor  rax, rdx
    imul rax, r8
    add  rax, r9
    jmp  done
long_:
    mov  r9, CK1
    mov  r13, [rsi+r12-40]              ; x
    mov  r14, [rsi+r12-16]
    add  r14, [rsi+r12-56]              ; y
    mov  r15, [rsi+r12-48]
    add  r15, r12
    mov  rax, [rsi+r12-24]
    HL16K r15, rax, rcx, rdx            ; z
    mov  r10, r12
    mov  r11, r15
    lea  rdx, [rsi+r12-64]
    WH32 rdx, r10, r11, rbx, rbp, rax, rcx     ; v
    lea  r10, [r14+r9]
    mov  r11, r13
    lea  rdx, [rsi+r12-32]
    WH32 rdx, r10, r11, rdi, r8, rax, rcx      ; w
    imul r13, r9
    add  r13, [rsi]                     ; x = x*k1 + Fetch(s)
    lea  r12, [r12-1]
    and  r12, NOT 63
lp: lea  rax, [r13+r14]
    add  rax, rbx
    add  rax, [rsi+8]
    ror  rax, 37
    imul rax, r9
    mov  r13, rax
    lea  rax, [r14+rbp]
    add  rax, [rsi+48]
    ror  rax, 42
    imul rax, r9
    mov  r14, rax
    xor  r13, r8
    add  r14, rbx
    add  r14, [rsi+40]
    add  r15, rdi
    ror  r15, 33
    imul r15, r9
    mov  r10, rbp
    imul r10, r9
    lea  r11, [r13+rdi]
    WH32 rsi, r10, r11, rbx, rbp, rax, rcx
    lea  r10, [r15+r8]
    mov  r11, r14
    add  r11, [rsi+16]
    lea  rdx, [rsi+32]
    WH32 rdx, r10, r11, rdi, r8, rax, rcx
    xchg r13, r15
    add  rsi, 64
    sub  r12, 64
    jnz  lp
    mov  r10, rbx
    HL16K r10, rdi, rcx, rdx            ; HashLen16(v.first, w.first)
    mov  rax, r14
    shr  rax, 47
    xor  rax, r14
    imul rax, r9
    add  r10, rax
    add  r10, r15
    mov  r11, rbp
    HL16K r11, r8, rcx, rdx
    add  r11, r13
    HL16K r10, r11, rcx, rdx
    mov  rax, r10
done:
    RESTORE_ALL 28h
    ret
fast_city64_core ENDP
FAST_ONESHOT fast_city64_fin, fast_city64_core, 64

;------------------------------------------------------------------ FarmHash64 (farmhashna::Hash64)
fast_farm64_core PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    mov  r12, rdx
    cmp  r12, 16
    ja   @F
    call fast_c_0to16
    jmp  done
@@: cmp  r12, 32
    ja   @F
    call fast_c_17to32
    jmp  done
@@: cmp  r12, 64
    ja   long_
    ; farmhashna HashLen33to64
    mov  r8, CK2
    lea  r8, [r8+r12*2]                 ; mul
    mov  r9, CK2
    mov  rbx, [rsi]
    imul rbx, r9                        ; a
    mov  rbp, [rsi+8]                   ; b
    mov  rdi, [rsi+r12-8]
    imul rdi, r8                        ; c
    mov  r13, [rsi+r12-16]
    imul r13, r9                        ; d
    lea  r14, [rbx+rbp]
    ror  r14, 43
    mov  rax, rdi
    ror  rax, 30
    add  r14, rax
    add  r14, r13                       ; y
    lea  r15, [r9+rbp]
    ror  r15, 18
    add  r15, rbx
    add  r15, rdi                       ; a + Rotate(b + k2, 18) + c
    mov  rax, r14
    HL16M rax, r15, r8, rcx             ; z
    mov  r10, [rsi+16]
    imul r10, r8                        ; e
    mov  r11, [rsi+24]                  ; f
    mov  rcx, [rsi+r12-32]
    add  rcx, r14
    imul rcx, r8                        ; g
    add  rax, [rsi+r12-24]
    imul rax, r8                        ; h
    lea  rdx, [r10+r11]
    ror  rdx, 43
    mov  r9, rcx
    ror  r9, 30
    add  rdx, r9
    add  rdx, rax                       ; u
    lea  r9, [r11+rbx]
    ror  r9, 18
    add  r9, r10
    add  r9, rcx                        ; v
    HL16M rdx, r9, r8, rcx
    mov  rax, rdx
    jmp  done
long_:
    mov  r9, CK1
    mov  r13, 81                        ; x = seed
    imul r14, r9, 81
    add  r14, 113                       ; y = seed*k1 + 113
    mov  rax, CK2
    mov  r15, r14
    imul r15, rax
    add  r15, 113
    mov  rcx, r15
    shr  rcx, 47
    xor  r15, rcx
    imul r15, rax                       ; z
    xor  ebx, ebx                       ; v.first
    xor  ebp, ebp                       ; v.second
    xor  edi, edi                       ; w.first
    xor  r8d, r8d                       ; w.second
    imul r13, rax
    add  r13, [rsi]                     ; x = x*k2 + Fetch(s)
    lea  rax, [r12-1]
    and  rax, NOT 63
    mov  [rsp], rax                     ; bytes in the main loop
    mov  [rsp+8], rsi                   ; s start
    lea  rax, [rsi+rax]
    mov  [rsp+16], rax                  ; end
lp: lea  rax, [r13+r14]
    add  rax, rbx
    add  rax, [rsi+8]
    ror  rax, 37
    imul rax, r9
    mov  r13, rax
    lea  rax, [r14+rbp]
    add  rax, [rsi+48]
    ror  rax, 42
    imul rax, r9
    mov  r14, rax
    xor  r13, r8
    add  r14, rbx
    add  r14, [rsi+40]
    add  r15, rdi
    ror  r15, 33
    imul r15, r9
    mov  r10, rbp
    imul r10, r9
    lea  r11, [r13+rdi]
    WH32 rsi, r10, r11, rbx, rbp, rax, rcx
    lea  r10, [r15+r8]
    mov  r11, r14
    add  r11, [rsi+16]
    lea  rdx, [rsi+32]
    WH32 rdx, r10, r11, rdi, r8, rax, rcx
    xchg r13, r15
    add  rsi, 64
    cmp  rsi, [rsp+16]
    jne  lp
    movzx r9d, r15b
    add  r9, r9
    mov  rax, CK1
    add  r9, rax                        ; mul = k1 + ((z & 0xff) << 1)
    mov  rsi, [rsp+8]
    lea  rsi, [rsi+r12-64]              ; last64
    lea  rax, [r12-1]
    and  eax, 63
    add  rdi, rax                       ; w.first += (len-1) & 63
    add  rbx, rdi                       ; v.first += w.first
    add  rdi, rbx                       ; w.first += v.first
    lea  rax, [r13+r14]
    add  rax, rbx
    add  rax, [rsi+8]
    ror  rax, 37
    imul rax, r9
    mov  r13, rax
    lea  rax, [r14+rbp]
    add  rax, [rsi+48]
    ror  rax, 42
    imul rax, r9
    mov  r14, rax
    lea  rax, [r8+r8*8]
    xor  r13, rax                       ; x ^= w.second * 9
    lea  rax, [rbx+rbx*8]
    add  r14, rax
    add  r14, [rsi+40]                  ; y += v.first*9 + Fetch(s+40)
    add  r15, rdi
    ror  r15, 33
    imul r15, r9
    mov  r10, rbp
    imul r10, r9
    lea  r11, [r13+rdi]
    WH32 rsi, r10, r11, rbx, rbp, rax, rcx
    lea  r10, [r15+r8]
    mov  r11, r14
    add  r11, [rsi+16]
    lea  rdx, [rsi+32]
    WH32 rdx, r10, r11, rdi, r8, rax, rcx
    xchg r13, r15
    HL16M rbx, rdi, r9, rcx             ; HashLen16(v.first, w.first, mul)
    mov  rax, r14
    shr  rax, 47
    xor  rax, r14
    mov  rcx, CK0
    imul rax, rcx
    add  rbx, rax
    add  rbx, r15
    HL16M rbp, r8, r9, rcx
    add  rbp, r13
    HL16M rbx, rbp, r9, rcx
    mov  rax, rbx
done:
    RESTORE_ALL 28h
    ret
fast_farm64_core ENDP
FAST_ONESHOT fast_farm64_fin, fast_farm64_core, 64

;------------------------------------------------------------------ CityHash128
; CityMurmur: rsi = s, r12 = len, rbx = a(seed lo), rbp = b(seed hi) -> rax = lo, rdx = hi
; (internal: called from fast_city128_core, uses all volatile regs + r13-r15)
fast_c_murmur PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  r9, CK1
    cmp  r12, 16
    ja   long_
    imul rbx, r9
    mov  rax, rbx
    shr  rax, 47
    xor  rbx, rax
    imul rbx, r9                        ; a = ShiftMix(a*k1)*k1
    mov  rcx, rsi
    mov  rdx, r12
    call fast_c_0to16
    mov  r13, rbp
    mov  r9, CK1
    imul r13, r9
    add  r13, rax                       ; c
    mov  rax, r13
    cmp  r12, 8
    jb   @F
    mov  rax, [rsi]
@@: add  rax, rbx
    mov  r14, rax
    shr  r14, 47
    xor  r14, rax                       ; d
    jmp  fin
long_:
    mov  r13, [rsi+r12-8]
    add  r13, r9
    HL16K r13, rbx, rcx, rdx            ; c = HashLen16(Fetch(s+len-8)+k1, a)
    lea  r14, [rbp+r12]
    mov  rax, r13
    add  rax, [rsi+r12-16]
    HL16K r14, rax, rcx, rdx            ; d
    add  rbx, r14
    mov  r15, r12
    mov  r10, rsi
@@: mov  rax, [r10]
    imul rax, r9
    mov  rcx, rax
    shr  rcx, 47
    xor  rax, rcx
    imul rax, r9
    xor  rbx, rax
    imul rbx, r9
    xor  rbp, rbx
    mov  rax, [r10+8]
    imul rax, r9
    mov  rcx, rax
    shr  rcx, 47
    xor  rax, rcx
    imul rax, r9
    xor  r13, rax
    imul r13, r9
    xor  r14, r13
    add  r10, 16
    sub  r15, 16
    cmp  r15, 16
    ja   @B
fin:HL16K rbx, r13, rcx, rdx            ; a = HashLen16(a, c)
    HL16K r14, rbp, rcx, rdx            ; b = HashLen16(d, b)
    mov  rax, rbx
    xor  rax, r14                       ; lo = a ^ b
    mov  r8, rax
    HL16K r14, rbx, rcx, rdx            ; hi = HashLen16(b, a)
    mov  rax, r8
    mov  rdx, r14
    add  rsp, 40
    ret
fast_c_murmur ENDP

fast_city128_core PROC FRAME
    SAVE_ALL 38h
    mov  rsi, rcx
    mov  r12, rdx
    cmp  r12, 16
    jb   sh
    mov  rbx, [rsi]
    mov  rbp, [rsi+8]
    mov  rax, CK0
    add  rbp, rax
    add  rsi, 16
    sub  r12, 16
    jmp  @F
sh: mov  rbx, CK0
    mov  rbp, CK1
@@: cmp  r12, 128
    jae  long_
    call fast_c_murmur
    jmp  done
long_:
    ; x = rbx (r13), y = rbp (r14), z = r15, v = (rbx, rbp), w = (rdi, r8), k1 = r9
    mov  r13, rbx
    mov  r14, rbp
    mov  r9, CK1
    mov  r15, r12
    imul r15, r9                        ; z = len*k1
    mov  rbx, r14
    xor  rbx, r9
    ror  rbx, 49
    imul rbx, r9
    add  rbx, [rsi]                     ; v.first
    mov  rbp, rbx
    ror  rbp, 42
    imul rbp, r9
    add  rbp, [rsi+8]                   ; v.second
    lea  rdi, [r14+r15]
    ror  rdi, 35
    imul rdi, r9
    add  rdi, r13                       ; w.first
    mov  r8, r13
    add  r8, [rsi+88]
    ror  r8, 53
    imul r8, r9                         ; w.second
lp: mov  BYTE PTR [rsp+32], 2
lp2:lea  rax, [r13+r14]
    add  rax, rbx
    add  rax, [rsi+8]
    ror  rax, 37
    imul rax, r9
    mov  r13, rax
    lea  rax, [r14+rbp]
    add  rax, [rsi+48]
    ror  rax, 42
    imul rax, r9
    mov  r14, rax
    xor  r13, r8
    add  r14, rbx
    add  r14, [rsi+40]
    add  r15, rdi
    ror  r15, 33
    imul r15, r9
    mov  r10, rbp
    imul r10, r9
    lea  r11, [r13+rdi]
    WH32 rsi, r10, r11, rbx, rbp, rax, rcx
    lea  r10, [r15+r8]
    mov  r11, r14
    add  r11, [rsi+16]
    lea  rdx, [rsi+32]
    WH32 rdx, r10, r11, rdi, r8, rax, rcx
    xchg r13, r15
    add  rsi, 64
    dec  BYTE PTR [rsp+32]
    jnz  lp2
    sub  r12, 128
    cmp  r12, 128
    jae  lp
    mov  r10, CK0
    lea  rax, [rbx+r15]
    ror  rax, 49
    imul rax, r10
    add  r13, rax                       ; x += Rotate(v.first + z, 49) * k0
    imul r14, r10
    mov  rax, r8
    ror  rax, 37
    add  r14, rax                       ; y = y*k0 + Rotate(w.second, 37)
    imul r15, r10
    mov  rax, rdi
    ror  rax, 27
    add  r15, rax                       ; z = z*k0 + Rotate(w.first, 27)
    lea  rdi, [rdi+rdi*8]               ; w.first *= 9
    imul rbx, r10                       ; v.first *= k0
    xor  r11d, r11d                     ; tail_done
tl: cmp  r11, r12
    jae  tdone
    add  r11, 32
    mov  [rsp+40], r11
    lea  rax, [r13+r14]
    ror  rax, 42
    imul rax, r10
    add  rax, rbp
    mov  r14, rax                       ; y = Rotate(x + y, 42)*k0 + v.second
    mov  rdx, rsi
    add  rdx, r12
    sub  rdx, r11                       ; s + len - tail_done
    add  rdi, [rdx+16]                  ; w.first += Fetch(.. + 16)
    imul r13, r10
    add  r13, rdi                       ; x = x*k0 + w.first
    add  r15, r8
    add  r15, [rdx]                     ; z += w.second + Fetch(..)
    add  r8, rbx                        ; w.second += v.first
    lea  rax, [rbx+r15]                 ; a = v.first + z
    mov  r11, rbp                       ; b = v.second
    mov  [rsp+48], rdx
    WH32 rdx, rax, r11, rbx, rbp, rcx, r9
    imul rbx, r10                       ; v.first *= k0
    mov  r11, [rsp+40]
    jmp  tl
tdone:
    mov  r9, r13
    HL16K r9, rbx, rcx, rdx             ; x = HashLen16(x, v.first)
    lea  r10, [r14+r15]
    HL16K r10, rdi, rcx, rdx            ; y = HashLen16(y + z, w.first)
    lea  rax, [r9+rbp]
    HL16K rax, r8, rcx, rdx
    add  rax, r10                       ; lo = HashLen16(x + v.second, w.second) + y
    mov  [rsp+40], rax
    lea  r11, [r9+r8]
    lea  rax, [r10+rbp]
    HL16K r11, rax, rcx, rdx            ; hi = HashLen16(x + w.second, y + v.second)
    mov  rdx, r11
    mov  rax, [rsp+40]
done:
    RESTORE_ALL 38h
    ret
fast_city128_core ENDP
FAST_ONESHOT fast_city128_fin, fast_city128_core, 128

;------------------------------------------------------------------ CityHash32 / FarmHash32 (mk)
; shared short paths: rsi = s, r12 = len (<= 24), r13 = 0 city / 1 farm -> eax
fast_c32_short PROC
    cmp  r12, 4
    ja   l12
    xor  r8d, r8d                       ; b
    mov  r9d, 9                         ; c
    xor  ecx, ecx
@@: cmp  rcx, r12
    jae  @F
    movsx eax, BYTE PTR [rsi+rcx]
    imul r8d, r8d, MM3_C1
    add  r8d, eax
    xor  r9d, r8d
    inc  rcx
    jmp  @B
@@: mov  eax, r12d
    MUR  eax, r9d
    MUR  r8d, r9d
    mov  eax, r9d
    jmp  fm
l12:cmp  r12, 12
    ja   l24
    mov  r8d, r12d                      ; a
    lea  r9d, [r8+r8*4]                 ; b
    mov  r10d, 9                        ; c
    mov  r11d, r9d                      ; d
    add  r8d, [rsi]
    add  r9d, [rsi+r12-4]
    mov  rax, r12
    shr  rax, 1
    and  eax, 4
    add  r10d, [rsi+rax]
    MUR  r8d, r11d
    MUR  r9d, r11d
    MUR  r10d, r11d
    mov  eax, r11d
    jmp  fm
l24:mov  rax, r12
    shr  rax, 1
    mov  r8d, [rsi+rax-4]               ; a
    mov  r9d, [rsi+4]                   ; b
    mov  r10d, [rsi+r12-8]              ; c
    mov  r11d, [rsi+rax]                ; d
    mov  ecx, [rsi]                     ; e
    mov  edx, [rsi+r12-4]               ; f
    test r13, r13
    jnz  farm
    mov  eax, r12d                      ; h
    MUR  r8d, eax
    MUR  r9d, eax
    MUR  r10d, eax
    MUR  r11d, eax
    MUR  ecx, eax
    MUR  edx, eax
    jmp  fm
farm:
    imul eax, r11d, MM3_C1
    add  eax, r12d                      ; h = d*c1 + len
    ror  r8d, 12
    add  r8d, edx                       ; a = Rotate(a,12) + f
    mov  [rsp+8], edx                   ; keep f (red zone free: leaf, use shadow of caller)
    MUR  r10d, eax
    add  eax, r8d                       ; h = Mur(c,h) + a  (c destroyed; reload)
    mov  r10d, [rsi+r12-8]
    ror  r8d, 3
    add  r8d, r10d                      ; a = Rotate(a,3) + c
    MUR  ecx, eax
    add  eax, r8d                       ; h = Mur(e,h) + a
    add  r8d, [rsp+8]
    ror  r8d, 12
    add  r8d, r11d                      ; a = Rotate(a + f, 12) + d
    MUR  r9d, eax
    add  eax, r8d                       ; h = Mur(b,h) + a
fm: FMIX32 eax, edx
    ret
fast_c32_short ENDP

; a = Rotate(Fetch32(p) * c1, 17) * c2
C32A MACRO dst, mem
    imul dst, DWORD PTR mem, MM3_C1
    ror  dst, 17
    imul dst, dst, MM3_C2
ENDM

C32_CORE MACRO name, isfarm
name PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    mov  r12, rdx
    mov  r13d, isfarm
    cmp  r12, 24
    ja   long_
    call fast_c32_short
    jmp  done
long_:
    mov  ebx, r12d                      ; h
    imul ebp, ebx, MM3_C1               ; g
    mov  edi, ebp                       ; f
    C32A eax, [rsi+r12-4]
    xor  ebx, eax
    ror  ebx, 19
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    C32A eax, [rsi+r12-16]
    xor  ebx, eax
    ror  ebx, 19
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    C32A eax, [rsi+r12-8]
    xor  ebp, eax
    ror  ebp, 19
    imul ebp, ebp, 5
    sub  ebp, 19AB949Ch
    C32A eax, [rsi+r12-12]
    xor  ebp, eax
    ror  ebp, 19
    imul ebp, ebp, 5
    sub  ebp, 19AB949Ch
    C32A eax, [rsi+r12-20]
    add  edi, eax
    ror  edi, 19
  IF isfarm
    add  edi, 113
  ELSE
    imul edi, edi, 5
    sub  edi, 19AB949Ch
  ENDIF
    lea  rax, [r12-1]
    xor  edx, edx
    mov  ecx, 20
    div  rcx
    mov  r14, rax                       ; iters
lp:
  IF isfarm
    mov  r8d, [rsi]                     ; a
    mov  r9d, [rsi+4]                   ; b
    mov  r10d, [rsi+8]                  ; c
    mov  r11d, [rsi+12]                 ; d
    mov  r15d, [rsi+16]                 ; e
    add  ebx, r8d
    add  ebp, r9d
    add  edi, r10d
    mov  eax, r11d
    MUR  eax, ebx
    add  ebx, r15d                      ; h = Mur(d,h) + e
    mov  eax, r10d
    MUR  eax, ebp
    add  ebp, r8d                       ; g = Mur(c,g) + a
    imul eax, r15d, MM3_C1
    add  eax, r9d
    MUR  eax, edi
    add  edi, r11d                      ; f = Mur(b + e*c1, f) + d
    add  edi, ebp
    add  ebp, edi
  ELSE
    C32A r8d, [rsi]                     ; a0
    mov  r9d, [rsi+4]                   ; a1
    C32A r10d, [rsi+8]                  ; a2
    C32A r11d, [rsi+12]                 ; a3
    mov  r15d, [rsi+16]                 ; a4
    xor  ebx, r8d
    ror  ebx, 18
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    add  edi, r9d
    ror  edi, 19
    imul edi, edi, MM3_C1
    add  ebp, r10d
    ror  ebp, 18
    imul ebp, ebp, 5
    sub  ebp, 19AB949Ch
    lea  eax, [r11+r9]
    xor  ebx, eax
    ror  ebx, 19
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    xor  ebp, r15d
    bswap ebp
    imul ebp, ebp, 5
    imul eax, r15d, 5
    add  ebx, eax
    bswap ebx
    add  edi, r8d
    mov  eax, edi                       ; PERMUTE3(f,h,g): f=g, g=h, h=f
    mov  edi, ebp
    mov  ebp, ebx
    mov  ebx, eax
  ENDIF
    add  rsi, 20
    dec  r14
    jnz  lp
    ror  ebp, 11
    imul ebp, ebp, MM3_C1
    ror  ebp, 17
    imul ebp, ebp, MM3_C1
    ror  edi, 11
    imul edi, edi, MM3_C1
    ror  edi, 17
    imul edi, edi, MM3_C1
    add  ebx, ebp
    ror  ebx, 19
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    ror  ebx, 17
    imul ebx, ebx, MM3_C1
    add  ebx, edi
    ror  ebx, 19
    imul ebx, ebx, 5
    sub  ebx, 19AB949Ch
    ror  ebx, 17
    imul ebx, ebx, MM3_C1
    mov  eax, ebx
done:
    RESTORE_ALL 28h
    ret
name ENDP
ENDM
C32_CORE fast_city32_core, 0
C32_CORE fast_farm32_core, 1
FAST_ONESHOT fast_city32_fin, fast_city32_core, 32
FAST_ONESHOT fast_farm32_fin, fast_farm32_core, 32
