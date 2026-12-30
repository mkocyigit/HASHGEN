; HASHGEN-MASM family "fast" - HighwayHash-64/128/256 (Google HighwayHash, frozen output),
; key = reference test key {0706050403020100, 0F0E0D0C0B0A0908, 1716151413121110, 1F1E1D1C1B1A1918}.
; Streaming (32-byte packets); AVX2 path with a portable scalar fallback.
; Output: 64 = integer big-endian; 128 = hash[1], hash[0]; 256 = hash[3], hash[2], hash[1], hash[0]
; (each 64-bit word big-endian, i.e. the 128/256-bit integer high word first).

.const
ALIGN 16
fast_hh_mul0 QWORD 0DBE6D5D5FE4CCE2Fh, 0A4093822299F31D0h, 13198A2E03707344h, 243F6A8885A308D3h
fast_hh_mul1 QWORD 3BD39E10CB0EF593h, 0C0ACF169B5F18A8Ch, 0BE5466CF34E90C6Ch, 452821E638D01377h
fast_hh_key  QWORD 0706050403020100h, 0F0E0D0C0B0A0908h, 1716151413121110h, 1F1E1D1C1B1A1918h
fast_hh_zip  QWORD 000F010E05020C03h, 070806090D0A040Bh, 000F010E05020C03h, 070806090D0A040Bh

; state layout (also the ctx head): +0 v0[4], +32 v1[4], +64 mul0[4], +96 mul1[4]
; ctx: +128 total, +136 buflen, +144 buf[32]

HH_UPD_Y MACRO src
    vpaddq   ymm1, ymm1, src
    vpaddq   ymm1, ymm1, ymm2
    vpsrlq   ymm4, ymm0, 32
    vpmuludq ymm4, ymm4, ymm1
    vpxor    ymm2, ymm2, ymm4
    vpaddq   ymm0, ymm0, ymm3
    vpsrlq   ymm4, ymm1, 32
    vpmuludq ymm4, ymm4, ymm0
    vpxor    ymm3, ymm3, ymm4
    vpshufb  ymm4, ymm1, ymm5
    vpaddq   ymm0, ymm0, ymm4
    vpshufb  ymm4, ymm0, ymm5
    vpaddq   ymm1, ymm1, ymm4
ENDM
HH_LOAD_Y MACRO st
    vmovdqu  ymm0, YMMWORD PTR [st]
    vmovdqu  ymm1, YMMWORD PTR [st+32]
    vmovdqu  ymm2, YMMWORD PTR [st+64]
    vmovdqu  ymm3, YMMWORD PTR [st+96]
    vmovdqu  ymm5, YMMWORD PTR fast_hh_zip
ENDM
HH_STORE_Y MACRO st
    vmovdqu  YMMWORD PTR [st], ymm0
    vmovdqu  YMMWORD PTR [st+32], ymm1
    vmovdqu  YMMWORD PTR [st+64], ymm2
    vmovdqu  YMMWORD PTR [st+96], ymm3
ENDM

; d[0..16) = zipper byte shuffle of s[0..16)  (uses al)
HH_ZIP16 MACRO s, d
    j = 0
    FOR o, <3,12,2,5,14,1,15,0,11,4,10,13,9,6,8,7>
    mov  al, [s+o]
    mov  [d+j], al
    j = j + 1
    ENDM
ENDM

.code
fast_hh_init PROC
    lea  rdx, fast_hh_key
    lea  r8, fast_hh_mul0
    i = 0
    REPT 4
    mov  rax, [r8+8*i]
    mov  [rcx+64+8*i], rax
    xor  rax, [rdx+8*i]
    mov  [rcx+8*i], rax
    mov  rax, [rdx+8*i]
    rol  rax, 32
    mov  r9, [r8+32+8*i]
    mov  [rcx+96+8*i], r9
    xor  rax, r9
    mov  [rcx+32+8*i], rax
    i = i + 1
    ENDM
    xor  eax, eax
    mov  [rcx+128], rax
    mov  [rcx+136], rax
    ret
fast_hh_init ENDP

; scalar Update: rcx = state, rdx = lanes[4]
fast_hh_us PROC FRAME
    sub  rsp, 24
    .allocstack 24
    .endprolog
    i = 0
    REPT 4
    mov  rax, [rcx+64+8*i]
    add  rax, [rdx+8*i]
    add  [rcx+32+8*i], rax
    mov  eax, [rcx+32+8*i]
    mov  r8d, [rcx+4+8*i]
    imul rax, r8
    xor  [rcx+64+8*i], rax
    mov  rax, [rcx+96+8*i]
    add  [rcx+8*i], rax
    mov  eax, [rcx+8*i]
    mov  r8d, [rcx+32+4+8*i]
    imul rax, r8
    xor  [rcx+96+8*i], rax
    i = i + 1
    ENDM
    HH_ZIP16 rcx+32, rsp
    mov  rax, [rsp]
    add  [rcx], rax
    mov  rax, [rsp+8]
    add  [rcx+8], rax
    HH_ZIP16 rcx+48, rsp
    mov  rax, [rsp]
    add  [rcx+16], rax
    mov  rax, [rsp+8]
    add  [rcx+24], rax
    HH_ZIP16 rcx, rsp
    mov  rax, [rsp]
    add  [rcx+32], rax
    mov  rax, [rsp+8]
    add  [rcx+40], rax
    HH_ZIP16 rcx+16, rsp
    mov  rax, [rsp]
    add  [rcx+48], rax
    mov  rax, [rsp+8]
    add  [rcx+56], rax
    add  rsp, 24
    ret
fast_hh_us ENDP

; packets: rcx = state, rdx = p, r8 = n (>0)
fast_hh_blk PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 32
    .allocstack 32
    .endprolog
    test g_cpu, HF_AVX2
    jz   scal
    HH_LOAD_Y rcx
@@: HH_UPD_Y YMMWORD PTR [rdx]
    add  rdx, 32
    dec  r8
    jnz  @B
    HH_STORE_Y rcx
    vzeroupper
    jmp  done
scal:
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
@@: mov  rcx, rbx
    mov  rdx, rsi
    call fast_hh_us
    add  rsi, 32
    dec  rdi
    jnz  @B
done:
    add  rsp, 32
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_hh_blk ENDP

FAST_UPD fast_hh_upd, fast_hh_blk, 32, 5, 144, 136, 128, 0, 0

; rcx = state, rdx = rounds : PermuteAndUpdate x rounds
fast_hh_perm PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 72
    .allocstack 72
    .endprolog
    test g_cpu, HF_AVX2
    jz   scal
    HH_LOAD_Y rcx
@@: vpermq   ymm4, ymm0, 4Eh
    vpshufd  ymm4, ymm4, 0B1h
    HH_UPD_Y ymm4
    dec  rdx
    jnz  @B
    HH_STORE_Y rcx
    vzeroupper
    jmp  done
scal:
    mov  rbx, rcx
    mov  rsi, rdx
@@: mov  rax, [rbx+16]
    rol  rax, 32
    mov  [rsp+32], rax
    mov  rax, [rbx+24]
    rol  rax, 32
    mov  [rsp+40], rax
    mov  rax, [rbx]
    rol  rax, 32
    mov  [rsp+48], rax
    mov  rax, [rbx+8]
    rol  rax, 32
    mov  [rsp+56], rax
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call fast_hh_us
    dec  rsi
    jnz  @B
done:
    add  rsp, 72
    pop  rsi
    pop  rbx
    ret
fast_hh_perm ENDP

; rcx = ctx: absorb the buffered remainder (UpdateRemainder) if any
fast_hh_rem PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 64
    .allocstack 64
    .endprolog
    mov  rbx, rcx
    mov  r8, [rbx+136]                  ; m = size_mod32
    test r8, r8
    jz   done
    mov  rax, r8
    shl  rax, 32
    add  rax, r8
    add  [rbx], rax
    add  [rbx+8], rax
    add  [rbx+16], rax
    add  [rbx+24], rax
    mov  ecx, r8d
    i = 0
    REPT 8
    rol  DWORD PTR [rbx+32+4*i], cl
    i = i + 1
    ENDM
    xor  eax, eax
    mov  [rsp+32], rax
    mov  [rsp+40], rax
    mov  [rsp+48], rax
    mov  [rsp+56], rax
    lea  rsi, [rbx+144]
    lea  rdi, [rsp+32]
    mov  rcx, r8
    and  rcx, NOT 3
    rep  movsb                          ; packet[0 .. m&~3) ; rsi -> remainder
    mov  r9, r8
    and  r9, 3                          ; size_mod4
    test r8, 16
    jz   no16
    mov  eax, [rsi+r9-4]
    mov  [rsp+32+28], eax
    jmp  upd
no16:
    test r9, r9
    jz   upd
    mov  al, [rsi]
    mov  [rsp+32+16], al
    mov  rdx, r9
    shr  rdx, 1
    mov  al, [rsi+rdx]
    mov  [rsp+32+17], al
    mov  al, [rsi+r9-1]
    mov  [rsp+32+18], al
upd:
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    mov  r8d, 1
    call fast_hh_blk
done:
    add  rsp, 64
    pop  rdi
    pop  rsi
    pop  rbx
    ret
fast_hh_rem ENDP

HH_FIN MACRO name, rounds, kind
name PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    call fast_hh_rem
    mov  rcx, rbx
    mov  edx, rounds
    call fast_hh_perm
  IF kind EQ 64
    mov  rax, [rbx]
    add  rax, [rbx+32]
    add  rax, [rbx+64]
    add  rax, [rbx+96]
    bswap rax
    mov  [rdi], rax
  ELSEIF kind EQ 128
    mov  rax, [rbx]
    add  rax, [rbx+64]
    add  rax, [rbx+48]
    add  rax, [rbx+112]
    mov  rdx, [rbx+8]
    add  rdx, [rbx+72]
    add  rdx, [rbx+56]
    add  rdx, [rbx+120]
    bswap rax
    bswap rdx
    mov  [rdi], rdx
    mov  [rdi+8], rax
  ELSE
    mov  rcx, rbx
    lea  rdx, [rdi+16]
    xor  r8d, r8d
    call fast_hh_modred                 ; hash[1], hash[0] -> out+16
    mov  rcx, rbx
    mov  rdx, rdi
    mov  r8d, 16
    call fast_hh_modred                 ; hash[3], hash[2] -> out+0
  ENDIF
    add  rsp, 40
    pop  rdi
    pop  rbx
    ret
name ENDP
ENDM

; rcx = state, rdx = out (16 bytes: m1 BE, m0 BE), r8 = lane offset (0: lanes 0/1, 16: lanes 2/3)
fast_hh_modred PROC
    add  rcx, r8
    mov  r9, [rcx+40]
    add  r9, [rcx+104]                  ; a3 = v1[1] + mul1[1]
    mov  r10, [rcx+32]
    add  r10, [rcx+96]                  ; a2 = v1[0] + mul1[0]
    mov  r11, [rcx+8]
    add  r11, [rcx+72]                  ; a1 = v0[1] + mul0[1]
    mov  r8, [rcx]
    add  r8, [rcx+64]                   ; a0 = v0[0] + mul0[0]
    shl  r9, 2
    shr  r9, 2                          ; a3 &= 3FFF...
    mov  rax, r9
    shld rax, r10, 1
    xor  r11, rax
    mov  rax, r9
    shld rax, r10, 2
    xor  r11, rax                       ; m1
    lea  rax, [r10+r10]
    xor  r8, rax
    shl  r10, 2
    xor  r8, r10                        ; m0
    bswap r11
    bswap r8
    mov  [rdx], r11
    mov  [rdx+8], r8
    ret
fast_hh_modred ENDP

HH_FIN fast_hh64_fin, 4, 64
HH_FIN fast_hh128_fin, 6, 128
HH_FIN fast_hh256_fin, 10, 256
