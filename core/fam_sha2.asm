; HASHGEN-MASM family: SHA-2 (FIPS 180-4)
;   SHA-224 / SHA-256         : SHA-NI path (sha256rnds2/msg1/msg2), scalar fallback
;   SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256 : scalar x64, BMI2 rorx variant
; All compress routines take (rcx=state, rdx=data, r8=nblocks>=1) and loop internally.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC sha2_table, sha2_count, sha2_vecs, sha2_nvec

;SHA2_FORCE_SCALAR EQU 1        ; development: uncomment to test scalar paths

.const
ALIGN 16
K256 DWORD 0428a2f98h,071374491h,0b5c0fbcfh,0e9b5dba5h,03956c25bh,059f111f1h,0923f82a4h,0ab1c5ed5h
     DWORD 0d807aa98h,012835b01h,0243185beh,0550c7dc3h,072be5d74h,080deb1feh,09bdc06a7h,0c19bf174h
     DWORD 0e49b69c1h,0efbe4786h,00fc19dc6h,0240ca1cch,02de92c6fh,04a7484aah,05cb0a9dch,076f988dah
     DWORD 0983e5152h,0a831c66dh,0b00327c8h,0bf597fc7h,0c6e00bf3h,0d5a79147h,006ca6351h,014292967h
     DWORD 027b70a85h,02e1b2138h,04d2c6dfch,053380d13h,0650a7354h,0766a0abbh,081c2c92eh,092722c85h
     DWORD 0a2bfe8a1h,0a81a664bh,0c24b8b70h,0c76c51a3h,0d192e819h,0d6990624h,0f40e3585h,0106aa070h
     DWORD 019a4c116h,01e376c08h,02748774ch,034b0bcb5h,0391c0cb3h,04ed8aa4ah,05b9cca4fh,0682e6ff3h
     DWORD 0748f82eeh,078a5636fh,084c87814h,08cc70208h,090befffah,0a4506cebh,0bef9a3f7h,0c67178f2h
BSWAP32M QWORD 00405060700010203h, 00c0d0e0f08090a0bh

K512 QWORD 0428a2f98d728ae22h,07137449123ef65cdh,0b5c0fbcfec4d3b2fh,0e9b5dba58189dbbch
     QWORD 03956c25bf348b538h,059f111f1b605d019h,0923f82a4af194f9bh,0ab1c5ed5da6d8118h
     QWORD 0d807aa98a3030242h,012835b0145706fbeh,0243185be4ee4b28ch,0550c7dc3d5ffb4e2h
     QWORD 072be5d74f27b896fh,080deb1fe3b1696b1h,09bdc06a725c71235h,0c19bf174cf692694h
     QWORD 0e49b69c19ef14ad2h,0efbe4786384f25e3h,00fc19dc68b8cd5b5h,0240ca1cc77ac9c65h
     QWORD 02de92c6f592b0275h,04a7484aa6ea6e483h,05cb0a9dcbd41fbd4h,076f988da831153b5h
     QWORD 0983e5152ee66dfabh,0a831c66d2db43210h,0b00327c898fb213fh,0bf597fc7beef0ee4h
     QWORD 0c6e00bf33da88fc2h,0d5a79147930aa725h,006ca6351e003826fh,0142929670a0e6e70h
     QWORD 027b70a8546d22ffch,02e1b21385c26c926h,04d2c6dfc5ac42aedh,053380d139d95b3dfh
     QWORD 0650a73548baf63deh,0766a0abb3c77b2a8h,081c2c92e47edaee6h,092722c851482353bh
     QWORD 0a2bfe8a14cf10364h,0a81a664bbc423001h,0c24b8b70d0f89791h,0c76c51a30654be30h
     QWORD 0d192e819d6ef5218h,0d69906245565a910h,0f40e35855771202ah,0106aa07032bbd1b8h
     QWORD 019a4c116b8d2d0c8h,01e376c085141ab53h,02748774cdf8eeb99h,034b0bcb5e19b48a8h
     QWORD 0391c0cb3c5c95a63h,04ed8aa4ae3418acbh,05b9cca4f7763e373h,0682e6ff3d6b2b8a3h
     QWORD 0748f82ee5defb2fch,078a5636f43172f60h,084c87814a1f0ab72h,08cc702081a6439ech
     QWORD 090befffa23631e28h,0a4506cebde82bde9h,0bef9a3f7b2c67915h,0c67178f2e372532bh
     QWORD 0ca273eceea26619ch,0d186b8c721c0c207h,0eada7dd6cde0eb1eh,0f57d4f7fee6ed178h
     QWORD 006f067aa72176fbah,00a637dc5a2c898a6h,0113f9804bef90daeh,01b710b35131c471bh
     QWORD 028db77f523047d84h,032caab7b40c72493h,03c9ebe0a15c9bebch,0431d67c49c100d4ch
     QWORD 04cc5d4becb3e42b6h,0597f299cfc657e2ah,05fcb6fab3ad6faech,06c44198c4a475817h

.code

; ===================================================================== SHA-256 scalar
S256_ROUND MACRO pa,pb,pc,pd,pe,pf,pg,ph,idx
    mov  eax, pe
    ror  eax, 6
    mov  ebx, pe
    ror  ebx, 11
    xor  eax, ebx
    ror  ebx, 14
    xor  eax, ebx              ; S1(e)
    mov  ebx, pf
    xor  ebx, pg
    and  ebx, pe
    xor  ebx, pg               ; Ch(e,f,g)
    add  ph, eax
    add  ph, ebx
    add  ph, DWORD PTR K256[(idx)*4]
    add  ph, DWORD PTR [rsp+(idx)*4]
    add  pd, ph                ; d += T1
    mov  eax, pa
    ror  eax, 2
    mov  ebx, pa
    ror  ebx, 13
    xor  eax, ebx
    ror  ebx, 9
    xor  eax, ebx              ; S0(a)
    mov  ecx, pa
    xor  ecx, pb               ; a^b
    and  edi, ecx              ; (b^c)&(a^b)
    xor  edi, pb               ; Maj
    add  ph, eax
    add  ph, edi               ; h = T1 + T2
    mov  edi, ecx
ENDM

S256_SCHED MACRO t
    mov  eax, DWORD PTR [rsp+((t)-2)*4]
    mov  ebx, eax
    ror  eax, 17
    mov  ecx, ebx
    ror  ecx, 19
    xor  eax, ecx
    shr  ebx, 10
    xor  eax, ebx              ; s1
    mov  ebx, DWORD PTR [rsp+((t)-15)*4]
    mov  ecx, ebx
    ror  ecx, 7
    mov  edx, ebx
    ror  edx, 18
    xor  ecx, edx
    shr  ebx, 3
    xor  ecx, ebx              ; s0
    add  eax, ecx
    add  eax, DWORD PTR [rsp+((t)-7)*4]
    add  eax, DWORD PTR [rsp+((t)-16)*4]
    mov  DWORD PTR [rsp+(t)*4], eax
ENDM

sha2_c256_sc PROC FRAME
    SAVE_ALL 264                ; W[64] @0, count @256
    mov  rsi, rcx
    mov  rbp, rdx
    mov  QWORD PTR [rsp+256], r8
s256_blk:
    t = 0
    REPT 16
        mov   eax, DWORD PTR [rbp+t*4]
        bswap eax
        mov   DWORD PTR [rsp+t*4], eax
        t = t + 1
    ENDM
    t = 16
    REPT 48
        S256_SCHED t
        t = t + 1
    ENDM
    mov  r8d,  DWORD PTR [rsi]
    mov  r9d,  DWORD PTR [rsi+4]
    mov  r10d, DWORD PTR [rsi+8]
    mov  r11d, DWORD PTR [rsi+12]
    mov  r12d, DWORD PTR [rsi+16]
    mov  r13d, DWORD PTR [rsi+20]
    mov  r14d, DWORD PTR [rsi+24]
    mov  r15d, DWORD PTR [rsi+28]
    mov  edi, r9d
    xor  edi, r10d
    i = 0
    REPT 8
        S256_ROUND r8d, r9d, r10d,r11d,r12d,r13d,r14d,r15d, i+0
        S256_ROUND r15d,r8d, r9d, r10d,r11d,r12d,r13d,r14d, i+1
        S256_ROUND r14d,r15d,r8d, r9d, r10d,r11d,r12d,r13d, i+2
        S256_ROUND r13d,r14d,r15d,r8d, r9d, r10d,r11d,r12d, i+3
        S256_ROUND r12d,r13d,r14d,r15d,r8d, r9d, r10d,r11d, i+4
        S256_ROUND r11d,r12d,r13d,r14d,r15d,r8d, r9d, r10d, i+5
        S256_ROUND r10d,r11d,r12d,r13d,r14d,r15d,r8d, r9d,  i+6
        S256_ROUND r9d, r10d,r11d,r12d,r13d,r14d,r15d,r8d,  i+7
        i = i + 8
    ENDM
    add  DWORD PTR [rsi],    r8d
    add  DWORD PTR [rsi+4],  r9d
    add  DWORD PTR [rsi+8],  r10d
    add  DWORD PTR [rsi+12], r11d
    add  DWORD PTR [rsi+16], r12d
    add  DWORD PTR [rsi+20], r13d
    add  DWORD PTR [rsi+24], r14d
    add  DWORD PTR [rsi+28], r15d
    add  rbp, 64
    dec  QWORD PTR [rsp+256]
    jnz  s256_blk
    RESTORE_ALL 264
    ret
sha2_c256_sc ENDP

; ===================================================================== SHA-256 SHA-NI
; xmm1 = ABEF, xmm2 = CDGH, xmm0 = W+K, xmm3..xmm6 message words, xmm7 tmp
NI_QR MACRO m0,m1,m2,m3,i
  IF i GE 4
    sha256msg1 m0, m1
    movdqa  xmm7, m3
    palignr xmm7, m2, 4
    paddd   m0, xmm7
    sha256msg2 m0, m3
  ENDIF
    movdqa  xmm0, m0
    paddd   xmm0, XMMWORD PTR K256[(i)*16]
    sha256rnds2 xmm2, xmm1, xmm0
    pshufd  xmm0, xmm0, 0Eh
    sha256rnds2 xmm1, xmm2, xmm0
ENDM

sha2_c256_ni PROC FRAME
    sub  rsp, 88
    .allocstack 88
    movaps [rsp], xmm6
    .savexmm128 xmm6, 0
    movaps [rsp+16], xmm7
    .savexmm128 xmm7, 16
    movaps [rsp+32], xmm8
    .savexmm128 xmm8, 32
    movaps [rsp+48], xmm9
    .savexmm128 xmm9, 48
    movaps [rsp+64], xmm10
    .savexmm128 xmm10, 64
    .endprolog
    movdqa  xmm10, XMMWORD PTR BSWAP32M
    movdqu  xmm1, [rcx]             ; DCBA
    movdqu  xmm2, [rcx+16]          ; HGFE
    pshufd  xmm1, xmm1, 0B1h        ; CDAB
    pshufd  xmm2, xmm2, 1Bh         ; EFGH
    movdqa  xmm7, xmm1
    palignr xmm1, xmm2, 8           ; ABEF
    pblendw xmm2, xmm7, 0F0h        ; CDGH
ni_blk:
    movdqa  xmm8, xmm1
    movdqa  xmm9, xmm2
    movdqu  xmm3, [rdx]
    pshufb  xmm3, xmm10
    movdqu  xmm4, [rdx+16]
    pshufb  xmm4, xmm10
    movdqu  xmm5, [rdx+32]
    pshufb  xmm5, xmm10
    movdqu  xmm6, [rdx+48]
    pshufb  xmm6, xmm10
    g = 0
    REPT 4
        NI_QR xmm3,xmm4,xmm5,xmm6, g
        NI_QR xmm4,xmm5,xmm6,xmm3, g+1
        NI_QR xmm5,xmm6,xmm3,xmm4, g+2
        NI_QR xmm6,xmm3,xmm4,xmm5, g+3
        g = g + 4
    ENDM
    paddd   xmm1, xmm8
    paddd   xmm2, xmm9
    add     rdx, 64
    dec     r8
    jnz     ni_blk
    pshufd  xmm1, xmm1, 1Bh         ; FEBA
    pshufd  xmm2, xmm2, 0B1h        ; DCHG
    movdqa  xmm7, xmm1
    pblendw xmm1, xmm2, 0F0h        ; DCBA
    palignr xmm2, xmm7, 8           ; HGFE
    movdqu  [rcx], xmm1
    movdqu  [rcx+16], xmm2
    movaps xmm6,  [rsp]
    movaps xmm7,  [rsp+16]
    movaps xmm8,  [rsp+32]
    movaps xmm9,  [rsp+48]
    movaps xmm10, [rsp+64]
    add  rsp, 88
    ret
sha2_c256_ni ENDP

sha2_c256 PROC
IFNDEF SHA2_FORCE_SCALAR
    test g_cpu, HF_SHANI
    jnz  sha2_c256_ni
ENDIF
    jmp  sha2_c256_sc
sha2_c256 ENDP

; ===================================================================== SHA-512 scalar
ROR64 MACRO rx, dst, src, n
  IF rx
    rorx dst, src, n
  ELSE
    mov  dst, src
    ror  dst, n
  ENDIF
ENDM

; W[t] (raw) in [rsp+t*8]; rdi carries b^c between rounds (Maj trick)
S512_ROUND MACRO rx, pa,pb,pc,pd,pe,pf,pg,ph, t
    add  ph, QWORD PTR [rsp+(t)*8]
    ROR64 rx, rax, pe, 14
    ROR64 rx, rbx, pe, 18
    add  ph, QWORD PTR K512[(t)*8]
    xor  rax, rbx
    ROR64 rx, rbx, pe, 41
    mov  rcx, pf
    xor  rcx, pg
    xor  rax, rbx              ; S1
    and  rcx, pe
    xor  rcx, pg               ; Ch
    add  ph, rax
    add  ph, rcx               ; T1
    ROR64 rx, rax, pa, 28
    ROR64 rx, rbx, pa, 34
    add  pd, ph
    xor  rax, rbx
    ROR64 rx, rbx, pa, 39
    mov  rcx, pa
    xor  rcx, pb               ; a^b
    xor  rax, rbx              ; S0
    and  rdi, rcx
    xor  rdi, pb               ; Maj
    add  ph, rax
    add  ph, rdi
    mov  rdi, rcx
ENDM

S512_SCHED MACRO rx, t
    mov  rdx, QWORD PTR [rsp+((t)-2)*8]
    ROR64 rx, rax, rdx, 19
    ROR64 rx, rbx, rdx, 61
    shr  rdx, 6
    xor  rax, rbx
    mov  rcx, QWORD PTR [rsp+((t)-15)*8]
    xor  rax, rdx              ; s1
    ROR64 rx, rbx, rcx, 1
    ROR64 rx, rdx, rcx, 8
    shr  rcx, 7
    xor  rbx, rdx
    add  rax, QWORD PTR [rsp+((t)-7)*8]
    xor  rbx, rcx              ; s0
    add  rax, QWORD PTR [rsp+((t)-16)*8]
    add  rax, rbx
    mov  QWORD PTR [rsp+(t)*8], rax
ENDM

C512_GEN MACRO nm, rx
nm PROC FRAME
    SAVE_ALL 664                ; W[80] @0, count @640
    mov  rsi, rcx
    mov  rbp, rdx
    mov  QWORD PTR [rsp+640], r8
L_blk:
    t = 0
    REPT 16
        mov   rax, QWORD PTR [rbp+t*8]
        bswap rax
        mov   QWORD PTR [rsp+t*8], rax
        t = t + 1
    ENDM
    t = 16
    REPT 64
        S512_SCHED rx, t
        t = t + 1
    ENDM
    mov  r8,  [rsi]
    mov  r9,  [rsi+8]
    mov  r10, [rsi+16]
    mov  r11, [rsi+24]
    mov  r12, [rsi+32]
    mov  r13, [rsi+40]
    mov  r14, [rsi+48]
    mov  r15, [rsi+56]
    mov  rdi, r9
    xor  rdi, r10
    i = 0
    REPT 10
        S512_ROUND rx, r8, r9, r10,r11,r12,r13,r14,r15, i+0
        S512_ROUND rx, r15,r8, r9, r10,r11,r12,r13,r14, i+1
        S512_ROUND rx, r14,r15,r8, r9, r10,r11,r12,r13, i+2
        S512_ROUND rx, r13,r14,r15,r8, r9, r10,r11,r12, i+3
        S512_ROUND rx, r12,r13,r14,r15,r8, r9, r10,r11, i+4
        S512_ROUND rx, r11,r12,r13,r14,r15,r8, r9, r10, i+5
        S512_ROUND rx, r10,r11,r12,r13,r14,r15,r8, r9,  i+6
        S512_ROUND rx, r9, r10,r11,r12,r13,r14,r15,r8,  i+7
        i = i + 8
    ENDM
    add  [rsi],    r8
    add  [rsi+8],  r9
    add  [rsi+16], r10
    add  [rsi+24], r11
    add  [rsi+32], r12
    add  [rsi+40], r13
    add  [rsi+48], r14
    add  [rsi+56], r15
    add  rbp, 128
    dec  QWORD PTR [rsp+640]
    jnz  L_blk
    RESTORE_ALL 664
    ret
nm ENDP
ENDM

C512_GEN sha2_c512_sc, 0
C512_GEN sha2_c512_bmi, 1

sha2_c512 PROC
IFNDEF SHA2_FORCE_SCALAR
    test g_cpu, HF_BMI2
    jnz  sha2_c512_bmi
ENDIF
    jmp  sha2_c512_sc
sha2_c512 ENDP

; ===================================================================== contexts
; SHA-256 ctx: state 32 @0, len @32, n @40, buf 64 @48
S2_LEN EQU 32
S2_N   EQU 40
S2_BUF EQU 48
S2_CTX EQU 112
; SHA-512 ctx: state 64 @0, len @64, n @72, buf 128 @80
S5_LEN EQU 64
S5_N   EQU 72
S5_BUF EQU 80
S5_CTX EQU 208

; generic buffered update: buffers partials, hands whole blocks in bulk to cfn
SHA2_UPD MACRO nm, BS, BSH, OLEN, ON, OBUF, cfn
nm PROC FRAME
    SAVE_ALL 28h
    mov  r12, rcx
    mov  rsi, rdx
    mov  r13, r8
    add  QWORD PTR [r12+OLEN], r8
    mov  rax, [r12+ON]
    test rax, rax
    jz   L_bulk
    mov  rcx, BS
    sub  rcx, rax
    cmp  rcx, r13
    cmova rcx, r13
    lea  rdi, [r12+OBUF+rax]
    add  [r12+ON], rcx
    sub  r13, rcx
    rep  movsb
    cmp  QWORD PTR [r12+ON], BS
    jne  L_bulk
    mov  rcx, r12
    lea  rdx, [r12+OBUF]
    mov  r8d, 1
    call cfn
    mov  QWORD PTR [r12+ON], 0
L_bulk:
    cmp  r13, BS
    jb   L_rest
    mov  r8, r13
    shr  r8, BSH
    mov  rbx, r8
    mov  rcx, r12
    mov  rdx, rsi
    call cfn
    shl  rbx, BSH
    add  rsi, rbx
    and  r13, BS-1
L_rest:
    test r13, r13
    jz   L_fin
    lea  rdi, [r12+OBUF]
    mov  rcx, r13
    rep  movsb
    mov  [r12+ON], r13
L_fin:
    RESTORE_ALL 28h
    ret
nm ENDP
ENDM

SHA2_UPD sha2_upd256, 64,  6, S2_LEN, S2_N, S2_BUF, sha2_c256
SHA2_UPD sha2_upd512, 128, 7, S5_LEN, S5_N, S5_BUF, sha2_c512

; rcx=ctx rdx=out r8=digest bytes
sha2_fin256 PROC FRAME
    SAVE_ALL 0C8h                       ; pad @28h (128), words @0A8h (32)
    mov  rbx, rcx
    mov  r12, rdx
    mov  r13, r8
    lea  rdi, [rsp+28h]
    xor  eax, eax
    mov  ecx, 128
    rep  stosb
    lea  rdi, [rsp+28h]
    lea  rsi, [rbx+S2_BUF]
    mov  rcx, [rbx+S2_N]
    mov  rdx, rcx
    rep  movsb
    mov  BYTE PTR [rdi], 80h
    mov  r8d, 1
    cmp  rdx, 56
    jb   one
    mov  r8d, 2
one:
    mov  rax, [rbx+S2_LEN]
    shl  rax, 3
    bswap rax
    mov  rcx, r8
    shl  rcx, 6
    mov  [rsp+28h+rcx-8], rax
    mov  rcx, rbx
    lea  rdx, [rsp+28h]
    call sha2_c256
    xor  ecx, ecx
lp: mov  eax, [rbx+rcx*4]
    bswap eax
    mov  [rsp+0A8h+rcx*4], eax
    inc  ecx
    cmp  ecx, 8
    jb   lp
    lea  rsi, [rsp+0A8h]
    mov  rdi, r12
    mov  rcx, r13
    rep  movsb
    RESTORE_ALL 0C8h
    ret
sha2_fin256 ENDP

sha2_fin512 PROC FRAME
    SAVE_ALL 168h                       ; pad @28h (256), words @128h (64)
    mov  rbx, rcx
    mov  r12, rdx
    mov  r13, r8
    lea  rdi, [rsp+28h]
    xor  eax, eax
    mov  ecx, 256
    rep  stosb
    lea  rdi, [rsp+28h]
    lea  rsi, [rbx+S5_BUF]
    mov  rcx, [rbx+S5_N]
    mov  rdx, rcx
    rep  movsb
    mov  BYTE PTR [rdi], 80h
    mov  r8d, 1
    cmp  rdx, 112
    jb   one
    mov  r8d, 2
one:
    mov  rcx, r8
    shl  rcx, 7
    mov  rax, [rbx+S5_LEN]
    mov  rdx, rax
    shl  rax, 3
    shr  rdx, 61
    bswap rax
    bswap rdx
    mov  [rsp+28h+rcx-8], rax
    mov  [rsp+28h+rcx-16], rdx
    mov  rcx, rbx
    lea  rdx, [rsp+28h]
    call sha2_c512
    xor  ecx, ecx
lp: mov  rax, [rbx+rcx*8]
    bswap rax
    mov  [rsp+128h+rcx*8], rax
    inc  ecx
    cmp  ecx, 8
    jb   lp
    lea  rsi, [rsp+128h]
    mov  rdi, r12
    mov  rcx, r13
    rep  movsb
    RESTORE_ALL 168h
    ret
sha2_fin512 ENDP

; ===================================================================== init / final
sha2_set32 PROC                         ; rcx=ctx rdx=IV (8 dwords)
    movdqu xmm0, [rdx]
    movdqu [rcx], xmm0
    movdqu xmm0, [rdx+16]
    movdqu [rcx+16], xmm0
    xor  eax, eax
    mov  [rcx+S2_LEN], rax
    mov  [rcx+S2_N], rax
    ret
sha2_set32 ENDP
sha2_set64 PROC                         ; rcx=ctx rdx=IV (8 qwords)
    movdqu xmm0, [rdx]
    movdqu [rcx], xmm0
    movdqu xmm0, [rdx+16]
    movdqu [rcx+16], xmm0
    movdqu xmm0, [rdx+32]
    movdqu [rcx+32], xmm0
    movdqu xmm0, [rdx+48]
    movdqu [rcx+48], xmm0
    xor  eax, eax
    mov  [rcx+S5_LEN], rax
    mov  [rcx+S5_N], rax
    ret
sha2_set64 ENDP

sha2_i256 PROC
    lea  rdx, IV256
    jmp  sha2_set32
sha2_i256 ENDP
sha2_i224 PROC
    lea  rdx, IV224
    jmp  sha2_set32
sha2_i224 ENDP
sha2_i512 PROC
    lea  rdx, IV512
    jmp  sha2_set64
sha2_i512 ENDP
sha2_i384 PROC
    lea  rdx, IV384
    jmp  sha2_set64
sha2_i384 ENDP
sha2_i512_224 PROC
    lea  rdx, IV512_224
    jmp  sha2_set64
sha2_i512_224 ENDP
sha2_i512_256 PROC
    lea  rdx, IV512_256
    jmp  sha2_set64
sha2_i512_256 ENDP

sha2_f256 PROC
    mov  r8d, 32
    jmp  sha2_fin256
sha2_f256 ENDP
sha2_f224 PROC
    mov  r8d, 28
    jmp  sha2_fin256
sha2_f224 ENDP
sha2_f512 PROC
    mov  r8d, 64
    jmp  sha2_fin512
sha2_f512 ENDP
sha2_f384 PROC
    mov  r8d, 48
    jmp  sha2_fin512
sha2_f384 ENDP
sha2_f512_224 PROC
    mov  r8d, 28
    jmp  sha2_fin512
sha2_f512_224 ENDP
sha2_f512_256 PROC
    mov  r8d, 32
    jmp  sha2_fin512
sha2_f512_256 ENDP

; ===================================================================== tables
.const
ALIGN 16
IV256 DWORD 06a09e667h,0bb67ae85h,03c6ef372h,0a54ff53ah,0510e527fh,09b05688ch,01f83d9abh,05be0cd19h
IV224 DWORD 0c1059ed8h,0367cd507h,03070dd17h,0f70e5939h,0ffc00b31h,068581511h,064f98fa7h,0befa4fa4h
IV512 QWORD 06a09e667f3bcc908h,0bb67ae8584caa73bh,03c6ef372fe94f82bh,0a54ff53a5f1d36f1h
      QWORD 0510e527fade682d1h,09b05688c2b3e6c1fh,01f83d9abfb41bd6bh,05be0cd19137e2179h
IV384 QWORD 0cbbb9d5dc1059ed8h,0629a292a367cd507h,09159015a3070dd17h,0152fecd8f70e5939h
      QWORD 067332667ffc00b31h,08eb44a8768581511h,0db0c2e0d64f98fa7h,047b5481dbefa4fa4h
IV512_224 QWORD 08C3D37C819544DA2h,073E1996689DCD4D6h,01DFAB7AE32FF9C82h,0679DD514582F9FCFh
          QWORD 00F6D2B697BD44DA8h,077E36F7304C48942h,03F9D85A86A1D36C8h,01112E6AD91D692A1h
IV512_256 QWORD 022312194FC2BF72Ch,09F555FA3C84C64C2h,02393B86B6F53B151h,0963877195940EABDh
          QWORD 096283EE2A88EFFE3h,0BE5E1E2553863992h,02B0199FC2C85B8AAh,00EB72DDC81C52CA2h

n_sha224 BYTE "SHA-224",0
n_sha256 BYTE "SHA-256",0
n_sha384 BYTE "SHA-384",0
n_sha512 BYTE "SHA-512",0
n_s5224  BYTE "SHA-512/224",0
n_s5256  BYTE "SHA-512/256",0
ALIGN 8
sha2_table \
ALGO <OFFSET n_sha256, CAT_CRYPTO, 32, S2_CTX, AF_REC, OFFSET sha2_i256, OFFSET sha2_upd256, OFFSET sha2_f256>
ALGO <OFFSET n_sha512, CAT_CRYPTO, 64, S5_CTX, AF_REC, OFFSET sha2_i512, OFFSET sha2_upd512, OFFSET sha2_f512>
ALGO <OFFSET n_sha224, CAT_CRYPTO, 28, S2_CTX, 0,      OFFSET sha2_i224, OFFSET sha2_upd256, OFFSET sha2_f224>
ALGO <OFFSET n_sha384, CAT_CRYPTO, 48, S5_CTX, 0,      OFFSET sha2_i384, OFFSET sha2_upd512, OFFSET sha2_f384>
ALGO <OFFSET n_s5224,  CAT_CRYPTO, 28, S5_CTX, 0,      OFFSET sha2_i512_224, OFFSET sha2_upd512, OFFSET sha2_f512_224>
ALGO <OFFSET n_s5256,  CAT_CRYPTO, 32, S5_CTX, 0,      OFFSET sha2_i512_256, OFFSET sha2_upd512, OFFSET sha2_f512_256>
sha2_table_end LABEL BYTE
sha2_count DWORD (sha2_table_end - sha2_table) / SIZEOF ALGO

m_empty BYTE 0
m_abc   BYTE "abc",0
m_448   BYTE "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",0
m_896   BYTE "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",0
m_a     BYTE "a",0
; SHA-256
h256_0 BYTE "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0
h256_1 BYTE "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",0
h256_2 BYTE "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",0
h256_3 BYTE "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",0
h256_4 BYTE "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",0
; SHA-224
h224_0 BYTE "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",0
h224_1 BYTE "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",0
h224_2 BYTE "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",0
h224_3 BYTE "c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3",0
h224_4 BYTE "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",0
; SHA-512
h512_0 BYTE "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",0
h512_1 BYTE "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",0
h512_2 BYTE "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",0
h512_3 BYTE "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",0
h512_4 BYTE "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",0
; SHA-384
h384_0 BYTE "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",0
h384_1 BYTE "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",0
h384_2 BYTE "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b",0
h384_3 BYTE "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",0
h384_4 BYTE "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",0
; SHA-512/224
h5224_0 BYTE "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",0
h5224_1 BYTE "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",0
h5224_2 BYTE "e5302d6d54bb242275d1e7622d68df6eb02dedd13f564c13dbda2174",0
h5224_3 BYTE "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9",0
h5224_4 BYTE "37ab331d76f0d36de422bd0edeb22a28accd487b7a8453ae965dd287",0
; SHA-512/256
h5256_0 BYTE "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",0
h5256_1 BYTE "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",0
h5256_2 BYTE "bde8e1f9f19bb9fd3406c90ec6bc47bd36d8ada9f11880dbc8a22a7078b6a461",0
h5256_3 BYTE "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",0
h5256_4 BYTE "9a59a052930187a97038cae692f30708aa6491923ef5194394dc68d56c74fb21",0
ALIGN 8
VSET MACRO nm, pre
VEC <OFFSET nm, OFFSET m_empty, 0,   1,       OFFSET pre&_0>
VEC <OFFSET nm, OFFSET m_abc,   3,   1,       OFFSET pre&_1>
VEC <OFFSET nm, OFFSET m_448,   56,  1,       OFFSET pre&_2>
VEC <OFFSET nm, OFFSET m_896,   112, 1,       OFFSET pre&_3>
VEC <OFFSET nm, OFFSET m_a,     1,   1000000, OFFSET pre&_4>
ENDM
sha2_vecs LABEL BYTE
VSET n_sha256, h256
VSET n_sha224, h224
VSET n_sha512, h512
VSET n_sha384, h384
VSET n_s5224,  h5224
VSET n_s5256,  h5256
sha2_vecs_end LABEL BYTE
sha2_nvec DWORD (sha2_vecs_end - sha2_vecs) / SIZEOF VEC

END
