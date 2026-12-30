; HASHGEN-MASM family: sha3 - Keccak / SHA-3 / SP 800-185 / RFC 9861
;
; One Keccak-p[1600, n] core (n = 24, 14 or 12) shared by all rows:
;   * AVX-512 path: lane i of the state lives in zmm<i> (i = x + 5y); theta uses vpternlogq,
;     rho+pi is a single 24-cycle of non-destructive vprolq, chi is one vpternlogq per lane.
;     The same round code runs 1 state (qword 0 of each register) or 8 independent states
;     (qword j = state j), which the tree modes (KangarooTwelve, MarsupilamiFourteen,
;     ParallelHash) use to hash 8 leaf chunks of 8192 bytes at once (gather/scatter I/O).
;   * scalar x64 fallback (in-memory state) when AVX-512 is not available.
;
; Fixed parameters of the rows (documented per contract):
;   cSHAKE128/256   N = "",  S = "HashForge64"                      (L = 256 / 512 bits)
;   KMAC128/256     K = "HashForge64", S = ""                       (L = 256 / 512 bits)
;   TupleHash128/256  the whole message is one tuple element, S = "" (L = 256 / 512 bits)
;   ParallelHash128/256  B = 8192 bytes, S = ""                     (L = 256 / 512 bits)
;   KangarooTwelve (KT128, RFC 9861)  customization C = "", 32-byte output
;   MarsupilamiFourteen  original K12-paper M14: Keccak-p[1600,14], rate 136, 64-byte CVs,
;                        C = "", 64-byte output (not KT256, which uses 12 rounds)
;   TurboSHAKE128/256  D = 0x1F (RFC 9861), 32 / 64-byte output
;   SHAKE128/256       256 / 512-bit output;  Keccak-*: original pad byte 0x01
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC sha3_table, sha3_count, sha3_vecs, sha3_nvec

SHA3_FORCE_SCALAR EQU 0         ; 1 = always use the scalar paths (testing only)

; ---- parameter block (KP) ----
KP_RATE EQU 0
KP_RND  EQU 8
KP_PAD  EQU 12
KP_OLEN EQU 16
KP_P1   EQU 24                  ; prefix 1 (absorbed, then zero padded to the rate)
KP_P1L  EQU 32
KP_P2   EQU 40                  ; prefix 2 (same)
KP_P2L  EQU 48
KP_SUF  EQU 56                  ; constant suffix absorbed at final (right_encode(L), FF FF)
KP_SUFL EQU 64

KPARAM MACRO lbl, rate, rnd, pad, olen, p1, p1l, p2, p2l, sf, sfl
lbl QWORD rate
    DWORD rnd, pad
    QWORD olen, p1, p1l, p2, p2l, sf, sfl
ENDM

; ---- sponge ctx ----
SP_POS  EQU 200
SP_PAR  EQU 208
SP_SIZE EQU 224
; ---- TupleHash ctx ----
TH_BUF  EQU 224                 ; HFBUF
TH_ENC  EQU 256
TH_SIZE EQU 288
; ---- tree ctx (K12 / M14 / ParallelHash) ----
T_FIN   EQU 0                   ; final-node sponge
T_LEAF  EQU 224                 ; current leaf sponge
T_TP    EQU 448
T_CNT   EQU 456                 ; bytes in S0 (phase 0) or current leaf (phase 1)
T_NL    EQU 464                 ; completed leaves
T_PH    EQU 472
T_SCR   EQU 512                 ; 8 CVs (512 bytes)
T_ENC   EQU 1024
TR_SIZE EQU 1056
; tree params
TP_LEAF EQU 0
TP_FI   EQU 8
TP_FT   EQU 16
TP_KIND EQU 24                  ; 0 = KangarooTwelve style, 1 = ParallelHash
TP_CV   EQU 32
CHUNK   EQU 8192

.const
ALIGN 16
sha3_rc QWORD 00000000000000001h,00000000000008082h,0800000000000808Ah,08000000080008000h
        QWORD 0000000000000808Bh,00000000080000001h,08000000080008081h,08000000000008009h
        QWORD 0000000000000008Ah,00000000000000088h,00000000080008009h,0000000008000000Ah
        QWORD 0000000008000808Bh,0800000000000008Bh,08000000000008089h,08000000000008003h
        QWORD 08000000000008002h,08000000000000080h,0000000000000800Ah,0800000008000000Ah
        QWORD 08000000080008081h,08000000000008080h,00000000080000001h,08000000080008008h
ALIGN 16
sha3_idx8192 QWORD 0, 8192, 16384, 24576, 32768, 40960, 49152, 57344
sha3_idx168  QWORD 0, 168, 336, 504, 672, 840, 1008, 1176
sha3_idx136  QWORD 0, 136, 272, 408, 544, 680, 816, 952
sha3_idx64   QWORD 0, 64, 128, 192, 256, 320, 384, 448
sha3_idx32   QWORD 0, 32, 64, 96, 128, 160, 192, 224

cs128_pre BYTE 01h,0A8h,01h,00h,01h,58h,"HashForge64"
cs256_pre BYTE 01h,088h,01h,00h,01h,58h,"HashForge64"
km128_p1  BYTE 01h,0A8h,01h,20h,"KMAC",01h,00h
km256_p1  BYTE 01h,088h,01h,20h,"KMAC",01h,00h
km128_p2  BYTE 01h,0A8h,01h,58h,"HashForge64"
km256_p2  BYTE 01h,088h,01h,58h,"HashForge64"
th128_pre BYTE 01h,0A8h,01h,48h,"TupleHash",01h,00h
th256_pre BYTE 01h,088h,01h,48h,"TupleHash",01h,00h
ph128_pre BYTE 01h,0A8h,01h,60h,"ParallelHash",01h,00h
ph256_pre BYTE 01h,088h,01h,60h,"ParallelHash",01h,00h
re256     BYTE 01h,00h,02h      ; right_encode(256)
re512     BYTE 02h,00h,02h      ; right_encode(512)
ph_leb    BYTE 02h,20h,00h      ; left_encode(8192)
k12_sep   BYTE 03h,0,0,0,0,0,0,0
ffff      BYTE 0FFh,0FFh
zero1     BYTE 0

ALIGN 8
KPARAM P_S3_224, 144,24,06h,28, 0,0,0,0,0,0
KPARAM P_S3_256, 136,24,06h,32, 0,0,0,0,0,0
KPARAM P_S3_384, 104,24,06h,48, 0,0,0,0,0,0
KPARAM P_S3_512,  72,24,06h,64, 0,0,0,0,0,0
KPARAM P_SHK128, 168,24,1Fh,32, 0,0,0,0,0,0
KPARAM P_SHK256, 136,24,1Fh,64, 0,0,0,0,0,0
KPARAM P_KC_224, 144,24,01h,28, 0,0,0,0,0,0
KPARAM P_KC_256, 136,24,01h,32, 0,0,0,0,0,0
KPARAM P_KC_384, 104,24,01h,48, 0,0,0,0,0,0
KPARAM P_KC_512,  72,24,01h,64, 0,0,0,0,0,0
KPARAM P_CS128,  168,24,04h,32, OFFSET cs128_pre,17, 0,0, 0,0
KPARAM P_CS256,  136,24,04h,64, OFFSET cs256_pre,17, 0,0, 0,0
KPARAM P_KM128,  168,24,04h,32, OFFSET km128_p1,10, OFFSET km128_p2,15, OFFSET re256,3
KPARAM P_KM256,  136,24,04h,64, OFFSET km256_p1,10, OFFSET km256_p2,15, OFFSET re512,3
KPARAM P_TH128,  168,24,04h,32, OFFSET th128_pre,15, 0,0, OFFSET re256,3
KPARAM P_TH256,  136,24,04h,64, OFFSET th256_pre,15, 0,0, OFFSET re512,3
KPARAM P_PH128,  168,24,04h,32, OFFSET ph128_pre,18, 0,0, OFFSET re256,3
KPARAM P_PH256,  136,24,04h,64, OFFSET ph256_pre,18, 0,0, OFFSET re512,3
KPARAM P_K12F7,  168,12,07h,32, 0,0,0,0,0,0
KPARAM P_K12F6,  168,12,06h,32, 0,0,0,0, OFFSET ffff,2
KPARAM P_K12L,   168,12,0Bh,32, 0,0,0,0,0,0
KPARAM P_M14F7,  136,14,07h,64, 0,0,0,0,0,0
KPARAM P_M14F6,  136,14,06h,64, 0,0,0,0, OFFSET ffff,2
KPARAM P_M14L,   136,14,0Bh,64, 0,0,0,0,0,0
KPARAM P_TS128,  168,12,1Fh,32, 0,0,0,0,0,0
KPARAM P_TS256,  136,12,1Fh,64, 0,0,0,0,0,0
TP_K12   QWORD OFFSET P_K12L,  OFFSET P_K12F7, OFFSET P_K12F6, 0, 32
TP_M14   QWORD OFFSET P_M14L,  OFFSET P_M14F7, OFFSET P_M14F6, 0, 64
TP_PH128 QWORD OFFSET P_SHK128, OFFSET P_PH128, OFFSET P_PH128, 1, 32
TP_PH256 QWORD OFFSET P_SHK256, OFFSET P_PH256, OFFSET P_PH256, 1, 64

; ======================= round macros =======================
ZR MACRO n:REQ
    LOCAL t
    t = n
    EXITM @CatStr(<zmm>, %t)
ENDM

GR MACRO n:REQ
    LOCAL t
    t = n
    IF t EQ 0
        EXITM <r8>
    ELSEIF t EQ 1
        EXITM <r9>
    ELSEIF t EQ 2
        EXITM <r11>
    ELSEIF t EQ 3
        EXITM <r12>
    ELSE
        EXITM <r13>
    ENDIF
ENDM

; rho + pi as one cycle, walked backwards: lane dst = rol(lane src, r)
PI_SEQ MACRO m
    m 1,6,44
    m 6,9,20
    m 9,22,61
    m 22,14,39
    m 14,20,18
    m 20,2,62
    m 2,12,43
    m 12,13,25
    m 13,19,8
    m 19,23,56
    m 23,15,41
    m 15,4,27
    m 4,24,14
    m 24,21,2
    m 21,8,55
    m 8,16,45
    m 16,5,36
    m 5,3,28
    m 3,18,21
    m 18,17,15
    m 17,11,10
    m 11,7,6
    m 7,10,3
ENDM
ZRP MACRO d, s, r
    vprolq ZR(d), ZR(s), r
ENDM
SRP MACRO d, s, r
    mov  rax, QWORD PTR [rsi+8*(s)]
    rol  rax, r
    mov  QWORD PTR [rsi+8*(d)], rax
ENDM

; one round on zmm0..24; zmm25..31 scratch; r10 -> round constant
KROUND MACRO
    LOCAL x, y
    x = 0
    REPT 5
        vmovdqa64  ZR(25+x), ZR(x)
        vpternlogq ZR(25+x), ZR(x+5), ZR(x+10), 96h
        vpternlogq ZR(25+x), ZR(x+15), ZR(x+20), 96h
        x = x + 1
    ENDM
    x = 0
    REPT 5
        vprolq zmm30, ZR(25+((x+1) MOD 5)), 1
        y = 0
        REPT 5
            vpternlogq ZR(x+5*y), ZR(25+((x+4) MOD 5)), zmm30, 96h
            y = y + 1
        ENDM
        x = x + 1
    ENDM
    vmovdqa64 zmm30, zmm1
    PI_SEQ ZRP
    vprolq zmm10, zmm30, 1
    y = 0
    REPT 5
        vmovdqa64  zmm30, ZR(5*y)
        vmovdqa64  zmm31, ZR(5*y+1)
        vpternlogq ZR(5*y),   ZR(5*y+1), ZR(5*y+2), 0D2h
        vpternlogq ZR(5*y+1), ZR(5*y+2), ZR(5*y+3), 0D2h
        vpternlogq ZR(5*y+2), ZR(5*y+3), ZR(5*y+4), 0D2h
        vpternlogq ZR(5*y+3), ZR(5*y+4), zmm30,     0D2h
        vpternlogq ZR(5*y+4), zmm30,     zmm31,     0D2h
        y = y + 1
    ENDM
    vpxorq zmm0, zmm0, QWORD BCST [r10]
    add  r10, 8
ENDM

; permutation with the round count of param block prm (uses r10, r11)
KPERM MACRO prm
    LOCAL rl
    mov  r11d, DWORD PTR [prm+KP_RND]
    shl  r11d, 3
    lea  r10, sha3_rc+192
    sub  r10, r11
    mov  r11d, DWORD PTR [prm+KP_RND]
rl:
    KROUND
    dec  r11d
    jnz  rl
ENDM

; scalar round on [rsi]; r10 -> round constant
SROUND MACRO
    LOCAL x, y
    x = 0
    REPT 5
        mov  GR(x), QWORD PTR [rsi+8*x]
        xor  GR(x), QWORD PTR [rsi+8*(x+5)]
        xor  GR(x), QWORD PTR [rsi+8*(x+10)]
        xor  GR(x), QWORD PTR [rsi+8*(x+15)]
        xor  GR(x), QWORD PTR [rsi+8*(x+20)]
        x = x + 1
    ENDM
    x = 0
    REPT 5
        mov  rax, GR((x+1) MOD 5)
        rol  rax, 1
        xor  rax, GR((x+4) MOD 5)
        y = 0
        REPT 5
            xor  QWORD PTR [rsi+8*(x+5*y)], rax
            y = y + 1
        ENDM
        x = x + 1
    ENDM
    mov  r14, QWORD PTR [rsi+8]
    PI_SEQ SRP
    rol  r14, 1
    mov  QWORD PTR [rsi+80], r14
    y = 0
    REPT 5
        x = 0
        REPT 5
            mov  GR(x), QWORD PTR [rsi+8*(5*y+x)]
            x = x + 1
        ENDM
        x = 0
        REPT 5
            mov  rax, GR((x+1) MOD 5)
            not  rax
            and  rax, GR((x+2) MOD 5)
            xor  rax, GR(x)
            mov  QWORD PTR [rsi+8*(5*y+x)], rax
            x = x + 1
        ENDM
        y = y + 1
    ENDM
    mov  rax, QWORD PTR [r10]
    xor  QWORD PTR [rsi], rax
    add  r10, 8
ENDM

; single state: xor one rate block at [rdx] (eax = rate bytes)
XL MACRO i
    vmovq  xmm26, QWORD PTR [rdx+8*(i)]
    vpxorq ZR(i), ZR(i), zmm26
ENDM
XLANES MACRO
    LOCAL done, li
    li = 0
    REPT 9
        XL li
        li = li + 1
    ENDM
    cmp  eax, 72
    jbe  done
    REPT 4
        XL li
        li = li + 1
    ENDM
    cmp  eax, 104
    jbe  done
    REPT 4
        XL li
        li = li + 1
    ENDM
    cmp  eax, 136
    jbe  done
    XL 17
    cmp  eax, 144
    jbe  done
    XL 18
    XL 19
    XL 20
done:
ENDM

; 8 states: lane i of state j ^= qword [base + zmm25[j] + 8i]  (eax = rate, 136 or 168)
GL MACRO i, base
    LOCAL t
    t = (i) MOD 4
    IF t EQ 0
        kxnorb k1, k1, k1
        vpgatherqq zmm26{k1}, QWORD PTR [base+zmm25+8*(i)]
        vpxorq ZR(i), ZR(i), zmm26
    ELSEIF t EQ 1
        kxnorb k2, k2, k2
        vpgatherqq zmm27{k2}, QWORD PTR [base+zmm25+8*(i)]
        vpxorq ZR(i), ZR(i), zmm27
    ELSEIF t EQ 2
        kxnorb k3, k3, k3
        vpgatherqq zmm28{k3}, QWORD PTR [base+zmm25+8*(i)]
        vpxorq ZR(i), ZR(i), zmm28
    ELSE
        kxnorb k4, k4, k4
        vpgatherqq zmm29{k4}, QWORD PTR [base+zmm25+8*(i)]
        vpxorq ZR(i), ZR(i), zmm29
    ENDIF
ENDM
GLANES MACRO base
    LOCAL done, li
    li = 0
    REPT 17
        GL li, base
        li = li + 1
    ENDM
    cmp  eax, 136
    jbe  done
    REPT 4
        GL li, base
        li = li + 1
    ENDM
done:
ENDM

SAVEX MACRO
    LOCAL q
    q = 6
    REPT 10
        vmovdqa XMMWORD PTR [rsp+16*(q-6)], @CatStr(<xmm>, %q)
        .savexmm128 @CatStr(<xmm>, %q), 16*(q-6)
        q = q + 1
    ENDM
ENDM
RESTX MACRO
    LOCAL q
    q = 6
    REPT 10
        vmovdqa @CatStr(<xmm>, %q), XMMWORD PTR [rsp+16*(q-6)]
        q = q + 1
    ENDM
ENDM

.code
; ======================= core =======================
; sha3_kblocks(rcx = state, rdx = data or 0 (no xor, 1 permutation), r8 = blocks, r9 = KP*)
sha3_kblocks PROC
IF SHA3_FORCE_SCALAR EQ 0
    test DWORD PTR g_cpu, HF_AVX512
    jnz  sha3_kblocks_avx
ENDIF
    jmp  sha3_kblocks_sc
sha3_kblocks ENDP

sha3_kblocks_avx PROC FRAME
    sub  rsp, 168
    .allocstack 168
    SAVEX
    .endprolog
    li = 0
    REPT 25
        vmovq @CatStr(<xmm>, %li), QWORD PTR [rcx+8*li]
        li = li + 1
    ENDM
    mov  eax, DWORD PTR [r9+KP_RATE]
blk:
    test rdx, rdx
    jz   noxor
    XLANES
    add  rdx, rax
noxor:
    KPERM r9
    dec  r8
    jnz  blk
    li = 0
    REPT 25
        vmovq QWORD PTR [rcx+8*li], @CatStr(<xmm>, %li)
        li = li + 1
    ENDM
    vzeroupper
    RESTX
    add  rsp, 168
    ret
sha3_kblocks_avx ENDP

sha3_kblocks_sc PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    mov  rdi, rdx
    mov  rbx, r8
    mov  rbp, r9
blk:
    test rdi, rdi
    jz   nx
    mov  ecx, DWORD PTR [rbp+KP_RATE]
    shr  ecx, 3
    xor  edx, edx
xl: mov  rax, [rdi+rdx*8]
    xor  [rsi+rdx*8], rax
    inc  edx
    cmp  edx, ecx
    jb   xl
    mov  eax, DWORD PTR [rbp+KP_RATE]
    add  rdi, rax
nx: mov  r15d, DWORD PTR [rbp+KP_RND]
    lea  r10, sha3_rc+192
    mov  eax, r15d
    shl  eax, 3
    sub  r10, rax
rl:
    SROUND
    dec  r15d
    jnz  rl
    dec  rbx
    jnz  blk
    RESTORE_ALL 28h
    ret
sha3_kblocks_sc ENDP

; sha3_x8(rcx = 8 consecutive 8192-byte chunks, rdx = leaf KP*, r8 = out 8*olen bytes)
sha3_x8 PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 1512
    .allocstack 1512
    SAVEX
    .endprolog
    li = 0
    REPT 25
        vpxorq @CatStr(<xmm>, %li), @CatStr(<xmm>, %li), @CatStr(<xmm>, %li)
        li = li + 1
    ENDM
    li = 0
    REPT 21                                 ; zero the padded-tail buffer
        vmovdqu64 ZMMWORD PTR [rsp+160+64*li], zmm0
        li = li + 1
    ENDM
    mov  rsi, rdx
    mov  r9d, DWORD PTR [rsi+KP_RATE]
    mov  eax, CHUNK
    xor  edx, edx
    div  r9d
    mov  r9d, eax                           ; full blocks per chunk
    mov  QWORD PTR [rsp+1504], rdx          ; tail bytes
    mov  eax, DWORD PTR [rsi+KP_RATE]
blk:
    vmovdqu64 zmm25, ZMMWORD PTR sha3_idx8192
    GLANES rcx
    KPERM rsi
    add  rcx, rax
    dec  r9d
    jnz  blk
    ; padded tails of the 8 chunks
    mov  rdx, rsi
    mov  r10, rcx
    lea  r11, [rsp+160]
    mov  r9d, 8
tl: mov  rsi, r10
    mov  rdi, r11
    mov  rcx, QWORD PTR [rsp+1504]
    rep  movsb
    mov  ecx, DWORD PTR [rdx+KP_PAD]
    xor  BYTE PTR [rdi], cl
    xor  BYTE PTR [r11+rax-1], 80h
    add  r10, CHUNK
    add  r11, rax
    dec  r9d
    jnz  tl
    lea  r9, sha3_idx168
    cmp  eax, 168
    je   @F
    lea  r9, sha3_idx136
@@: vmovdqu64 zmm25, ZMMWORD PTR [r9]
    lea  rcx, [rsp+160]
    GLANES rcx
    KPERM rdx
    ; scatter CVs: state j lane i -> out[j*olen + 8i]
    mov  rax, QWORD PTR [rdx+KP_OLEN]
    lea  r9, sha3_idx32
    cmp  eax, 64
    jne  @F
    lea  r9, sha3_idx64
@@: vmovdqu64 zmm25, ZMMWORD PTR [r9]
    li = 0
    REPT 4
        kxnorb k1, k1, k1
        vpscatterqq QWORD PTR [r8+zmm25+8*li]{k1}, ZR(li)
        li = li + 1
    ENDM
    cmp  eax, 64
    jne  sdone
    REPT 4
        kxnorb k1, k1, k1
        vpscatterqq QWORD PTR [r8+zmm25+8*li]{k1}, ZR(li)
        li = li + 1
    ENDM
sdone:
    vzeroupper
    RESTX
    add  rsp, 1512
    pop  rdi
    pop  rsi
    ret
sha3_x8 ENDP

; ======================= sponge =======================
; sha3_sp_absorb(rcx = ctx, rdx = p, r8 = n)
sha3_sp_absorb PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  rbp, [rbx+SP_PAR]
    mov  r12, [rbp+KP_RATE]
top:
    test rdi, rdi
    jz   done
    mov  rax, [rbx+SP_POS]
    test rax, rax
    jnz  bytes
    cmp  rdi, r12
    jb   bytes
    mov  rax, rdi
    xor  edx, edx
    div  r12
    mov  r13, rax
    imul r13, r12
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, rax
    mov  r9, rbp
    call sha3_kblocks
    add  rsi, r13
    sub  rdi, r13
    jmp  top
bytes:
    movzx edx, BYTE PTR [rsi]
    xor  BYTE PTR [rbx+rax], dl
    inc  rax
    inc  rsi
    dec  rdi
    cmp  rax, r12
    je   full
    test rdi, rdi
    jnz  bytes
    mov  [rbx+SP_POS], rax
    jmp  done
full:
    mov  QWORD PTR [rbx+SP_POS], 0
    mov  rcx, rbx
    xor  edx, edx
    mov  r8d, 1
    mov  r9, rbp
    call sha3_kblocks
    jmp  top
done:
    RESTORE_ALL 28h
    ret
sha3_sp_absorb ENDP

; bytepad helper: if a block is partially filled, zero-fill it (implicit) and permute
; rcx = ctx
sha3_sp_padblk PROC FRAME
    sub  rsp, 28h
    .allocstack 28h
    .endprolog
    cmp  QWORD PTR [rcx+SP_POS], 0
    je   @F
    mov  QWORD PTR [rcx+SP_POS], 0
    mov  r9, [rcx+SP_PAR]
    xor  edx, edx
    mov  r8d, 1
    call sha3_kblocks
@@: add  rsp, 28h
    ret
sha3_sp_padblk ENDP

; sha3_sp_init(rcx = ctx, rdx = KP*)
sha3_sp_init PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 28h
    .allocstack 28h
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    xor  eax, eax
    li = 0
    REPT 25
        mov  [rbx+8*li], rax
        li = li + 1
    ENDM
    mov  [rbx+SP_POS], rax
    mov  [rbx+SP_PAR], rsi
    mov  r8, [rsi+KP_P1L]
    test r8, r8
    jz   p2
    mov  rcx, rbx
    mov  rdx, [rsi+KP_P1]
    call sha3_sp_absorb
    mov  rcx, rbx
    call sha3_sp_padblk
p2: mov  r8, [rsi+KP_P2L]
    test r8, r8
    jz   done
    mov  rcx, rbx
    mov  rdx, [rsi+KP_P2]
    call sha3_sp_absorb
    mov  rcx, rbx
    call sha3_sp_padblk
done:
    add  rsp, 28h
    pop  rsi
    pop  rbx
    ret
sha3_sp_init ENDP

; sha3_sp_final(rcx = ctx, rdx = out)
sha3_sp_final PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rsi, [rbx+SP_PAR]
    mov  r8, [rsi+KP_SUFL]
    test r8, r8
    jz   np
    mov  rdx, [rsi+KP_SUF]
    call sha3_sp_absorb
np: mov  rax, [rbx+SP_POS]
    mov  ecx, DWORD PTR [rsi+KP_PAD]
    xor  BYTE PTR [rbx+rax], cl
    mov  rax, [rsi+KP_RATE]
    xor  BYTE PTR [rbx+rax-1], 80h
    mov  rcx, rbx
    xor  edx, edx
    mov  r8d, 1
    mov  r9, rsi
    call sha3_kblocks
    mov  rcx, [rsi+KP_OLEN]
    mov  rsi, rbx
    rep  movsb
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
sha3_sp_final ENDP

; sha3_enc(rcx = value, rdx = out, r8d = 0 left_encode / 1 right_encode / 2 K12 length_encode) -> rax = bytes
sha3_enc PROC
    mov  r9, rcx
    xor  r10d, r10d
    test r9, r9
    jz   zero
    bsr  rax, r9
    shr  eax, 3
    inc  eax
    mov  r10d, eax
    jmp  have
zero:
    cmp  r8d, 2
    je   have
    mov  r10d, 1
have:
    mov  r11, rdx
    test r8d, r8d
    jnz  @F
    mov  [r11], r10b
    inc  r11
@@: mov  rax, r9
    bswap rax
    mov  [rsp+8], rax                       ; caller-owned shadow space
    lea  rcx, [rsp+16]
    sub  rcx, r10
    xor  eax, eax
cp: cmp  eax, r10d
    jae  cpd
    mov  r9b, [rcx+rax]
    mov  [r11+rax], r9b
    inc  eax
    jmp  cp
cpd:add  r11, r10
    test r8d, r8d
    jz   @F
    mov  [r11], r10b
    inc  r11
@@: mov  rax, r11
    sub  rax, rdx
    ret
sha3_enc ENDP

; ======================= TupleHash (needs |X| up front: buffered) =======================
sha3_th_init PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    call sha3_sp_init
    lea  rcx, [rbx+TH_BUF]
    call hf_buf_init
    add  rsp, 20h
    pop  rbx
    ret
sha3_th_init ENDP

sha3_th_update PROC
    add  rcx, TH_BUF
    jmp  hf_buf_append
sha3_th_update ENDP

sha3_th_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  rcx, [rbx+TH_BUF+8]
    shl  rcx, 3
    lea  rdx, [rbx+TH_ENC]
    xor  r8d, r8d
    call sha3_enc
    mov  r8, rax
    mov  rcx, rbx
    lea  rdx, [rbx+TH_ENC]
    call sha3_sp_absorb
    mov  rcx, rbx
    mov  rdx, [rbx+TH_BUF]
    mov  r8, [rbx+TH_BUF+8]
    call sha3_sp_absorb
    lea  rcx, [rbx+TH_BUF]
    call hf_buf_free
    mov  rcx, rbx
    mov  rdx, r12
    call sha3_sp_final
    RESTORE_ALL 28h
    ret
sha3_th_final ENDP

; ======================= tree modes =======================
sha3_tr_init PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 28h
    .allocstack 28h
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  [rbx+T_TP], rsi
    xor  eax, eax
    mov  [rbx+T_CNT], rax
    mov  [rbx+T_NL], rax
    mov  [rbx+T_PH], rax
    mov  rdx, [rsi+TP_FI]
    call sha3_sp_init
    cmp  QWORD PTR [rsi+TP_KIND], 1
    jne  done
    mov  QWORD PTR [rbx+T_PH], 1
    mov  rcx, rbx
    lea  rdx, ph_leb
    mov  r8d, 3
    call sha3_sp_absorb
done:
    add  rsp, 28h
    pop  rsi
    pop  rbx
    ret
sha3_tr_init ENDP

; finish the current leaf and absorb its chaining value into the final node
sha3_tr_leafdone PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 20h
    .allocstack 20h
    .endprolog
    mov  rbx, rcx
    lea  rcx, [rbx+T_LEAF]
    lea  rdx, [rbx+T_SCR]
    call sha3_sp_final
    mov  rax, [rbx+T_TP]
    mov  r8, [rax+TP_CV]
    mov  rcx, rbx
    lea  rdx, [rbx+T_SCR]
    call sha3_sp_absorb
    inc  QWORD PTR [rbx+T_NL]
    mov  QWORD PTR [rbx+T_CNT], 0
    add  rsp, 20h
    pop  rbx
    ret
sha3_tr_leafdone ENDP

sha3_tr_update PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  rbp, [rbx+T_TP]
top:
    test rdi, rdi
    jz   done
    cmp  QWORD PTR [rbx+T_PH], 0
    jne  lph
    ; phase 0 (K12/M14): first chunk S0 goes straight into the final node
    mov  r12d, CHUNK
    sub  r12, [rbx+T_CNT]
    cmp  r12, rdi
    cmova r12, rdi
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, r12
    call sha3_sp_absorb
    add  rsi, r12
    sub  rdi, r12
    add  [rbx+T_CNT], r12
    cmp  QWORD PTR [rbx+T_CNT], CHUNK
    jne  top
    mov  rcx, rbx
    lea  rdx, k12_sep
    mov  r8d, 8
    call sha3_sp_absorb
    mov  QWORD PTR [rbx+T_PH], 1
    mov  QWORD PTR [rbx+T_CNT], 0
    mov  rax, [rbp+TP_FT]
    mov  [rbx+SP_PAR], rax
    jmp  top
lph:
    cmp  QWORD PTR [rbx+T_CNT], 0
    jne  part
IF SHA3_FORCE_SCALAR EQ 0
    cmp  rdi, 8*CHUNK
    jb   p0
    test DWORD PTR g_cpu, HF_AVX512
    jz   p0
    mov  rcx, rsi
    mov  rdx, [rbp+TP_LEAF]
    lea  r8, [rbx+T_SCR]
    call sha3_x8
    mov  rcx, rbx
    lea  rdx, [rbx+T_SCR]
    mov  r8, [rbp+TP_CV]
    shl  r8, 3
    call sha3_sp_absorb
    add  QWORD PTR [rbx+T_NL], 8
    add  rsi, 8*CHUNK
    sub  rdi, 8*CHUNK
    jmp  top
ENDIF
p0: lea  rcx, [rbx+T_LEAF]
    mov  rdx, [rbp+TP_LEAF]
    call sha3_sp_init
part:
    mov  r12d, CHUNK
    sub  r12, [rbx+T_CNT]
    cmp  r12, rdi
    cmova r12, rdi
    lea  rcx, [rbx+T_LEAF]
    mov  rdx, rsi
    mov  r8, r12
    call sha3_sp_absorb
    add  rsi, r12
    sub  rdi, r12
    add  [rbx+T_CNT], r12
    cmp  QWORD PTR [rbx+T_CNT], CHUNK
    jne  top
    mov  rcx, rbx
    call sha3_tr_leafdone
    jmp  top
done:
    RESTORE_ALL 28h
    ret
sha3_tr_update ENDP

sha3_tr_final PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r12, rdx
    mov  rbp, [rbx+T_TP]
    cmp  QWORD PTR [rbp+TP_KIND], 0
    jne  leaf
    ; K12: S = M || length_encode(|C| = 0) = M || 00
    mov  rcx, rbx
    lea  rdx, zero1
    mov  r8d, 1
    cmp  QWORD PTR [rbx+T_PH], 0
    jne  ktree
    call sha3_sp_absorb                     ; |S| <= 8192: single node, D = 07
    jmp  fin
ktree: call sha3_tr_update
leaf:
    cmp  QWORD PTR [rbx+T_CNT], 0
    je   enc
    mov  rcx, rbx
    call sha3_tr_leafdone
enc:
    mov  rcx, [rbx+T_NL]
    lea  rdx, [rbx+T_ENC]
    mov  r8d, 1                             ; ParallelHash: right_encode(n)
    cmp  QWORD PTR [rbp+TP_KIND], 0
    jne  @F
    mov  r8d, 2                             ; K12: length_encode(n)
@@: call sha3_enc
    mov  r8, rax
    mov  rcx, rbx
    lea  rdx, [rbx+T_ENC]
    call sha3_sp_absorb
fin:
    mov  rcx, rbx
    mov  rdx, r12
    call sha3_sp_final                      ; adds FF FF (K12) or right_encode(L) (PH)
    RESTORE_ALL 28h
    ret
sha3_tr_final ENDP

; ======================= row init stubs =======================
ISTUB MACRO nm, prm, tgt
nm PROC
    lea  rdx, prm
    jmp  tgt
nm ENDP
ENDM
ISTUB sha3_i_s3_224, P_S3_224, sha3_sp_init
ISTUB sha3_i_s3_256, P_S3_256, sha3_sp_init
ISTUB sha3_i_s3_384, P_S3_384, sha3_sp_init
ISTUB sha3_i_s3_512, P_S3_512, sha3_sp_init
ISTUB sha3_i_shk128, P_SHK128, sha3_sp_init
ISTUB sha3_i_shk256, P_SHK256, sha3_sp_init
ISTUB sha3_i_kc_224, P_KC_224, sha3_sp_init
ISTUB sha3_i_kc_256, P_KC_256, sha3_sp_init
ISTUB sha3_i_kc_384, P_KC_384, sha3_sp_init
ISTUB sha3_i_kc_512, P_KC_512, sha3_sp_init
ISTUB sha3_i_cs128, P_CS128, sha3_sp_init
ISTUB sha3_i_cs256, P_CS256, sha3_sp_init
ISTUB sha3_i_km128, P_KM128, sha3_sp_init
ISTUB sha3_i_km256, P_KM256, sha3_sp_init
ISTUB sha3_i_th128, P_TH128, sha3_th_init
ISTUB sha3_i_th256, P_TH256, sha3_th_init
ISTUB sha3_i_ph128, TP_PH128, sha3_tr_init
ISTUB sha3_i_ph256, TP_PH256, sha3_tr_init
ISTUB sha3_i_k12, TP_K12, sha3_tr_init
ISTUB sha3_i_m14, TP_M14, sha3_tr_init
ISTUB sha3_i_ts128, P_TS128, sha3_sp_init
ISTUB sha3_i_ts256, P_TS256, sha3_sp_init

; ======================= tables =======================
.const
n0  BYTE "SHA3-224",0
n1  BYTE "SHA3-256",0
n2  BYTE "SHA3-384",0
n3  BYTE "SHA3-512",0
n4  BYTE "SHAKE128",0
n5  BYTE "SHAKE256",0
n6  BYTE "Keccak-224",0
n7  BYTE "Keccak-256",0
n8  BYTE "Keccak-384",0
n9  BYTE "Keccak-512",0
n10 BYTE "cSHAKE128",0
n11 BYTE "cSHAKE256",0
n12 BYTE "KMAC128",0
n13 BYTE "KMAC256",0
n14 BYTE "TupleHash128",0
n15 BYTE "TupleHash256",0
n16 BYTE "ParallelHash128",0
n17 BYTE "ParallelHash256",0
n18 BYTE "KangarooTwelve",0
n19 BYTE "MarsupilamiFourteen",0
n20 BYTE "TurboSHAKE128",0
n21 BYTE "TurboSHAKE256",0

SPROW MACRO nm, ob, fl, ini
    ALGO <OFFSET nm, CAT_CRYPTO, ob, SP_SIZE, fl, OFFSET ini, OFFSET sha3_sp_absorb, OFFSET sha3_sp_final>
ENDM
ALIGN 8
sha3_table LABEL BYTE
SPROW n0, 28, 0,      sha3_i_s3_224
SPROW n1, 32, AF_REC, sha3_i_s3_256
SPROW n2, 48, 0,      sha3_i_s3_384
SPROW n3, 64, AF_REC, sha3_i_s3_512
SPROW n4, 32, 0,      sha3_i_shk128         ; SHAKE128, 256-bit output
SPROW n5, 64, 0,      sha3_i_shk256         ; SHAKE256, 512-bit output
SPROW n6, 28, 0,      sha3_i_kc_224         ; original Keccak padding 0x01
SPROW n7, 32, 0,      sha3_i_kc_256         ; (Ethereum's Keccak-256)
SPROW n8, 48, 0,      sha3_i_kc_384
SPROW n9, 64, 0,      sha3_i_kc_512
SPROW n10, 32, 0,     sha3_i_cs128          ; N = "", S = "HashForge64"
SPROW n11, 64, 0,     sha3_i_cs256          ; N = "", S = "HashForge64"
SPROW n12, 32, 0,     sha3_i_km128          ; K = "HashForge64", S = "", L = 256
SPROW n13, 64, 0,     sha3_i_km256          ; K = "HashForge64", S = "", L = 512
ALGO <OFFSET n14, CAT_CRYPTO, 32, TH_SIZE, 0, OFFSET sha3_i_th128, OFFSET sha3_th_update, OFFSET sha3_th_final>  ; one element, S = ""
ALGO <OFFSET n15, CAT_CRYPTO, 64, TH_SIZE, 0, OFFSET sha3_i_th256, OFFSET sha3_th_update, OFFSET sha3_th_final>  ; one element, S = ""
ALGO <OFFSET n16, CAT_CRYPTO, 32, TR_SIZE, 0, OFFSET sha3_i_ph128, OFFSET sha3_tr_update, OFFSET sha3_tr_final>  ; B = 8192, S = ""
ALGO <OFFSET n17, CAT_CRYPTO, 64, TR_SIZE, 0, OFFSET sha3_i_ph256, OFFSET sha3_tr_update, OFFSET sha3_tr_final>  ; B = 8192, S = ""
ALGO <OFFSET n18, CAT_CRYPTO, 32, TR_SIZE, 0, OFFSET sha3_i_k12,   OFFSET sha3_tr_update, OFFSET sha3_tr_final>  ; KT128, C = ""
ALGO <OFFSET n19, CAT_CRYPTO, 64, TR_SIZE, 0, OFFSET sha3_i_m14,   OFFSET sha3_tr_update, OFFSET sha3_tr_final>  ; 14 rounds, C = ""
SPROW n20, 32, 0,     sha3_i_ts128          ; D = 0x1F
SPROW n21, 64, 0,     sha3_i_ts256          ; D = 0x1F
sha3_table_end LABEL BYTE
sha3_count DWORD (sha3_table_end - sha3_table) / SIZEOF ALGO

; test messages
m_empty BYTE 0
m_abc   BYTE "abc"
m_a     BYTE "a"
m_a3    BYTE 0A3h
m_ptn   LABEL BYTE                          ; RFC 9861 ptn: 00 01 .. FA
li = 0
REPT 251
    BYTE li
    li = li + 1
ENDM
; Expected values: SHA3/SHAKE checked against .NET 10 (CNG), KMAC against .NET Kmac128/256;
; all generated by a scratch C# reference validated against NIST SP 800-185 samples and
; RFC 9861 vectors (KT128 incl. ptn(17^4), KT256, TurboSHAKE128/256).
INCLUDE sha3_vecs.inc
sha3_vecs_end LABEL BYTE
sha3_nvec DWORD (sha3_vecs_end - sha3_vecs) / SIZEOF VEC
END
