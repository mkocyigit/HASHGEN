; HASHGEN-MASM family: legacy  (broken / historical hashes, compatibility only)
;
;   MD2, MD4, MD5, SHA-0, SHA-1 (SHA-NI + scalar), RIPEMD-128/160/256/320,
;   HAVAL-{128,160,192,224,256}/{3,4,5}, Tiger, Tiger2, Tiger/128, Tiger/160,
;   Snefru-128/256 (8 passes), GOST R 34.11-94 (test + CryptoPro S-boxes),
;   Panama, RadioGatun32, RadioGatun64.
;
; Common context layout (all algorithms of this family):
;   +0   total length in bytes          +8  bytes pending in buffer
;   +16  compress fn (ctx, data, nblk)   +24 block size
;   +32  variant parameter X             +40 variant parameter X2
;   +64  block buffer (128 bytes)        +192 algorithm state
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC legacy_table, legacy_count, legacy_vecs, legacy_nvec

C_LEN EQU 0
C_N   EQU 8
C_FN  EQU 16
C_BS  EQU 24
C_X   EQU 32
C_X2  EQU 40
C_BUF EQU 64
C_ST  EQU 192

.const
INCLUDE legacy_tiger.inc
INCLUDE legacy_snefru.inc
INCLUDE legacy_gost.inc

ALIGN 16
legacy_bswap16 BYTE 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
legacy_iv_md5  DWORD 067452301h, 0efcdab89h, 098badcfeh, 010325476h, 0c3d2e1f0h
legacy_iv_r256 DWORD 067452301h, 0efcdab89h, 098badcfeh, 010325476h
               DWORD 076543210h, 0fedcba98h, 089abcdefh, 001234567h
legacy_iv_r320 DWORD 067452301h, 0efcdab89h, 098badcfeh, 010325476h, 0c3d2e1f0h
               DWORD 076543210h, 0fedcba98h, 089abcdefh, 001234567h, 03c2d1e0fh
legacy_iv_hv   DWORD 0243F6A88h, 085A308D3h, 013198A2Eh, 003707344h
               DWORD 0A4093822h, 0299F31D0h, 0082EFA98h, 0EC4E6C89h
legacy_iv_tig  QWORD 00123456789ABCDEFh, 0FEDCBA9876543210h, 0F096A5B4C3B2E187h
legacy_hv_rk \
 DWORD 0452821E6h,038D01377h,0BE5466CFh,034E90C6Ch,0C0AC29B7h,0C97C50DDh,03F84D5B5h,0B5470917h
 DWORD 09216D5D9h,08979FB1Bh,0D1310BA6h,098DFB5ACh,02FFD72DBh,0D01ADFB7h,0B8E1AFEDh,06A267E96h
 DWORD 0BA7C9045h,0F12C7F99h,024A19947h,0B3916CF7h,00801F2E2h,0858EFC16h,0636920D8h,071574E69h
 DWORD 0A458FEA3h,0F4933D7Eh,00D95748Fh,0728EB658h,0718BCD58h,082154AEEh,07B54A41Dh,0C25A59B5h
 DWORD 09C30D539h,02AF26013h,0C5D1B023h,0286085F0h,0CA417918h,0B8DB38EFh,08E79DCB0h,0603A180Eh
 DWORD 06C9E0E8Bh,0B01E8A3Eh,0D71577C1h,0BD314B27h,078AF2FDAh,055605C60h,0E65525F3h,0AA55AB94h
 DWORD 057489862h,063E81440h,055CA396Ah,02AAB10B6h,0B4CC5C34h,01141E8CEh,0A15486AFh,07C72E993h
 DWORD 0B3EE1411h,0636FBC2Ah,02BA9C55Dh,0741831F6h,0CE5C3E16h,09B87931Eh,0AFD6BA33h,06C24CF5Ch
 DWORD 07A325381h,028958677h,03B8F4898h,06B4BB9AFh,0C4BFE81Bh,066282193h,061D809CCh,0FB21A991h
 DWORD 0487CAC60h,05DEC8032h,0EF845D5Dh,0E98575B1h,0DC262302h,0EB651B88h,023893E81h,0D396ACC5h
 DWORD 00F6D6FF3h,083F44239h,02E0B4482h,0A4842004h,069C8F04Ah,09E1F9B5Eh,021C66842h,0F6E96C9Ah
 DWORD 0670C9C61h,0ABD388F0h,06A51A0D2h,0D8542F68h,0960FA728h,0AB5133A3h,06EEF0B6Ch,0137A3BE4h
 DWORD 0BA3BF050h,07EFB2A98h,0A1F1651Dh,039AF0176h,066CA593Eh,082430E88h,08CEE8619h,0456F9FB4h
 DWORD 07D84A5C3h,03B8B5EBEh,0E06F75D8h,085C12073h,0401A449Fh,056C16AA6h,04ED3AA62h,0363F7706h
 DWORD 01BFEDF72h,0429B023Dh,037D0D724h,0D00A1248h,0DB0FEAD3h,049F1C09Bh,0075372C9h,080991B7Bh
 DWORD 025D479D8h,0F6E8DEF7h,0E3FE501Ah,0B6794C3Bh,0976CE0BDh,004C006BAh,0C1A94FB6h,0409F60C4h
legacy_md2_S \
BYTE 41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161
BYTE 236, 240, 6, 19, 98, 167, 5, 243, 192, 199, 115, 140
BYTE 152, 147, 43, 217, 188, 76, 130, 202, 30, 155, 87, 60
BYTE 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18
BYTE 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142
BYTE 187, 47, 238, 122, 169, 104, 121, 145, 21, 178, 7, 63
BYTE 148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93, 154
BYTE 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3
BYTE 255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42
BYTE 172, 86, 170, 198, 79, 184, 56, 210, 150, 164, 125, 182
BYTE 118, 252, 107, 226, 156, 116, 4, 241, 69, 157, 112, 89
BYTE 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2
BYTE 27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105
BYTE 52, 64, 126, 15, 85, 71, 163, 35, 221, 81, 175, 58
BYTE 195, 92, 249, 206, 186, 197, 234, 38, 44, 83, 13, 110
BYTE 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82
BYTE 106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8
BYTE 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109
BYTE 233, 203, 213, 254, 59, 0, 29, 57, 242, 239, 183, 14
BYTE 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10
BYTE 49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51
BYTE 159, 17, 131, 20

.code
; ===========================================================================
;  Shared plumbing
; ===========================================================================

; rcx ctx, rdx compress fn, r8 block size, r9 IV (0 = zeros), eax IV bytes (mult. of 4),
; r10 = X2, r11 = X
legacy_init PROC
    mov  QWORD PTR [rcx+C_LEN], 0
    mov  QWORD PTR [rcx+C_N], 0
    mov  [rcx+C_FN], rdx
    mov  [rcx+C_BS], r8
    mov  [rcx+C_X], r11
    mov  [rcx+C_X2], r10
lp: sub  eax, 4
    js   done
    xor  edx, edx
    test r9, r9
    jz   @F
    mov  edx, [r9+rax]
@@: mov  DWORD PTR [rcx+rax+C_ST], edx
    jmp  lp
done:
    ret
legacy_init ENDP

; update(rcx ctx, rdx p, r8 n) - generic block buffering for every algorithm here
legacy_upd PROC FRAME
    SAVE_ALL 28h
    mov  r12, rcx
    mov  rsi, rdx
    mov  r13, r8
    add  [r12+C_LEN], r8
    mov  r14, [r12+C_BS]
    mov  rax, [r12+C_N]
    test rax, rax
    jz   bulk
    mov  rcx, r14
    sub  rcx, rax
    cmp  rcx, r13
    cmova rcx, r13
    lea  rdi, [r12+C_BUF+rax]
    add  [r12+C_N], rcx
    sub  r13, rcx
    rep  movsb
    cmp  [r12+C_N], r14
    jne  fin
    mov  rcx, r12
    lea  rdx, [r12+C_BUF]
    mov  r8d, 1
    call QWORD PTR [r12+C_FN]
    mov  QWORD PTR [r12+C_N], 0
bulk:
    mov  rax, r13
    xor  edx, edx
    div  r14
    test rax, rax
    jz   rest
    mov  rbx, rdx                       ; remainder
    mov  r15, rax
    imul r15, r14                       ; bytes consumed
    mov  r8, rax
    mov  rcx, r12
    mov  rdx, rsi
    call QWORD PTR [r12+C_FN]
    add  rsi, r15
    mov  r13, rbx
rest:
    test r13, r13
    jz   fin
    lea  rdi, [r12+C_BUF]
    mov  rcx, r13
    rep  movsb
    mov  [r12+C_N], r13
fin:
    RESTORE_ALL 28h
    ret
legacy_upd ENDP

; pad(rcx ctx, edx first byte or -1, r8 trailer, r9 trailer len): builds the
; last 1 or 2 blocks (buffer, first byte, zeros, trailer at the very end) and compresses
legacy_pad PROC FRAME
    SAVE_ALL 128h
    mov  rbx, rcx
    mov  r12d, edx
    mov  r13, r8
    mov  r14, r9
    lea  rdi, [rsp+20h]
    xor  eax, eax
    mov  ecx, 256
    rep  stosb
    lea  rdi, [rsp+20h]
    lea  rsi, [rbx+C_BUF]
    mov  rcx, [rbx+C_N]
    mov  r15, rcx
    rep  movsb
    cmp  r12d, -1
    je   nofb
    mov  BYTE PTR [rsp+20h+r15], r12b
    inc  r15
nofb:
    mov  rbp, [rbx+C_BS]
    lea  rax, [r15+r14]
    mov  r15d, 1
    cmp  rax, rbp
    jbe  @F
    mov  r15d, 2
@@: mov  rcx, r15
    imul rcx, rbp
    lea  rdi, [rsp+20h+rcx]
    sub  rdi, r14
    mov  rsi, r13
    mov  rcx, r14
    rep  movsb
    mov  rcx, rbx
    lea  rdx, [rsp+20h]
    mov  r8, r15
    call QWORD PTR [rbx+C_FN]
    RESTORE_ALL 128h
    ret
legacy_pad ENDP

; MD4/MD5/RIPEMD/Tiger final: pad byte = X, 64-bit LE bit length, raw state copy of X2 bytes
legacy_fin_le PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 30h
    .allocstack 30h
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rax, [rbx+C_LEN]
    shl  rax, 3
    mov  [rsp+20h], rax
    mov  rcx, rbx
    mov  edx, [rbx+C_X]
    lea  r8, [rsp+20h]
    mov  r9d, 8
    call legacy_pad
    lea  rsi, [rbx+C_ST]
    mov  rcx, [rbx+C_X2]
    rep  movsb
    add  rsp, 30h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_le ENDP

; SHA-0/SHA-1 final: pad 0x80, 64-bit BE bit length, X2 bytes as big-endian words
legacy_fin_be PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 30h
    .allocstack 30h
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rax, [rbx+C_LEN]
    shl  rax, 3
    bswap rax
    mov  [rsp+20h], rax
    mov  rcx, rbx
    mov  edx, 80h
    lea  r8, [rsp+20h]
    mov  r9d, 8
    call legacy_pad
    xor  ecx, ecx
@@: mov  eax, DWORD PTR [rbx+rcx+C_ST]
    bswap eax
    mov  [rdi+rcx], eax
    add  ecx, 4
    cmp  rcx, [rbx+C_X2]
    jb   @B
    add  rsp, 30h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_be ENDP

; ===========================================================================
;  MD5  (scalar, block loop inside, short dependency chains)
; ===========================================================================
M5_F MACRO a, b, c, d, k, s, t
    mov  eax, c
    add  a, DWORD PTR [rsi+(k)*4]
    xor  eax, d
    add  a, t
    and  eax, b
    xor  eax, d
    add  a, eax
    rol  a, s
    add  a, b
ENDM
M5_G MACRO a, b, c, d, k, s, t
    mov  eax, d
    add  a, DWORD PTR [rsi+(k)*4]
    not  eax
    add  a, t
    and  eax, c
    mov  ebx, d
    add  a, eax
    and  ebx, b
    add  a, ebx
    rol  a, s
    add  a, b
ENDM
M5_H MACRO a, b, c, d, k, s, t
    mov  eax, c
    add  a, DWORD PTR [rsi+(k)*4]
    xor  eax, d
    add  a, t
    xor  eax, b
    add  a, eax
    rol  a, s
    add  a, b
ENDM
M5_I MACRO a, b, c, d, k, s, t
    mov  eax, d
    add  a, DWORD PTR [rsi+(k)*4]
    not  eax
    add  a, t
    or   eax, b
    xor  eax, c
    add  a, eax
    rol  a, s
    add  a, b
ENDM
M5_STEP MACRO fn, i, k, s, t
    IF ((i) AND 3) EQ 0
        fn r8d, r9d, r10d, r11d, k, s, t
    ELSEIF ((i) AND 3) EQ 1
        fn r11d, r8d, r9d, r10d, k, s, t
    ELSEIF ((i) AND 3) EQ 2
        fn r10d, r11d, r8d, r9d, k, s, t
    ELSE
        fn r9d, r10d, r11d, r8d, k, s, t
    ENDIF
ENDM
M5_ALL MACRO
    m5i = 0
    FOR t, <0d76aa478h,0e8c7b756h,0242070dbh,0c1bdceeeh,0f57c0fafh,04787c62ah,0a8304613h,0fd469501h,0698098d8h,08b44f7afh,0ffff5bb1h,0895cd7beh,06b901122h,0fd987193h,0a679438eh,049b40821h>
        M5_ONE t
    ENDM
    FOR t, <0f61e2562h,0c040b340h,0265e5a51h,0e9b6c7aah,0d62f105dh,002441453h,0d8a1e681h,0e7d3fbc8h,021e1cde6h,0c33707d6h,0f4d50d87h,0455a14edh,0a9e3e905h,0fcefa3f8h,0676f02d9h,08d2a4c8ah>
        M5_ONE t
    ENDM
    FOR t, <0fffa3942h,08771f681h,06d9d6122h,0fde5380ch,0a4beea44h,04bdecfa9h,0f6bb4b60h,0bebfbc70h,0289b7ec6h,0eaa127fah,0d4ef3085h,004881d05h,0d9d4d039h,0e6db99e5h,01fa27cf8h,0c4ac5665h>
        M5_ONE t
    ENDM
    FOR t, <0f4292244h,0432aff97h,0ab9423a7h,0fc93a039h,0655b59c3h,08f0ccc92h,0ffeff47dh,085845dd1h,06fa87e4fh,0fe2ce6e0h,0a3014314h,04e0811a1h,0f7537e82h,0bd3af235h,02ad7d2bbh,0eb86d391h>
        M5_ONE t
    ENDM
ENDM
M5_ONE MACRO t
        m5j = m5i AND 3
        IF m5i LT 16
            m5k = m5i
            m5s = 7 + 5*m5j
            M5_STEP M5_F, m5i, m5k, m5s, t
        ELSEIF m5i LT 32
            m5k = (1 + 5*m5i) AND 15
            IF m5j EQ 0
                m5s = 5
            ELSEIF m5j EQ 1
                m5s = 9
            ELSEIF m5j EQ 2
                m5s = 14
            ELSE
                m5s = 20
            ENDIF
            M5_STEP M5_G, m5i, m5k, m5s, t
        ELSEIF m5i LT 48
            m5k = (5 + 3*m5i) AND 15
            IF m5j EQ 0
                m5s = 4
            ELSEIF m5j EQ 1
                m5s = 11
            ELSEIF m5j EQ 2
                m5s = 16
            ELSE
                m5s = 23
            ENDIF
            M5_STEP M5_H, m5i, m5k, m5s, t
        ELSE
            m5k = (7*m5i) AND 15
            IF m5j EQ 0
                m5s = 6
            ELSEIF m5j EQ 1
                m5s = 10
            ELSEIF m5j EQ 2
                m5s = 15
            ELSE
                m5s = 21
            ENDIF
            M5_STEP M5_I, m5i, m5k, m5s, t
        ENDIF
        m5i = m5i + 1
ENDM

legacy_md5_cmp PROC FRAME
    SAVE_ALL 8
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    mov  r8d,  [rdi+C_ST]
    mov  r9d,  [rdi+C_ST+4]
    mov  r10d, [rdi+C_ST+8]
    mov  r11d, [rdi+C_ST+12]
blk:
    mov  r12d, r8d
    mov  r13d, r9d
    mov  r14d, r10d
    mov  r15d, r11d
    M5_ALL
    add  r8d, r12d
    add  r9d, r13d
    add  r10d, r14d
    add  r11d, r15d
    add  rsi, 64
    dec  rbp
    jnz  blk
    mov  [rdi+C_ST], r8d
    mov  [rdi+C_ST+4], r9d
    mov  [rdi+C_ST+8], r10d
    mov  [rdi+C_ST+12], r11d
    RESTORE_ALL 8
    ret
legacy_md5_cmp ENDP

; ===========================================================================
;  MD4
; ===========================================================================
M4_F MACRO a, b, c, d, k, s
    mov  eax, c
    xor  eax, d
    and  eax, b
    xor  eax, d
    add  a, DWORD PTR [rsi+(k)*4]
    add  a, eax
    rol  a, s
ENDM
M4_G MACRO a, b, c, d, k, s
    mov  eax, c
    mov  ebx, c
    or   eax, d
    and  ebx, d
    and  eax, b
    or   eax, ebx
    add  a, DWORD PTR [rsi+(k)*4]
    add  a, eax
    add  a, 05A827999h
    rol  a, s
ENDM
M4_H MACRO a, b, c, d, k, s
    mov  eax, b
    xor  eax, c
    xor  eax, d
    add  a, DWORD PTR [rsi+(k)*4]
    add  a, eax
    add  a, 06ED9EBA1h
    rol  a, s
ENDM
M4_STEP MACRO fn, i, k, s
    IF ((i) AND 3) EQ 0
        fn r8d, r9d, r10d, r11d, k, s
    ELSEIF ((i) AND 3) EQ 1
        fn r11d, r8d, r9d, r10d, k, s
    ELSEIF ((i) AND 3) EQ 2
        fn r10d, r11d, r8d, r9d, k, s
    ELSE
        fn r9d, r10d, r11d, r8d, k, s
    ENDIF
ENDM

legacy_md4_cmp PROC FRAME
    SAVE_ALL 8
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    mov  r8d,  [rdi+C_ST]
    mov  r9d,  [rdi+C_ST+4]
    mov  r10d, [rdi+C_ST+8]
    mov  r11d, [rdi+C_ST+12]
blk:
    mov  r12d, r8d
    mov  r13d, r9d
    mov  r14d, r10d
    mov  r15d, r11d
    m4i = 0
    REPT 16
        m4j = m4i AND 3
        m4s = 3 + 4*m4j + 4*(m4j/3)
        M4_STEP M4_F, m4i, m4i, m4s
        m4i = m4i + 1
    ENDM
    REPT 16
        m4j = m4i AND 3
        m4k = ((m4i-16) AND 3)*4 + ((m4i-16) SHR 2)
        IF m4j EQ 0
            m4s = 3
        ELSEIF m4j EQ 1
            m4s = 5
        ELSEIF m4j EQ 2
            m4s = 9
        ELSE
            m4s = 13
        ENDIF
        M4_STEP M4_G, m4i, m4k, m4s
        m4i = m4i + 1
    ENDM
    REPT 16
        m4j = m4i AND 3
        m4q = m4i - 32
        m4k = ((m4q AND 1) SHL 3) OR ((m4q AND 2) SHL 1) OR ((m4q AND 4) SHR 1) OR ((m4q AND 8) SHR 3)
        IF m4j EQ 0
            m4s = 3
        ELSEIF m4j EQ 1
            m4s = 9
        ELSEIF m4j EQ 2
            m4s = 11
        ELSE
            m4s = 15
        ENDIF
        M4_STEP M4_H, m4i, m4k, m4s
        m4i = m4i + 1
    ENDM
    add  r8d, r12d
    add  r9d, r13d
    add  r10d, r14d
    add  r11d, r15d
    add  rsi, 64
    dec  rbp
    jnz  blk
    mov  [rdi+C_ST], r8d
    mov  [rdi+C_ST+4], r9d
    mov  [rdi+C_ST+8], r10d
    mov  [rdi+C_ST+12], r11d
    RESTORE_ALL 8
    ret
legacy_md4_cmp ENDP

; ===========================================================================
;  SHA-0 / SHA-1 scalar
; ===========================================================================
S1_STEP MACRO a, b, c, d, e, t
    mov  eax, a
    add  e, DWORD PTR [rsp+(t)*4]
    rol  eax, 5
    IF (t) LT 20
        mov  ebx, c
        xor  ebx, d
        and  ebx, b
        xor  ebx, d
        add  e, 05A827999h
    ELSEIF (t) LT 40
        mov  ebx, b
        xor  ebx, c
        xor  ebx, d
        add  e, 06ED9EBA1h
    ELSEIF (t) LT 60
        mov  ebx, b
        mov  ecx, b
        or   ebx, c
        and  ecx, c
        and  ebx, d
        or   ebx, ecx
        add  e, 08F1BBCDCh
    ELSE
        mov  ebx, b
        xor  ebx, c
        xor  ebx, d
        add  e, 0CA62C1D6h
    ENDIF
    add  e, eax
    add  e, ebx
    rol  b, 30
ENDM
S1_STEPR MACRO t
    IF ((t) MOD 5) EQ 0
        S1_STEP r8d, r9d, r10d, r11d, r12d, t
    ELSEIF ((t) MOD 5) EQ 1
        S1_STEP r12d, r8d, r9d, r10d, r11d, t
    ELSEIF ((t) MOD 5) EQ 2
        S1_STEP r11d, r12d, r8d, r9d, r10d, t
    ELSEIF ((t) MOD 5) EQ 3
        S1_STEP r10d, r11d, r12d, r8d, r9d, t
    ELSE
        S1_STEP r9d, r10d, r11d, r12d, r8d, t
    ENDIF
ENDM
SHA_SCALAR MACRO rotw
    LOCAL blk
    SAVE_ALL 148h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    mov  r8d,  [rdi+C_ST]
    mov  r9d,  [rdi+C_ST+4]
    mov  r10d, [rdi+C_ST+8]
    mov  r11d, [rdi+C_ST+12]
    mov  r12d, [rdi+C_ST+16]
blk:
    sw = 0
    REPT 16
        mov  eax, [rsi+sw*4]
        bswap eax
        mov  [rsp+sw*4], eax
        sw = sw + 1
    ENDM
    REPT 64
        mov  eax, [rsp+(sw-3)*4]
        xor  eax, [rsp+(sw-8)*4]
        xor  eax, [rsp+(sw-14)*4]
        xor  eax, [rsp+(sw-16)*4]
        IF rotw
            rol  eax, 1
        ENDIF
        mov  [rsp+sw*4], eax
        sw = sw + 1
    ENDM
    st1 = 0
    REPT 80
        S1_STEPR st1
        st1 = st1 + 1
    ENDM
    add  r8d,  [rdi+C_ST]
    add  r9d,  [rdi+C_ST+4]
    add  r10d, [rdi+C_ST+8]
    add  r11d, [rdi+C_ST+12]
    add  r12d, [rdi+C_ST+16]
    mov  [rdi+C_ST], r8d
    mov  [rdi+C_ST+4], r9d
    mov  [rdi+C_ST+8], r10d
    mov  [rdi+C_ST+12], r11d
    mov  [rdi+C_ST+16], r12d
    add  rsi, 64
    dec  rbp
    jnz  blk
    RESTORE_ALL 148h
    ret
ENDM

legacy_sha1_sc PROC FRAME
    SHA_SCALAR 1
legacy_sha1_sc ENDP
legacy_sha0_cmp PROC FRAME
    SHA_SCALAR 0
legacy_sha0_cmp ENDP

; ===========================================================================
;  SHA-1 with SHA-NI
;  xmm0 ABCD, xmm1 E0, xmm2 E1, xmm3..xmm6 MSG0..3, xmm7/xmm8 saves, xmm9 mask
; ===========================================================================
SNMSG MACRO n
    IF ((n) AND 3) EQ 0
        EXITM <xmm3>
    ELSEIF ((n) AND 3) EQ 1
        EXITM <xmm4>
    ELSEIF ((n) AND 3) EQ 2
        EXITM <xmm5>
    ELSE
        EXITM <xmm6>
    ENDIF
ENDM
SHA1Q MACRO q
    IF (q) EQ 0
        movdqu xmm3, XMMWORD PTR [rdx]
        pshufb xmm3, xmm9
        paddd  xmm1, xmm3
        movdqa xmm2, xmm0
        sha1rnds4 xmm0, xmm1, 0
    ELSE
        IF (q) LT 4
            movdqu SNMSG(q), XMMWORD PTR [rdx+(q)*16]
            pshufb SNMSG(q), xmm9
        ENDIF
        IF (q) AND 1
            sha1nexte xmm2, SNMSG(q)
            movdqa xmm1, xmm0
        ELSE
            sha1nexte xmm1, SNMSG(q)
            movdqa xmm2, xmm0
        ENDIF
        IF ((q) GE 3) AND ((q) LE 18)
            sha1msg2 SNMSG((q)+1), SNMSG(q)
        ENDIF
        IF (q) AND 1
            sha1rnds4 xmm0, xmm2, (q)/5
        ELSE
            sha1rnds4 xmm0, xmm1, (q)/5
        ENDIF
        IF ((q) GE 1) AND ((q) LE 16)
            sha1msg1 SNMSG((q)+3), SNMSG(q)
        ENDIF
        IF ((q) GE 2) AND ((q) LE 17)
            pxor SNMSG((q)+2), SNMSG(q)
        ENDIF
    ENDIF
ENDM

legacy_sha1_ni PROC FRAME
    sub  rsp, 48h
    .allocstack 48h
    movaps [rsp], xmm6
    .savexmm128 xmm6, 0
    movaps [rsp+10h], xmm7
    .savexmm128 xmm7, 10h
    movaps [rsp+20h], xmm8
    .savexmm128 xmm8, 20h
    movaps [rsp+30h], xmm9
    .savexmm128 xmm9, 30h
    .endprolog
    movdqa xmm9, XMMWORD PTR legacy_bswap16
    movdqu xmm0, XMMWORD PTR [rcx+C_ST]
    pshufd xmm0, xmm0, 1Bh
    movd   xmm1, DWORD PTR [rcx+C_ST+16]
    pslldq xmm1, 12
blk:
    movdqa xmm7, xmm0
    movdqa xmm8, xmm1
    sq = 0
    REPT 20
        SHA1Q sq
        sq = sq + 1
    ENDM
    sha1nexte xmm1, xmm8
    paddd  xmm0, xmm7
    add  rdx, 64
    dec  r8
    jnz  blk
    pshufd xmm0, xmm0, 1Bh
    movdqu XMMWORD PTR [rcx+C_ST], xmm0
    pextrd DWORD PTR [rcx+C_ST+16], xmm1, 3
    movaps xmm6, [rsp]
    movaps xmm7, [rsp+10h]
    movaps xmm8, [rsp+20h]
    movaps xmm9, [rsp+30h]
    add  rsp, 48h
    ret
legacy_sha1_ni ENDP

; ===========================================================================
;  RIPEMD-128/160/256/320
;  working vars per line live on the stack between rounds: L at [rsp], R at [rsp+32]
;  list items encode (word index * 32 + rotate)
; ===========================================================================
RMD_F MACRO fn, B, C, D
    IF fn EQ 1
        mov  eax, B
        xor  eax, C
        xor  eax, D
    ELSEIF fn EQ 2
        mov  eax, C
        xor  eax, D
        and  eax, B
        xor  eax, D
    ELSEIF fn EQ 3
        mov  eax, C
        not  eax
        or   eax, B
        xor  eax, D
    ELSEIF fn EQ 4
        mov  eax, B
        xor  eax, C
        and  eax, D
        xor  eax, C
    ELSE
        mov  eax, D
        not  eax
        or   eax, C
        xor  eax, B
    ENDIF
ENDM
R5S MACRO A, B, C, D, E, fn, K, p
    RMD_F fn, B, C, D
    add  A, DWORD PTR [rsi+((p) SHR 5)*4]
    add  A, eax
    IF K NE 0
        add  A, K
    ENDIF
    rol  A, (p) AND 31
    add  A, E
    rol  C, 10
ENDM
R5ROUND MACRO off, fn, K, lst
    mov  r8d,  [rsp+off]
    mov  r9d,  [rsp+off+4]
    mov  r10d, [rsp+off+8]
    mov  r11d, [rsp+off+12]
    mov  r12d, [rsp+off+16]
    r5i = 0
    FOR p, <lst>
        IF (r5i MOD 5) EQ 0
            R5S r8d, r9d, r10d, r11d, r12d, fn, K, p
        ELSEIF (r5i MOD 5) EQ 1
            R5S r12d, r8d, r9d, r10d, r11d, fn, K, p
        ELSEIF (r5i MOD 5) EQ 2
            R5S r11d, r12d, r8d, r9d, r10d, fn, K, p
        ELSEIF (r5i MOD 5) EQ 3
            R5S r10d, r11d, r12d, r8d, r9d, fn, K, p
        ELSE
            R5S r9d, r10d, r11d, r12d, r8d, fn, K, p
        ENDIF
        r5i = r5i + 1
    ENDM
    mov  [rsp+off],    r12d
    mov  [rsp+off+4],  r8d
    mov  [rsp+off+8],  r9d
    mov  [rsp+off+12], r10d
    mov  [rsp+off+16], r11d
ENDM
R4S MACRO A, B, C, D, fn, K, p
    RMD_F fn, B, C, D
    add  A, DWORD PTR [rsi+((p) SHR 5)*4]
    add  A, eax
    IF K NE 0
        add  A, K
    ENDIF
    rol  A, (p) AND 31
ENDM
R4ROUND MACRO off, fn, K, lst
    mov  r8d,  [rsp+off]
    mov  r9d,  [rsp+off+4]
    mov  r10d, [rsp+off+8]
    mov  r11d, [rsp+off+12]
    r4i = 0
    FOR p, <lst>
        IF (r4i AND 3) EQ 0
            R4S r8d, r9d, r10d, r11d, fn, K, p
        ELSEIF (r4i AND 3) EQ 1
            R4S r11d, r8d, r9d, r10d, fn, K, p
        ELSEIF (r4i AND 3) EQ 2
            R4S r10d, r11d, r8d, r9d, fn, K, p
        ELSE
            R4S r9d, r10d, r11d, r8d, fn, K, p
        ENDIF
        r4i = r4i + 1
    ENDM
    mov  [rsp+off],    r8d
    mov  [rsp+off+4],  r9d
    mov  [rsp+off+8],  r10d
    mov  [rsp+off+12], r11d
ENDM
RSWAP MACRO o
    mov  eax, [rsp+o]
    mov  edx, [rsp+32+o]
    mov  [rsp+o], edx
    mov  [rsp+32+o], eax
ENDM

; 160-type compress body; mode 0 = RIPEMD-160, 1 = RIPEMD-320
; (RIPEMD-320 swaps after rounds 1..5: B, D, A, C, E of the round-start roles)
RMD160_BODY MACRO mode
    LOCAL blk
    SAVE_ALL 48h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
blk:
    ri = 0
    REPT 5
        mov  eax, [rdi+C_ST+ri*4]
        mov  [rsp+ri*4], eax
        IF mode
            mov  eax, [rdi+C_ST+20+ri*4]
        ENDIF
        mov  [rsp+32+ri*4], eax
        ri = ri + 1
    ENDM
    R5ROUND 0,  1, 0,          <11,46,79,108,133,168,199,233,267,301,334,367,390,423,457,488>
    R5ROUND 32, 5, 050A28BE6h, <168,457,233,11,301,79,367,133,423,199,488,267,46,334,108,390>
    IF mode
        RSWAP 4
    ENDIF
    R5ROUND 0,  2, 05A827999h, <231,134,424,45,331,201,487,111,391,12,303,169,75,455,365,268>
    R5ROUND 32, 4, 05C4DD124h, <201,365,111,231,12,424,169,331,455,487,268,391,134,303,45,75>
    IF mode
        RSWAP 12
    ENDIF
    R5ROUND 0,  3, 06ED9EBA1h, <107,333,454,135,302,489,269,47,78,232,13,198,421,364,167,389>
    R5ROUND 32, 3, 06D703EF3h, <489,167,47,107,232,454,198,302,364,269,389,78,333,13,135,421>
    IF mode
        RSWAP 0
    ENDIF
    R5ROUND 0,  4, 08F1BBCDCh, <43,300,366,335,14,271,393,136,425,110,229,486,456,166,197,76>
    R5ROUND 32, 2, 07A6D76E9h, <271,197,136,43,110,366,486,14,166,393,76,425,300,229,335,456>
    IF mode
        RSWAP 8
    ENDIF
    R5ROUND 0,  5, 0A953FD4Eh, <137,15,165,299,230,392,77,332,453,44,109,270,363,200,485,422>
    R5ROUND 32, 1, 0,          <392,485,332,137,44,165,270,230,200,77,422,453,15,109,299,363>
    IF mode
        RSWAP 16
        ri = 0
        REPT 5
            mov  eax, [rsp+ri*4]
            add  [rdi+C_ST+ri*4], eax
            mov  eax, [rsp+32+ri*4]
            add  [rdi+C_ST+20+ri*4], eax
            ri = ri + 1
        ENDM
    ELSE
        mov  eax, [rdi+C_ST+4]
        add  eax, [rsp+8]
        add  eax, [rsp+32+12]
        mov  edx, [rdi+C_ST+8]
        add  edx, [rsp+12]
        add  edx, [rsp+32+16]
        mov  [rdi+C_ST+4], edx
        mov  edx, [rdi+C_ST+12]
        add  edx, [rsp+16]
        add  edx, [rsp+32]
        mov  [rdi+C_ST+8], edx
        mov  edx, [rdi+C_ST+16]
        add  edx, [rsp]
        add  edx, [rsp+32+4]
        mov  [rdi+C_ST+12], edx
        mov  edx, [rdi+C_ST]
        add  edx, [rsp+4]
        add  edx, [rsp+32+8]
        mov  [rdi+C_ST+16], edx
        mov  [rdi+C_ST], eax
    ENDIF
    add  rsi, 64
    dec  rbp
    jnz  blk
    RESTORE_ALL 48h
    ret
ENDM

; 128-type compress body; mode 0 = RIPEMD-128, 1 = RIPEMD-256
RMD128_BODY MACRO mode
    LOCAL blk
    SAVE_ALL 48h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
blk:
    ri = 0
    REPT 4
        mov  eax, [rdi+C_ST+ri*4]
        mov  [rsp+ri*4], eax
        IF mode
            mov  eax, [rdi+C_ST+16+ri*4]
        ENDIF
        mov  [rsp+32+ri*4], eax
        ri = ri + 1
    ENDM
    R4ROUND 0,  1, 0,          <11,46,79,108,133,168,199,233,267,301,334,367,390,423,457,488>
    R4ROUND 32, 4, 050A28BE6h, <168,457,233,11,301,79,367,133,423,199,488,267,46,334,108,390>
    IF mode
        RSWAP 0
    ENDIF
    R4ROUND 0,  2, 05A827999h, <231,134,424,45,331,201,487,111,391,12,303,169,75,455,365,268>
    R4ROUND 32, 3, 05C4DD124h, <201,365,111,231,12,424,169,331,455,487,268,391,134,303,45,75>
    IF mode
        RSWAP 4
    ENDIF
    R4ROUND 0,  3, 06ED9EBA1h, <107,333,454,135,302,489,269,47,78,232,13,198,421,364,167,389>
    R4ROUND 32, 2, 06D703EF3h, <489,167,47,107,232,454,198,302,364,269,389,78,333,13,135,421>
    IF mode
        RSWAP 8
    ENDIF
    R4ROUND 0,  4, 08F1BBCDCh, <43,300,366,335,14,271,393,136,425,110,229,486,456,166,197,76>
    R4ROUND 32, 1, 0,          <271,197,136,43,110,366,486,14,166,393,76,425,300,229,335,456>
    IF mode
        RSWAP 12
        ri = 0
        REPT 4
            mov  eax, [rsp+ri*4]
            add  [rdi+C_ST+ri*4], eax
            mov  eax, [rsp+32+ri*4]
            add  [rdi+C_ST+16+ri*4], eax
            ri = ri + 1
        ENDM
    ELSE
        mov  eax, [rdi+C_ST+4]
        add  eax, [rsp+8]
        add  eax, [rsp+32+12]
        mov  edx, [rdi+C_ST+8]
        add  edx, [rsp+12]
        add  edx, [rsp+32]
        mov  [rdi+C_ST+4], edx
        mov  edx, [rdi+C_ST+12]
        add  edx, [rsp]
        add  edx, [rsp+32+4]
        mov  [rdi+C_ST+8], edx
        mov  edx, [rdi+C_ST]
        add  edx, [rsp+4]
        add  edx, [rsp+32+8]
        mov  [rdi+C_ST+12], edx
        mov  [rdi+C_ST], eax
    ENDIF
    add  rsi, 64
    dec  rbp
    jnz  blk
    RESTORE_ALL 48h
    ret
ENDM

legacy_rmd160_cmp PROC FRAME
    RMD160_BODY 0
legacy_rmd160_cmp ENDP
legacy_rmd320_cmp PROC FRAME
    RMD160_BODY 1
legacy_rmd320_cmp ENDP
legacy_rmd128_cmp PROC FRAME
    RMD128_BODY 0
legacy_rmd128_cmp ENDP
legacy_rmd256_cmp PROC FRAME
    RMD128_BODY 1
legacy_rmd256_cmp ENDP

; ===========================================================================
;  HAVAL  (s0..s7 = r8d..r15d)
; ===========================================================================
HF1 MACRO x6, x5, x4, x3, x2, x1, x0
    mov  eax, x0
    xor  eax, x4
    and  eax, x1
    mov  ebx, x2
    and  ebx, x5
    xor  eax, ebx
    mov  ebx, x3
    and  ebx, x6
    xor  eax, ebx
    xor  eax, x0
ENDM
HF2 MACRO x6, x5, x4, x3, x2, x1, x0
    mov  eax, x3
    not  eax
    and  eax, x1
    mov  ebx, x4
    and  ebx, x5
    xor  eax, ebx
    xor  eax, x6
    xor  eax, x0
    and  eax, x2
    mov  ebx, x1
    xor  ebx, x5
    and  ebx, x4
    xor  eax, ebx
    mov  ebx, x3
    and  ebx, x5
    xor  eax, ebx
    xor  eax, x0
ENDM
HF3 MACRO x6, x5, x4, x3, x2, x1, x0
    mov  eax, x1
    and  eax, x2
    xor  eax, x6
    xor  eax, x0
    and  eax, x3
    mov  ebx, x1
    and  ebx, x4
    xor  eax, ebx
    mov  ebx, x2
    and  ebx, x5
    xor  eax, ebx
    xor  eax, x0
ENDM
HF4 MACRO x6, x5, x4, x3, x2, x1, x0
    mov  eax, x1
    and  eax, x2
    mov  ebx, x4
    or   ebx, x6
    xor  eax, ebx
    xor  eax, x5
    and  eax, x3
    mov  ebx, x2
    not  ebx
    and  ebx, x5
    xor  ebx, x1
    xor  ebx, x6
    xor  ebx, x0
    and  ebx, x4
    xor  eax, ebx
    mov  ebx, x2
    and  ebx, x6
    xor  eax, ebx
    xor  eax, x0
ENDM
HF5 MACRO x6, x5, x4, x3, x2, x1, x0
    mov  eax, x1
    and  eax, x2
    and  eax, x3
    xor  eax, x5
    not  eax
    and  eax, x0
    mov  ebx, x1
    and  ebx, x4
    xor  eax, ebx
    mov  ebx, x2
    and  ebx, x5
    xor  eax, ebx
    mov  ebx, x3
    and  ebx, x6
    xor  eax, ebx
ENDM
HFP MACRO n, p, x6, x5, x4, x3, x2, x1, x0
    IF n EQ 3
        IF p EQ 1
            HF1 x1, x0, x3, x5, x6, x2, x4
        ELSEIF p EQ 2
            HF2 x4, x2, x1, x0, x5, x3, x6
        ELSE
            HF3 x6, x1, x2, x3, x4, x5, x0
        ENDIF
    ELSEIF n EQ 4
        IF p EQ 1
            HF1 x2, x6, x1, x4, x5, x3, x0
        ELSEIF p EQ 2
            HF2 x3, x5, x2, x0, x1, x6, x4
        ELSEIF p EQ 3
            HF3 x1, x4, x3, x6, x0, x2, x5
        ELSE
            HF4 x6, x4, x0, x5, x2, x1, x3
        ENDIF
    ELSE
        IF p EQ 1
            HF1 x3, x4, x1, x0, x5, x2, x6
        ELSEIF p EQ 2
            HF2 x6, x2, x1, x0, x3, x4, x5
        ELSEIF p EQ 3
            HF3 x2, x6, x0, x4, x3, x1, x5
        ELSEIF p EQ 4
            HF4 x1, x5, x3, x2, x0, x4, x6
        ELSE
            HF5 x2, x5, x0, x6, x4, x3, x1
        ENDIF
    ENDIF
ENDM
HSTEP MACRO n, p, x7, x6, x5, x4, x3, x2, x1, x0, wi, j
    HFP  n, p, x6, x5, x4, x3, x2, x1, x0
    ror  eax, 7
    ror  x7, 11
    add  x7, eax
    add  x7, DWORD PTR [rsi+(wi)*4]
    IF p GT 1
        add  x7, DWORD PTR legacy_hv_rk[((p-2)*32 + (j))*4]
    ENDIF
ENDM
HSTEPR MACRO n, p, j, wi
    IF ((j) AND 7) EQ 0
        HSTEP n, p, r15d, r14d, r13d, r12d, r11d, r10d, r9d, r8d, wi, j
    ELSEIF ((j) AND 7) EQ 1
        HSTEP n, p, r14d, r13d, r12d, r11d, r10d, r9d, r8d, r15d, wi, j
    ELSEIF ((j) AND 7) EQ 2
        HSTEP n, p, r13d, r12d, r11d, r10d, r9d, r8d, r15d, r14d, wi, j
    ELSEIF ((j) AND 7) EQ 3
        HSTEP n, p, r12d, r11d, r10d, r9d, r8d, r15d, r14d, r13d, wi, j
    ELSEIF ((j) AND 7) EQ 4
        HSTEP n, p, r11d, r10d, r9d, r8d, r15d, r14d, r13d, r12d, wi, j
    ELSEIF ((j) AND 7) EQ 5
        HSTEP n, p, r10d, r9d, r8d, r15d, r14d, r13d, r12d, r11d, wi, j
    ELSEIF ((j) AND 7) EQ 6
        HSTEP n, p, r9d, r8d, r15d, r14d, r13d, r12d, r11d, r10d, wi, j
    ELSE
        HSTEP n, p, r8d, r15d, r14d, r13d, r12d, r11d, r10d, r9d, wi, j
    ENDIF
ENDM
HPASS MACRO n, p, lst
    hj = 0
    FOR w, <lst>
        HSTEPR n, p, hj, w
        hj = hj + 1
    ENDM
ENDM

HAVAL_CMP MACRO n
    LOCAL blk
    SAVE_ALL 28h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    mov  r8d,  [rdi+C_ST]
    mov  r9d,  [rdi+C_ST+4]
    mov  r10d, [rdi+C_ST+8]
    mov  r11d, [rdi+C_ST+12]
    mov  r12d, [rdi+C_ST+16]
    mov  r13d, [rdi+C_ST+20]
    mov  r14d, [rdi+C_ST+24]
    mov  r15d, [rdi+C_ST+28]
blk:
    HPASS n, 1, <0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31>
    HPASS n, 2, <5,14,26,18,11,28,7,16,0,23,20,22,1,10,4,8,30,3,21,9,17,24,29,6,19,12,15,13,2,25,31,27>
    HPASS n, 3, <19,9,4,20,28,17,8,22,29,14,25,12,24,30,16,26,31,15,7,3,1,0,18,27,13,6,21,10,23,11,5,2>
    IF n GE 4
        HPASS n, 4, <24,4,0,14,2,7,28,23,26,6,30,20,18,25,19,3,22,11,31,21,8,27,12,9,1,29,5,15,17,10,16,13>
    ENDIF
    IF n GE 5
        HPASS n, 5, <27,3,21,26,17,11,20,29,19,0,12,7,13,8,31,10,5,9,14,30,18,6,28,24,2,23,16,22,4,1,25,15>
    ENDIF
    add  r8d,  [rdi+C_ST]
    add  r9d,  [rdi+C_ST+4]
    add  r10d, [rdi+C_ST+8]
    add  r11d, [rdi+C_ST+12]
    add  r12d, [rdi+C_ST+16]
    add  r13d, [rdi+C_ST+20]
    add  r14d, [rdi+C_ST+24]
    add  r15d, [rdi+C_ST+28]
    mov  [rdi+C_ST],    r8d
    mov  [rdi+C_ST+4],  r9d
    mov  [rdi+C_ST+8],  r10d
    mov  [rdi+C_ST+12], r11d
    mov  [rdi+C_ST+16], r12d
    mov  [rdi+C_ST+20], r13d
    mov  [rdi+C_ST+24], r14d
    mov  [rdi+C_ST+28], r15d
    add  rsi, 128
    dec  rbp
    jnz  blk
    RESTORE_ALL 28h
    ret
ENDM

legacy_hv3_cmp PROC FRAME
    HAVAL_CMP 3
legacy_hv3_cmp ENDP
legacy_hv4_cmp PROC FRAME
    HAVAL_CMP 4
legacy_hv4_cmp ENDP
legacy_hv5_cmp PROC FRAME
    HAVAL_CMP 5
legacy_hv5_cmp ENDP

; out word = s[idx] + op(((ra & ma) | (rb & mb) | (rc & mc)), cnt)   (rsi = state, rdi = out)
HVM MACRO idx, ra, ma, rb, mb, rc, mc, op, cnt
    mov  eax, [rsi+(ra)*4]
    and  eax, ma
    mov  ecx, [rsi+(rb)*4]
    and  ecx, mb
    or   eax, ecx
    mov  ecx, [rsi+(rc)*4]
    and  ecx, mc
    or   eax, ecx
    IF cnt NE 0
        op   eax, cnt
    ENDIF
    add  eax, [rsi+(idx)*4]
    mov  [rdi+(idx)*4], eax
ENDM
HVM4 MACRO idx, r0, r1, r2, r3, cnt
    mov  eax, [rsi+(r0)*4]
    and  eax, 0FFh
    mov  ecx, [rsi+(r1)*4]
    and  ecx, 0FF00h
    or   eax, ecx
    mov  ecx, [rsi+(r2)*4]
    and  ecx, 0FF0000h
    or   eax, ecx
    mov  ecx, [rsi+(r3)*4]
    and  ecx, 0FF000000h
    or   eax, ecx
    IF cnt NE 0
        rol  eax, cnt
    ENDIF
    add  eax, [rsi+(idx)*4]
    mov  [rdi+(idx)*4], eax
ENDM
HVM7 MACRO idx, sh, msk
    mov  eax, [rsi+28]
    IF sh NE 0
        shr  eax, sh
    ENDIF
    and  eax, msk
    add  eax, [rsi+(idx)*4]
    mov  [rdi+(idx)*4], eax
ENDM

legacy_fin_hv PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 40h
    .allocstack 40h
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  eax, [rbx+C_X]
    shl  eax, 3
    or   eax, 1
    mov  [rsp+20h], al
    mov  eax, [rbx+C_X2]
    shl  eax, 3
    mov  [rsp+21h], al
    mov  rax, [rbx+C_LEN]
    shl  rax, 3
    mov  [rsp+22h], rax
    mov  rcx, rbx
    mov  edx, 1
    lea  r8, [rsp+20h]
    mov  r9d, 10
    call legacy_pad
    lea  rsi, [rbx+C_ST]
    mov  eax, [rbx+C_X2]
    cmp  eax, 4
    je   o4
    cmp  eax, 5
    je   o5
    cmp  eax, 6
    je   o6
    cmp  eax, 7
    je   o7
    mov  ecx, 32
    rep  movsb
    jmp  done
o4: HVM4 0, 7, 4, 5, 6, 24
    HVM4 1, 6, 7, 4, 5, 16
    HVM4 2, 5, 6, 7, 4, 8
    HVM4 3, 4, 5, 6, 7, 0
    jmp  done
o5: HVM 0, 5, 001F80000h, 6, 0FE000000h, 7, 00000003Fh, rol, 13
    HVM 1, 5, 0FE000000h, 6, 00000003Fh, 7, 000000FC0h, rol, 7
    HVM 2, 5, 00000003Fh, 6, 000000FC0h, 7, 00007F000h, shr, 0
    HVM 3, 5, 000000FC0h, 6, 00007F000h, 7, 001F80000h, shr, 6
    HVM 4, 5, 00007F000h, 6, 001F80000h, 7, 0FE000000h, shr, 12
    jmp  done
o6: HVM 0, 6, 0FC000000h, 7, 00000001Fh, 7, 0, rol, 6
    HVM 1, 6, 00000001Fh, 7, 0000003E0h, 7, 0, shr, 0
    HVM 2, 6, 0000003E0h, 7, 00000FC00h, 7, 0, shr, 5
    HVM 3, 6, 00000FC00h, 7, 0001F0000h, 7, 0, shr, 10
    HVM 4, 6, 0001F0000h, 7, 003E00000h, 7, 0, shr, 16
    HVM 5, 6, 003E00000h, 7, 0FC000000h, 7, 0, shr, 21
    jmp  done
o7: HVM7 0, 27, 1Fh
    HVM7 1, 22, 1Fh
    HVM7 2, 18, 0Fh
    HVM7 3, 13, 1Fh
    HVM7 4, 9,  0Fh
    HVM7 5, 4,  1Fh
    HVM7 6, 0,  0Fh
done:
    add  rsp, 40h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_hv ENDP

; ===========================================================================
;  Tiger / Tiger2   (a,b,c = r8,r9,r10; x0..x7 at [rsp]; rdi = S-boxes)
; ===========================================================================
TRND MACRO a, b, c, xi, mul
    xor  c, [rsp+(xi)*8]
    mov  rax, c
    movzx edx, al
    mov  r11, [rdi+rdx*8]
    movzx edx, ah
    mov  r12, [rdi+rdx*8+6144]
    shr  rax, 16
    movzx edx, al
    xor  r11, [rdi+rdx*8+2048]
    movzx edx, ah
    xor  r12, [rdi+rdx*8+4096]
    shr  rax, 16
    movzx edx, al
    xor  r11, [rdi+rdx*8+4096]
    movzx edx, ah
    xor  r12, [rdi+rdx*8+2048]
    shr  rax, 16
    movzx edx, al
    xor  r11, [rdi+rdx*8+6144]
    movzx edx, ah
    xor  r12, [rdi+rdx*8]
    sub  a, r11
    add  b, r12
    imul b, b, mul
ENDM
TPASS MACRO a, b, c, mul
    TRND a, b, c, 0, mul
    TRND b, c, a, 1, mul
    TRND c, a, b, 2, mul
    TRND a, b, c, 3, mul
    TRND b, c, a, 4, mul
    TRND c, a, b, 5, mul
    TRND a, b, c, 6, mul
    TRND b, c, a, 7, mul
ENDM
TX MACRO i
    EXITM <QWORD PTR [rsp+(i)*8]>
ENDM
TKS MACRO
    mov  rax, TX(7)
    mov  rdx, 0A5A5A5A5A5A5A5A5h
    xor  rax, rdx
    sub  TX(0), rax
    mov  rax, TX(0)
    xor  TX(1), rax
    mov  rax, TX(1)
    add  TX(2), rax
    mov  rax, TX(1)
    not  rax
    shl  rax, 19
    xor  rax, TX(2)
    sub  TX(3), rax
    mov  rax, TX(3)
    xor  TX(4), rax
    mov  rax, TX(4)
    add  TX(5), rax
    mov  rax, TX(4)
    not  rax
    shr  rax, 23
    xor  rax, TX(5)
    sub  TX(6), rax
    mov  rax, TX(6)
    xor  TX(7), rax
    mov  rax, TX(7)
    add  TX(0), rax
    mov  rax, TX(7)
    not  rax
    shl  rax, 19
    xor  rax, TX(0)
    sub  TX(1), rax
    mov  rax, TX(1)
    xor  TX(2), rax
    mov  rax, TX(2)
    add  TX(3), rax
    mov  rax, TX(2)
    not  rax
    shr  rax, 23
    xor  rax, TX(3)
    sub  TX(4), rax
    mov  rax, TX(4)
    xor  TX(5), rax
    mov  rax, TX(5)
    add  TX(6), rax
    mov  rax, TX(6)
    mov  rdx, 00123456789ABCDEFh
    xor  rax, rdx
    sub  TX(7), rax
ENDM

legacy_tig_cmp PROC FRAME
    SAVE_ALL 58h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rbp, r8
    lea  rdi, legacy_tig_sb
    mov  r8,  [rbx+C_ST]
    mov  r9,  [rbx+C_ST+8]
    mov  r10, [rbx+C_ST+16]
blk:
    tw = 0
    REPT 8
        mov  rax, [rsi+tw*8]
        mov  [rsp+tw*8], rax
        tw = tw + 1
    ENDM
    mov  [rsp+40h], r8
    mov  [rsp+48h], r9
    mov  [rsp+50h], r10
    TPASS r8, r9, r10, 5
    TKS
    TPASS r10, r8, r9, 7
    TKS
    TPASS r9, r10, r8, 9
    xor  r8, [rsp+40h]
    sub  r9, [rsp+48h]
    add  r10, [rsp+50h]
    add  rsi, 64
    dec  rbp
    jnz  blk
    mov  [rbx+C_ST], r8
    mov  [rbx+C_ST+8], r9
    mov  [rbx+C_ST+16], r10
    RESTORE_ALL 58h
    ret
legacy_tig_cmp ENDP

; ===========================================================================
;  Snefru (8 passes); X = hash words (4 or 8), block = 64 - 4*X bytes; W at [rsp]
; ===========================================================================
SNF_CYCLE MACRO rot
    si1 = 0
    REPT 16
        movzx eax, BYTE PTR [rsp+si1*4]
        mov  eax, [r14+rax*4+((si1 SHR 1) AND 1)*1024]
        xor  [rsp+((si1-1) AND 15)*4], eax
        xor  [rsp+((si1+1) AND 15)*4], eax
        si1 = si1 + 1
    ENDM
    si1 = 0
    REPT 16
        ror  DWORD PTR [rsp+si1*4], rot
        si1 = si1 + 1
    ENDM
ENDM

legacy_snf_cmp PROC FRAME
    SAVE_ALL 48h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    mov  r12, [rdi+C_X]
blk:
    xor  ecx, ecx
@@: mov  eax, [rdi+C_ST+rcx*4]
    mov  [rsp+rcx*4], eax
    inc  ecx
    cmp  rcx, r12
    jb   @B
    mov  rdx, rsi
@@: mov  eax, [rdx]
    bswap eax
    mov  [rsp+rcx*4], eax
    add  rdx, 4
    inc  ecx
    cmp  ecx, 16
    jb   @B
    lea  r14, legacy_snf_sb
    mov  r15d, 8
pass:
    SNF_CYCLE 16
    SNF_CYCLE 8
    SNF_CYCLE 16
    SNF_CYCLE 24
    add  r14, 2048
    dec  r15d
    jnz  pass
    xor  ecx, ecx
@@: mov  edx, 15
    sub  edx, ecx
    mov  eax, [rsp+rdx*4]
    xor  [rdi+C_ST+rcx*4], eax
    inc  ecx
    cmp  rcx, r12
    jb   @B
    add  rsi, [rdi+C_BS]
    dec  rbp
    jnz  blk
    RESTORE_ALL 48h
    ret
legacy_snf_cmp ENDP

legacy_fin_snf PROC FRAME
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
    mov  rsi, rdx
    mov  rcx, [rbx+C_N]
    test rcx, rcx
    jz   @F
    lea  rdi, [rbx+C_BUF+rcx]
    mov  rdx, [rbx+C_BS]
    sub  rdx, rcx
    mov  rcx, rdx
    xor  eax, eax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_snf_cmp
@@: lea  rdi, [rbx+C_BUF]
    xor  eax, eax
    mov  ecx, 64
    rep  stosb
    mov  rax, [rbx+C_LEN]
    shl  rax, 3
    bswap rax
    mov  rcx, [rbx+C_BS]
    mov  [rbx+C_BUF+rcx-8], rax
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_snf_cmp
    xor  ecx, ecx
@@: mov  eax, [rbx+C_ST+rcx*4]
    bswap eax
    mov  [rsi+rcx*4], eax
    inc  ecx
    cmp  rcx, [rbx+C_X]
    jb   @B
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_snf ENDP

; ===========================================================================
;  GOST R 34.11-94   state: hash[8] @C_ST, sum[8] @C_ST+32; X = S-box table
; ===========================================================================
GU MACRO i
    EXITM <DWORD PTR [rsp+(i)*4]>
ENDM
GV MACRO i
    EXITM <DWORD PTR [rsp+32+(i)*4]>
ENDM
GW MACRO i
    EXITM <DWORD PTR [rsp+64+(i)*4]>
ENDM
GXOR MACRO dst, a, b             ; dst = a ^ b
    mov  eax, a
    xor  eax, b
    mov  dst, eax
ENDM
GXEQ MACRO a, b                  ; a ^= b
    mov  eax, b
    xor  a, eax
ENDM
GF MACRO dst                     ; dst ^= f(eax)
    movzx ecx, al
    mov  edx, [rbp+rcx*4]
    movzx ecx, ah
    xor  edx, [rbp+rcx*4+1024]
    shr  eax, 16
    movzx ecx, al
    xor  edx, [rbp+rcx*4+2048]
    movzx ecx, ah
    xor  edx, [rbp+rcx*4+3072]
    xor  dst, edx
ENDM
GRND MACRO k1, k2
    mov  eax, [rsp+128+(k1)*4]
    add  eax, r8d
    GF   r9d
    mov  eax, [rsp+128+(k2)*4]
    add  eax, r9d
    GF   r8d
ENDM

; block compress: rcx ctx, rdx 32-byte block (hash updated, sum untouched)
; frame: u @0, v @32, w @64, s @96, key @128, psi tmp @160
legacy_gst_bc PROC FRAME
    SAVE_ALL 0D8h
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, [rdi+C_X]
    movdqu xmm0, XMMWORD PTR [rdi+C_ST]
    movdqu xmm1, XMMWORD PTR [rdi+C_ST+16]
    movdqu xmm2, XMMWORD PTR [rsi]
    movdqu xmm3, XMMWORD PTR [rsi+16]
    movdqu XMMWORD PTR [rsp], xmm0
    movdqu XMMWORD PTR [rsp+16], xmm1
    movdqu XMMWORD PTR [rsp+32], xmm2
    movdqu XMMWORD PTR [rsp+48], xmm3
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu XMMWORD PTR [rsp+64], xmm0
    movdqu XMMWORD PTR [rsp+80], xmm1
    xor  r12d, r12d
kloop:
    gj = 0
    REPT 32
        movzx eax, BYTE PTR [rsp+64 + 8*((gj) AND 3) + 4*((gj) SHR 4) + (((gj) SHR 2) AND 3)]
        mov  [rsp+128+gj], al
        gj = gj + 1
    ENDM
    mov  r8d, [rdi+C_ST+r12*4]
    mov  r9d, [rdi+C_ST+r12*4+4]
    REPT 3
        GRND 0, 1
        GRND 2, 3
        GRND 4, 5
        GRND 6, 7
    ENDM
    GRND 7, 6
    GRND 5, 4
    GRND 3, 2
    GRND 1, 0
    mov  [rsp+96+r12*4], r9d
    mov  [rsp+96+r12*4+4], r8d
    cmp  r12d, 0
    je   case0
    cmp  r12d, 2
    je   case2
    cmp  r12d, 4
    je   case4
    jmp  kdone
case0:
    GXOR GW(0), GU(2), GV(4)
    GXOR GW(1), GU(3), GV(5)
    GXOR GW(2), GU(4), GV(6)
    GXOR GW(3), GU(5), GV(7)
    GXEQ GV(0), GV(2)
    GXOR GW(4), GU(6), GV(0)
    GXEQ GV(1), GV(3)
    GXOR GW(5), GU(7), GV(1)
    GXEQ GU(0), GU(2)
    GXEQ GV(2), GV(4)
    GXOR GW(6), GU(0), GV(2)
    GXEQ GU(1), GU(3)
    GXEQ GV(3), GV(5)
    GXOR GW(7), GU(1), GV(3)
    jmp  knext
case2:
    mov  eax, GU(4)
    xor  eax, 0000000FFh
    xor  GU(2), eax
    mov  eax, GU(5)
    xor  eax, 0FF00FFFFh
    xor  GU(3), eax
    xor  GU(4), 0FF00FF00h
    xor  GU(5), 0FF00FF00h
    xor  GU(6), 000FF00FFh
    xor  GU(7), 000FF00FFh
    xor  GU(0), 000FFFF00h
    xor  GU(1), 0FF0000FFh
    GXOR GW(0), GU(4), GV(0)
    GXOR GW(2), GU(6), GV(2)
    GXEQ GV(4), GV(6)
    GXOR GW(4), GU(0), GV(4)
    GXEQ GV(6), GV(0)
    GXOR GW(6), GU(2), GV(6)
    GXOR GW(1), GU(5), GV(1)
    GXOR GW(3), GU(7), GV(3)
    GXEQ GV(5), GV(7)
    GXOR GW(5), GU(1), GV(5)
    GXEQ GV(7), GV(1)
    GXOR GW(7), GU(3), GV(7)
    jmp  knext
case4:
    GXOR GW(0), GU(6), GV(4)
    GXOR GW(1), GU(7), GV(5)
    GXOR GW(2), GU(0), GV(6)
    GXOR GW(3), GU(1), GV(7)
    GXEQ GV(0), GV(2)
    GXOR GW(4), GU(2), GV(0)
    GXEQ GV(1), GV(3)
    GXOR GW(5), GU(3), GV(1)
    GXEQ GU(4), GU(6)
    GXEQ GV(2), GV(4)
    GXOR GW(6), GU(4), GV(2)
    GXEQ GU(5), GU(7)
    GXEQ GV(3), GV(5)
    GXOR GW(7), GU(5), GV(3)
knext:
    add  r12d, 2
    jmp  kloop
kdone:
    ; x = psi^61(H ^ psi(M ^ psi^12(S)))     tmp at [rsp+160] (16-bit words)
    movdqu xmm0, XMMWORD PTR [rsp+96]
    movdqu xmm1, XMMWORD PTR [rsp+112]
    movdqu XMMWORD PTR [rsp+160], xmm0
    movdqu XMMWORD PTR [rsp+176], xmm1
    mov  ecx, 12
    call legacy_gst_psin
    movdqu xmm0, XMMWORD PTR [rsp+160]
    movdqu xmm1, XMMWORD PTR [rsp+176]
    movdqu xmm2, XMMWORD PTR [rsi]
    movdqu xmm3, XMMWORD PTR [rsi+16]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu XMMWORD PTR [rsp+160], xmm0
    movdqu XMMWORD PTR [rsp+176], xmm1
    mov  ecx, 1
    call legacy_gst_psin
    movdqu xmm0, XMMWORD PTR [rsp+160]
    movdqu xmm1, XMMWORD PTR [rsp+176]
    movdqu xmm2, XMMWORD PTR [rdi+C_ST]
    movdqu xmm3, XMMWORD PTR [rdi+C_ST+16]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    movdqu XMMWORD PTR [rsp+160], xmm0
    movdqu XMMWORD PTR [rsp+176], xmm1
    mov  ecx, 61
    call legacy_gst_psin
    movdqu xmm0, XMMWORD PTR [rsp+160]
    movdqu xmm1, XMMWORD PTR [rsp+176]
    movdqu XMMWORD PTR [rdi+C_ST], xmm0
    movdqu XMMWORD PTR [rdi+C_ST+16], xmm1
    RESTORE_ALL 0D8h
    ret
legacy_gst_bc ENDP

; psi applied ecx times to the 16 words at [caller rsp+160] (= [rsp+168] here); leaf
legacy_gst_psin PROC
@@: movzx eax, WORD PTR [rsp+168]
    xor  ax, WORD PTR [rsp+168+2]
    xor  ax, WORD PTR [rsp+168+4]
    xor  ax, WORD PTR [rsp+168+6]
    xor  ax, WORD PTR [rsp+168+24]
    xor  ax, WORD PTR [rsp+168+30]
    movdqu xmm0, XMMWORD PTR [rsp+168+2]
    movdqu xmm1, XMMWORD PTR [rsp+168+18]
    movdqu XMMWORD PTR [rsp+168], xmm0
    movdqu XMMWORD PTR [rsp+168+16], xmm1
    mov  WORD PTR [rsp+168+30], ax
    dec  ecx
    jnz  @B
    ret
legacy_gst_psin ENDP

; compress(rcx ctx, rdx data, r8 n): sum += block (256-bit), then block compress
legacy_gst_cmp PROC FRAME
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
    mov  rsi, rdx
    mov  rdi, r8
@@: mov  rax, [rsi]
    add  [rbx+C_ST+32], rax
    mov  rax, [rsi+8]
    adc  [rbx+C_ST+40], rax
    mov  rax, [rsi+16]
    adc  [rbx+C_ST+48], rax
    mov  rax, [rsi+24]
    adc  [rbx+C_ST+56], rax
    mov  rcx, rbx
    mov  rdx, rsi
    call legacy_gst_bc
    add  rsi, 32
    dec  rdi
    jnz  @B
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_gst_cmp ENDP

legacy_fin_gst PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 40h
    .allocstack 40h
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, [rbx+C_N]
    test rcx, rcx
    jz   @F
    lea  rdi, [rbx+C_BUF+rcx]
    mov  edx, 32
    sub  rdx, rcx
    mov  rcx, rdx
    xor  eax, eax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_gst_cmp
@@: mov  rax, [rbx+C_LEN]
    shl  rax, 3
    mov  [rsp+20h], rax
    xor  eax, eax
    mov  [rsp+28h], rax
    mov  [rsp+30h], rax
    mov  [rsp+38h], rax
    mov  rcx, rbx
    lea  rdx, [rsp+20h]
    call legacy_gst_bc
    mov  rcx, rbx
    lea  rdx, [rbx+C_ST+32]
    call legacy_gst_bc
    movdqu xmm0, XMMWORD PTR [rbx+C_ST]
    movdqu xmm1, XMMWORD PTR [rbx+C_ST+16]
    movdqu XMMWORD PTR [rsi], xmm0
    movdqu XMMWORD PTR [rsi+16], xmm1
    add  rsp, 40h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_gst ENDP

; ===========================================================================
;  MD2   X[48] @C_ST, C[16] @C_ST+48, L @C_ST+64
; ===========================================================================
legacy_md2_cmp PROC FRAME
    SAVE_ALL 8
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rbp, r8
    lea  rbx, legacy_md2_S
blk:
    movdqu xmm0, XMMWORD PTR [rsi]
    movdqu xmm1, XMMWORD PTR [rdi+C_ST]
    movdqu XMMWORD PTR [rdi+C_ST+16], xmm0
    pxor xmm1, xmm0
    movdqu XMMWORD PTR [rdi+C_ST+32], xmm1
    movzx eax, BYTE PTR [rdi+C_ST+64]
    mj = 0
    REPT 16
        movzx ecx, BYTE PTR [rsi+mj]
        xor  ecx, eax
        movzx eax, BYTE PTR [rbx+rcx]
        xor  al, [rdi+C_ST+48+mj]
        mov  [rdi+C_ST+48+mj], al
        mj = mj + 1
    ENDM
    mov  [rdi+C_ST+64], al
    xor  eax, eax
    xor  r8d, r8d
rnd:
    mk = 0
    REPT 48
        movzx edx, BYTE PTR [rdi+C_ST+mk]
        movzx eax, BYTE PTR [rbx+rax]
        xor  eax, edx
        mov  [rdi+C_ST+mk], al
        mk = mk + 1
    ENDM
    add  eax, r8d
    movzx eax, al
    inc  r8d
    cmp  r8d, 18
    jb   rnd
    add  rsi, 16
    dec  rbp
    jnz  blk
    RESTORE_ALL 8
    ret
legacy_md2_cmp ENDP

legacy_fin_md2 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 30h
    .allocstack 30h
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, [rbx+C_N]
    lea  rdi, [rbx+C_BUF+rcx]
    mov  eax, 16
    sub  rax, rcx
    mov  rcx, rax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_md2_cmp
    movdqu xmm0, XMMWORD PTR [rbx+C_ST+48]
    movdqu XMMWORD PTR [rsp+20h], xmm0
    mov  rcx, rbx
    lea  rdx, [rsp+20h]
    mov  r8d, 1
    call legacy_md2_cmp
    movdqu xmm0, XMMWORD PTR [rbx+C_ST]
    movdqu XMMWORD PTR [rsi], xmm0
    add  rsp, 30h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_md2 ENDP

; ===========================================================================
;  Panama
; ===========================================================================
PN_A  EQU C_ST
PN_B  EQU C_ST+128
PN_P  EQU PN_B+1024
PN_G  EQU PN_P+16
PN_PI EQU PN_G+80
PN_CTX EQU PN_PI+80

; step(rcx ctx, rdx q[8] for the buffer update, r8 r[8] for sigma); leaf, volatile regs only
legacy_pan_step PROC
    mov  eax, [rcx+PN_P]
    lea  r9d, [rax-1]
    and  r9d, 31
    lea  r10d, [rax-8]
    and  r10d, 31
    mov  [rcx+PN_P], r9d
    xor  eax, 16
    shl  r9d, 5
    shl  r10d, 5
    shl  eax, 5
    lea  r9, [rcx+r9+PN_B]
    lea  r10, [rcx+r10+PN_B]
    pj = 0
    REPT 8
        mov  r11d, [r9+((pj+2) AND 7)*4]
        xor  [r10+pj*4], r11d
        pj = pj + 1
    ENDM
    pj = 0
    REPT 8
        mov  r11d, [rdx+pj*4]
        xor  [r9+pj*4], r11d
        pj = pj + 1
    ENDM
    pj = 0
    REPT 17
        mov  r11d, [rcx+PN_A+((pj+2) MOD 17)*4]
        not  r11d
        or   r11d, [rcx+PN_A+((pj+1) MOD 17)*4]
        xor  r11d, [rcx+PN_A+pj*4]
        mov  [rcx+PN_G+pj*4], r11d
        pj = pj + 1
    ENDM
    pj = 0
    REPT 17
        mov  r11d, [rcx+PN_G+((7*pj) MOD 17)*4]
        IF ((pj*(pj+1)/2) MOD 32) NE 0
            rol  r11d, (pj*(pj+1)/2) MOD 32
        ENDIF
        mov  [rcx+PN_PI+pj*4], r11d
        pj = pj + 1
    ENDM
    pj = 0
    REPT 17
        mov  r11d, [rcx+PN_PI+pj*4]
        xor  r11d, [rcx+PN_PI+((pj+1) MOD 17)*4]
        xor  r11d, [rcx+PN_PI+((pj+4) MOD 17)*4]
        IF pj EQ 0
            xor  r11d, 1
        ELSEIF pj LE 8
            xor  r11d, [r8+(pj-1)*4]
        ELSE
            xor  r11d, [rcx+rax+PN_B+(pj-9)*4]
        ENDIF
        mov  [rcx+PN_A+pj*4], r11d
        pj = pj + 1
    ENDM
    ret
legacy_pan_step ENDP

legacy_pan_cmp PROC FRAME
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
    mov  rsi, rdx
    mov  rdi, r8
@@: mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, rsi
    call legacy_pan_step
    add  rsi, 32
    dec  rdi
    jnz  @B
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_pan_cmp ENDP

legacy_fin_pan PROC FRAME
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
    mov  rsi, rdx
    mov  rcx, [rbx+C_N]
    lea  rdi, [rbx+C_BUF+rcx]
    mov  BYTE PTR [rdi], 1
    inc  rdi
    mov  edx, 31
    sub  rdx, rcx
    mov  rcx, rdx
    xor  eax, eax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_pan_cmp
    mov  edi, 32
@@: mov  eax, [rbx+PN_P]
    add  eax, 4
    and  eax, 31
    shl  eax, 5
    lea  r8, [rbx+rax+PN_B]
    lea  rdx, [rbx+PN_A+4]
    mov  rcx, rbx
    call legacy_pan_step
    dec  edi
    jnz  @B
    movdqu xmm0, XMMWORD PTR [rbx+PN_A+36]
    movdqu xmm1, XMMWORD PTR [rbx+PN_A+52]
    movdqu XMMWORD PTR [rsi], xmm0
    movdqu XMMWORD PTR [rsi+16], xmm1
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_pan ENDP

; ===========================================================================
;  RadioGatun[32] / RadioGatun[64]   mill a[19] @C_ST, belt b[13][3] @C_ST+160, tmp @C_ST+480
; ===========================================================================
RG_A EQU C_ST
RG_B EQU C_ST+160
RG_T EQU C_ST+480
RG_CTX EQU RG_T+160

RG_DEFS MACRO W, sfx, PT, ra, r9x, r10x, r11x
; round(rcx ctx); leaf
legacy_rg&sfx&_round PROC
    mov  r9x,  PT PTR [rcx+RG_B+36*W]
    mov  r10x, PT PTR [rcx+RG_B+37*W]
    mov  r11x, PT PTR [rcx+RG_B+38*W]
    rgi = 35
    REPT 36
        mov  ra, PT PTR [rcx+RG_B+rgi*W]
        mov  PT PTR [rcx+RG_B+(rgi+3)*W], ra
        rgi = rgi - 1
    ENDM
    mov  PT PTR [rcx+RG_B], r9x
    mov  PT PTR [rcx+RG_B+W], r10x
    mov  PT PTR [rcx+RG_B+2*W], r11x
    rgi = 0
    REPT 12
        mov  ra, PT PTR [rcx+RG_A+(rgi+1)*W]
        xor  PT PTR [rcx+RG_B+((rgi+1)*3 + (rgi MOD 3))*W], ra
        rgi = rgi + 1
    ENDM
    rgi = 0
    REPT 19
        mov  ra, PT PTR [rcx+RG_A+((rgi+2) MOD 19)*W]
        not  ra
        or   ra, PT PTR [rcx+RG_A+((rgi+1) MOD 19)*W]
        xor  ra, PT PTR [rcx+RG_A+rgi*W]
        mov  PT PTR [rcx+RG_T+rgi*W], ra
        rgi = rgi + 1
    ENDM
    rgi = 0
    REPT 19
        mov  ra, PT PTR [rcx+RG_T+((7*rgi) MOD 19)*W]
        IF ((rgi*(rgi+1)/2) MOD (W*8)) NE 0
            ror  ra, (rgi*(rgi+1)/2) MOD (W*8)
        ENDIF
        mov  PT PTR [rcx+RG_A+rgi*W], ra
        rgi = rgi + 1
    ENDM
    rgi = 0
    REPT 19
        mov  ra, PT PTR [rcx+RG_A+rgi*W]
        xor  ra, PT PTR [rcx+RG_A+((rgi+1) MOD 19)*W]
        xor  ra, PT PTR [rcx+RG_A+((rgi+4) MOD 19)*W]
        mov  PT PTR [rcx+RG_T+rgi*W], ra
        rgi = rgi + 1
    ENDM
    rgi = 0
    REPT 19
        mov  ra, PT PTR [rcx+RG_T+rgi*W]
        IF rgi EQ 0
            xor  ra, 1
        ELSEIF rgi EQ 13
            xor  ra, r9x
        ELSEIF rgi EQ 14
            xor  ra, r10x
        ELSEIF rgi EQ 15
            xor  ra, r11x
        ENDIF
        mov  PT PTR [rcx+RG_A+rgi*W], ra
        rgi = rgi + 1
    ENDM
    ret
legacy_rg&sfx&_round ENDP

legacy_rg&sfx&_cmp PROC FRAME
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
    mov  rsi, rdx
    mov  rdi, r8
@@:
    rgi = 0
    REPT 3
        mov  ra, PT PTR [rsi+rgi*W]
        xor  PT PTR [rbx+RG_B+rgi*W], ra
        xor  PT PTR [rbx+RG_A+(16+rgi)*W], ra
        rgi = rgi + 1
    ENDM
    mov  rcx, rbx
    call legacy_rg&sfx&_round
    add  rsi, 3*W
    dec  rdi
    jnz  @B
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_rg&sfx&_cmp ENDP

legacy_fin_rg&sfx PROC FRAME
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
    mov  rsi, rdx
    mov  rcx, [rbx+C_N]
    lea  rdi, [rbx+C_BUF+rcx]
    mov  BYTE PTR [rdi], 1
    inc  rdi
    mov  edx, 3*W-1
    sub  rdx, rcx
    mov  rcx, rdx
    xor  eax, eax
    rep  stosb
    mov  rcx, rbx
    lea  rdx, [rbx+C_BUF]
    mov  r8d, 1
    call legacy_rg&sfx&_cmp
    mov  edi, 16
@@: mov  rcx, rbx
    call legacy_rg&sfx&_round
    dec  edi
    jnz  @B
    mov  edi, 32/(2*W)
@@: mov  rcx, rbx
    call legacy_rg&sfx&_round
    mov  ra, PT PTR [rbx+RG_A+W]
    mov  PT PTR [rsi], ra
    mov  ra, PT PTR [rbx+RG_A+2*W]
    mov  PT PTR [rsi+W], ra
    add  rsi, 2*W
    dec  edi
    jnz  @B
    add  rsp, 20h
    pop  rdi
    pop  rsi
    pop  rbx
    ret
legacy_fin_rg&sfx ENDP
ENDM

RG_DEFS 4, 32, DWORD, eax, r9d, r10d, r11d
RG_DEFS 8, 64, QWORD, rax, r9, r10, r11

; ===========================================================================
;  init functions
; ===========================================================================
LINIT MACRO nm, fn, bs, iv, ivb, x, x2
nm PROC
    lea  rdx, fn
    mov  r8d, bs
    IFIDN <iv>, <0>
        xor  r9d, r9d
    ELSE
        lea  r9, iv
    ENDIF
    mov  eax, ivb
    mov  r10d, x2
    mov  r11d, x
    jmp  legacy_init
nm ENDP
ENDM

LINIT legacy_md2_init,   legacy_md2_cmp,    16, 0,              68,  0,   16
LINIT legacy_md4_init,   legacy_md4_cmp,    64, legacy_iv_md5,  16,  80h, 16
LINIT legacy_md5_init,   legacy_md5_cmp,    64, legacy_iv_md5,  16,  80h, 16
LINIT legacy_sha0_init,  legacy_sha0_cmp,   64, legacy_iv_md5,  20,  80h, 20
LINIT legacy_sha1_init_sc, legacy_sha1_sc,  64, legacy_iv_md5,  20,  80h, 20
LINIT legacy_sha1_init_ni, legacy_sha1_ni,  64, legacy_iv_md5,  20,  80h, 20
LINIT legacy_rmd128_init, legacy_rmd128_cmp, 64, legacy_iv_md5, 16,  80h, 16
LINIT legacy_rmd160_init, legacy_rmd160_cmp, 64, legacy_iv_md5, 20,  80h, 20
LINIT legacy_rmd256_init, legacy_rmd256_cmp, 64, legacy_iv_r256, 32, 80h, 32
LINIT legacy_rmd320_init, legacy_rmd320_cmp, 64, legacy_iv_r320, 40, 80h, 40
LINIT legacy_tiger_init,  legacy_tig_cmp,   64, legacy_iv_tig,  24,  01h, 24
LINIT legacy_tiger2_init, legacy_tig_cmp,   64, legacy_iv_tig,  24,  80h, 24
LINIT legacy_tig128_init, legacy_tig_cmp,   64, legacy_iv_tig,  24,  01h, 16
LINIT legacy_tig160_init, legacy_tig_cmp,   64, legacy_iv_tig,  24,  01h, 20
LINIT legacy_snf128_init, legacy_snf_cmp,   48, 0,              32,  4,   0
LINIT legacy_snf256_init, legacy_snf_cmp,   32, 0,              32,  8,   0
LINIT legacy_pan_init,    legacy_pan_cmp,   32, 0,  (PN_P+4-C_ST),   0,   0
LINIT legacy_rg32_init,   legacy_rg32_cmp,  12, 0,  (RG_T-C_ST),     0,   0
LINIT legacy_rg64_init,   legacy_rg64_cmp,  24, 0,  (RG_T-C_ST),     0,   0

legacy_sha1_init PROC
    test DWORD PTR g_cpu, HF_SHANI
    jnz  legacy_sha1_init_ni
    jmp  legacy_sha1_init_sc
legacy_sha1_init ENDP

legacy_gost_init PROC
    lea  rdx, legacy_gst_cmp
    mov  r8d, 32
    xor  r9d, r9d
    mov  eax, 64
    xor  r10d, r10d
    lea  r11, legacy_gst_sbt
    jmp  legacy_init
legacy_gost_init ENDP
legacy_gostcp_init PROC
    lea  rdx, legacy_gst_cmp
    mov  r8d, 32
    xor  r9d, r9d
    mov  eax, 64
    xor  r10d, r10d
    lea  r11, legacy_gst_sbc
    jmp  legacy_init
legacy_gostcp_init ENDP

HVINIT MACRO bits, p
legacy_hv&bits&_&p&_init PROC
    lea  rdx, legacy_hv&p&_cmp
    mov  r8d, 128
    lea  r9, legacy_iv_hv
    mov  eax, 32
    mov  r10d, bits/32
    mov  r11d, p
    jmp  legacy_init
legacy_hv&bits&_&p&_init ENDP
ENDM
FOR hb, <128, 160, 192, 224, 256>
    HVINIT hb, 3
    HVINIT hb, 4
    HVINIT hb, 5
ENDM

; ===========================================================================
;  tables
; ===========================================================================
.const
n_md2    BYTE "MD2",0
n_md4    BYTE "MD4",0
n_md5    BYTE "MD5",0
n_sha0   BYTE "SHA-0",0
n_sha1   BYTE "SHA-1",0
n_rmd128 BYTE "RIPEMD-128",0
n_rmd160 BYTE "RIPEMD-160",0
n_rmd256 BYTE "RIPEMD-256",0
n_rmd320 BYTE "RIPEMD-320",0
n_hv128_3 BYTE "HAVAL-128/3",0
n_hv128_4 BYTE "HAVAL-128/4",0
n_hv128_5 BYTE "HAVAL-128/5",0
n_hv160_3 BYTE "HAVAL-160/3",0
n_hv160_4 BYTE "HAVAL-160/4",0
n_hv160_5 BYTE "HAVAL-160/5",0
n_hv192_3 BYTE "HAVAL-192/3",0
n_hv192_4 BYTE "HAVAL-192/4",0
n_hv192_5 BYTE "HAVAL-192/5",0
n_hv224_3 BYTE "HAVAL-224/3",0
n_hv224_4 BYTE "HAVAL-224/4",0
n_hv224_5 BYTE "HAVAL-224/5",0
n_hv256_3 BYTE "HAVAL-256/3",0
n_hv256_4 BYTE "HAVAL-256/4",0
n_hv256_5 BYTE "HAVAL-256/5",0
n_tiger  BYTE "Tiger",0
n_tiger2 BYTE "Tiger2",0
n_tig128 BYTE "Tiger/128",0
n_tig160 BYTE "Tiger/160",0
n_snf128 BYTE "Snefru-128",0
n_snf256 BYTE "Snefru-256",0
n_gost   BYTE "GOST R 34.11-94",0
n_gostcp BYTE "GOST R 34.11-94 CryptoPro",0
n_panama BYTE "Panama",0
n_rg32   BYTE "RadioGat",0C3h,0BAh,"n32",0
n_rg64   BYTE "RadioGat",0C3h,0BAh,"n64",0

LROW MACRO nm, outb, ctxb, ini, fin
    ALGO <OFFSET nm, CAT_LEGACY, outb, ctxb, 0, OFFSET ini, OFFSET legacy_upd, OFFSET fin>
ENDM
ALIGN 8
legacy_table LABEL BYTE
LROW n_md2,    16, 272, legacy_md2_init,    legacy_fin_md2
LROW n_md4,    16, 256, legacy_md4_init,    legacy_fin_le
LROW n_md5,    16, 256, legacy_md5_init,    legacy_fin_le
LROW n_sha0,   20, 256, legacy_sha0_init,   legacy_fin_be
LROW n_sha1,   20, 256, legacy_sha1_init,   legacy_fin_be
LROW n_rmd128, 16, 256, legacy_rmd128_init, legacy_fin_le
LROW n_rmd160, 20, 256, legacy_rmd160_init, legacy_fin_le
LROW n_rmd256, 32, 256, legacy_rmd256_init, legacy_fin_le
LROW n_rmd320, 40, 256, legacy_rmd320_init, legacy_fin_le
LROW n_hv128_3, 16, 256, legacy_hv128_3_init, legacy_fin_hv
LROW n_hv128_4, 16, 256, legacy_hv128_4_init, legacy_fin_hv
LROW n_hv128_5, 16, 256, legacy_hv128_5_init, legacy_fin_hv
LROW n_hv160_3, 20, 256, legacy_hv160_3_init, legacy_fin_hv
LROW n_hv160_4, 20, 256, legacy_hv160_4_init, legacy_fin_hv
LROW n_hv160_5, 20, 256, legacy_hv160_5_init, legacy_fin_hv
LROW n_hv192_3, 24, 256, legacy_hv192_3_init, legacy_fin_hv
LROW n_hv192_4, 24, 256, legacy_hv192_4_init, legacy_fin_hv
LROW n_hv192_5, 24, 256, legacy_hv192_5_init, legacy_fin_hv
LROW n_hv224_3, 28, 256, legacy_hv224_3_init, legacy_fin_hv
LROW n_hv224_4, 28, 256, legacy_hv224_4_init, legacy_fin_hv
LROW n_hv224_5, 28, 256, legacy_hv224_5_init, legacy_fin_hv
LROW n_hv256_3, 32, 256, legacy_hv256_3_init, legacy_fin_hv
LROW n_hv256_4, 32, 256, legacy_hv256_4_init, legacy_fin_hv
LROW n_hv256_5, 32, 256, legacy_hv256_5_init, legacy_fin_hv
LROW n_tiger,  24, 256, legacy_tiger_init,  legacy_fin_le
LROW n_tiger2, 24, 256, legacy_tiger2_init, legacy_fin_le
LROW n_tig128, 16, 256, legacy_tig128_init, legacy_fin_le
LROW n_tig160, 20, 256, legacy_tig160_init, legacy_fin_le
LROW n_snf128, 16, 256, legacy_snf128_init, legacy_fin_snf
LROW n_snf256, 32, 256, legacy_snf256_init, legacy_fin_snf
LROW n_gost,   32, 256, legacy_gost_init,   legacy_fin_gst
LROW n_gostcp, 32, 256, legacy_gostcp_init, legacy_fin_gst
LROW n_panama, 32, PN_CTX, legacy_pan_init, legacy_fin_pan
LROW n_rg32,   32, RG_CTX, legacy_rg32_init, legacy_fin_rg32
LROW n_rg64,   32, RG_CTX, legacy_rg64_init, legacy_fin_rg64
legacy_table_end LABEL BYTE
legacy_count DWORD (legacy_table_end - legacy_table) / SIZEOF ALGO

INCLUDE legacy_vecs.inc
END
