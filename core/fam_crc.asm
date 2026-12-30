; HASHGEN-MASM family: CRC / checksum
;
; Generic CRC engine (width 8/16/32/64, reveng parameters poly/init/refin/refout/xorout):
;   state form: reflected CRCs keep the register in the low `width` bits (reflected),
;   non-reflected CRCs keep it left-aligned in a 64-bit register (poly << (64-width)).
;   Lazily built per-CRC slicing-by-8 tables (8 x 256 x 64-bit) are the baseline path.
;   Fast path for every CRC (any width, both orientations): PCLMULQDQ folding
;   (8 x 128-bit lanes, SSE) or VPCLMULQDQ (4 x 512-bit, AVX-512); folding constants
;   x^n mod P are computed at table-build time; the final 128-bit remainder is reduced
;   by running it through the table engine from state 0, so fold and table agree bit for bit.
;   CRC-32C: hardware crc32 instruction, 3-way interleaved over 3 x 1 KiB blocks,
;   streams combined with PCLMULQDQ (x^(8n-33) mod P) + crc32.
; Adler-32: AVX-512 / AVX2 vectorized (vpsadbw + vpmaddubsw/vpmaddwd), scalar fallback.
; Fletcher-16/32/64: 8/16/32-bit words, words little-endian, odd trailing bytes zero-padded,
;   sums mod 2^n-1 (255 / 65535 / 4294967295), output (sum2 << n) | sum1.
; BSD checksum = `sum -r` 16-bit rotate-add; System V = `sum -s` (16-bit fold of the byte
;   sum mod 2^32); Internet Checksum = RFC 1071 (big-endian 16-bit words, odd byte padded,
;   ones'-complement sum, complemented).  Sum8/16/32 = byte sum mod 2^n; XOR8 = byte xor;
;   XOR16 = xor of little-endian 16-bit words (odd byte zero-padded); LRC = ISO 1155
;   (two's complement of the 8-bit byte sum).  All outputs big-endian integers.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC crc_table, crc_count, crc_vecs, crc_nvec

CRCP STRUCT
    cw      DWORD ?     ; width in bits
    crefl   DWORD ?     ; 1 = refin = refout = true
    cpoly   QWORD ?     ; catalogue (normal) poly
    cinit   QWORD ?     ; catalogue init
    cxor    QWORD ?     ; xorout
    cpolys  QWORD ?     ; state-form poly   (built)
    cinits  QWORD ?     ; state-form init   (built)
    ctbl    QWORD ?     ; -> tables (8*2048 bytes) + 17 fold constant pairs
    cready  DWORD ?
    cpad    DWORD ?
CRCP ENDS

CRC_TSZ  EQU 16384 + 17*16      ; per-CRC table memory
CRC_KOFF EQU 16384              ; constants: [KOFF + 16*k] for fold distance 128*k bits
NCRC     EQU 17

.data?
ALIGN 16
crc_tmem BYTE NCRC*CRC_TSZ DUP(?)

.data
ALIGN 16
;                 w  refl poly                 init                  xorout
crcp_s8   CRCP <8,  0, 07h,                 0,                    0,                  0,0, OFFSET crc_tmem + 0*CRC_TSZ, 0,0>
crcp_m8   CRCP <8,  1, 31h,                 0,                    0,                  0,0, OFFSET crc_tmem + 1*CRC_TSZ, 0,0>
crcp_j8   CRCP <8,  0, 1Dh,                 0FFh,                 0FFh,               0,0, OFFSET crc_tmem + 2*CRC_TSZ, 0,0>
crcp_arc  CRCP <16, 1, 8005h,               0,                    0,                  0,0, OFFSET crc_tmem + 3*CRC_TSZ, 0,0>
crcp_ibm  CRCP <16, 0, 1021h,               0FFFFh,               0,                  0,0, OFFSET crc_tmem + 4*CRC_TSZ, 0,0>
crcp_xmd  CRCP <16, 0, 1021h,               0,                    0,                  0,0, OFFSET crc_tmem + 5*CRC_TSZ, 0,0>
crcp_mdb  CRCP <16, 1, 8005h,               0FFFFh,               0,                  0,0, OFFSET crc_tmem + 6*CRC_TSZ, 0,0>
crcp_usb  CRCP <16, 1, 8005h,               0FFFFh,               0FFFFh,             0,0, OFFSET crc_tmem + 7*CRC_TSZ, 0,0>
crcp_ker  CRCP <16, 1, 1021h,               0,                    0,                  0,0, OFFSET crc_tmem + 8*CRC_TSZ, 0,0>
crcp_hdlc CRCP <32, 1, 04C11DB7h,           0FFFFFFFFh,           0FFFFFFFFh,         0,0, OFFSET crc_tmem + 9*CRC_TSZ, 0,0>
crcp_mpg  CRCP <32, 0, 04C11DB7h,           0FFFFFFFFh,           0,                  0,0, OFFSET crc_tmem + 10*CRC_TSZ, 0,0>
crcp_bz2  CRCP <32, 0, 04C11DB7h,           0FFFFFFFFh,           0FFFFFFFFh,         0,0, OFFSET crc_tmem + 11*CRC_TSZ, 0,0>
crcp_c32c CRCP <32, 1, 1EDC6F41h,           0FFFFFFFFh,           0FFFFFFFFh,         0,0, OFFSET crc_tmem + 12*CRC_TSZ, 0,0>
; CRC-32K (Koopman): width 32, poly 0x741B8CD7 (reflected 0xEB31D82E), init 0xFFFFFFFF,
; refin = refout = true, xorout 0xFFFFFFFF, check("123456789") = 0x2D3DD0AE
crcp_32k  CRCP <32, 1, 741B8CD7h,           0FFFFFFFFh,           0FFFFFFFFh,         0,0, OFFSET crc_tmem + 13*CRC_TSZ, 0,0>
crcp_ecma CRCP <64, 0, 42F0E1EBA9EA3693h,   0,                    0,                  0,0, OFFSET crc_tmem + 14*CRC_TSZ, 0,0>
crcp_xz   CRCP <64, 1, 42F0E1EBA9EA3693h,   0FFFFFFFFFFFFFFFFh,   0FFFFFFFFFFFFFFFFh, 0,0, OFFSET crc_tmem + 15*CRC_TSZ, 0,0>
crcp_go   CRCP <64, 1, 1Bh,                 0FFFFFFFFFFFFFFFFh,   0FFFFFFFFFFFFFFFFh, 0,0, OFFSET crc_tmem + 16*CRC_TSZ, 0,0>

.const
ALIGN 16
crc_shuf_id  BYTE 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
crc_shuf_rev BYTE 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
crc_adw      BYTE 64,63,62,61,60,59,58,57,56,55,54,53,52,51,50,49
             BYTE 48,47,46,45,44,43,42,41,40,39,38,37,36,35,34,33
             BYTE 32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17
             BYTE 16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1
crc_one16    WORD 16 DUP(1)

crcn_CRC_8_SMBUS        BYTE "CRC-8/SMBUS",0
crcn_CRC_8_MAXIM_DOW    BYTE "CRC-8/MAXIM-DOW",0
crcn_CRC_8_SAE_J1850    BYTE "CRC-8/SAE-J1850",0
crcn_CRC_16_ARC         BYTE "CRC-16/ARC",0
crcn_CRC_16_IBM_3740    BYTE "CRC-16/IBM-3740",0
crcn_CRC_16_XMODEM      BYTE "CRC-16/XMODEM",0
crcn_CRC_16_MODBUS      BYTE "CRC-16/MODBUS",0
crcn_CRC_16_USB         BYTE "CRC-16/USB",0
crcn_CRC_16_KERMIT      BYTE "CRC-16/KERMIT",0
crcn_CRC_32_ISO_HDLC    BYTE "CRC-32/ISO-HDLC",0
crcn_CRC_32_MPEG_2      BYTE "CRC-32/MPEG-2",0
crcn_CRC_32_BZIP2       BYTE "CRC-32/BZIP2",0
crcn_CRC_32C            BYTE "CRC-32C",0
crcn_CRC_32K            BYTE "CRC-32K",0
crcn_CRC_64_ECMA_182    BYTE "CRC-64/ECMA-182",0
crcn_CRC_64_XZ          BYTE "CRC-64/XZ",0
crcn_CRC_64_GO_ISO      BYTE "CRC-64/GO-ISO",0
crcn_Adler_32           BYTE "Adler-32",0
crcn_Fletcher_16        BYTE "Fletcher-16",0
crcn_Fletcher_32        BYTE "Fletcher-32",0
crcn_Fletcher_64        BYTE "Fletcher-64",0
crcn_BSD_checksum       BYTE "BSD checksum",0
crcn_System_V_checksum  BYTE "System V checksum",0
crcn_Internet_Checksum  BYTE "Internet Checksum",0
crcn_Sum8               BYTE "Sum8",0
crcn_Sum16              BYTE "Sum16",0
crcn_Sum32              BYTE "Sum32",0
crcn_XOR8               BYTE "XOR8",0
crcn_XOR16              BYTE "XOR16",0
crcn_LRC                BYTE "LRC",0

CROW MACRO nm, nb, ini, upd, fin, cx
    ALGO <OFFSET nm, CAT_CHECKSUM, nb, cx, 0, OFFSET ini, OFFSET upd, OFFSET fin>
ENDM

ALIGN 8
crc_table LABEL BYTE
CROW crcn_CRC_8_SMBUS,       1, crc_i_s8,   crc_gupd,     crc_gfin, 16
CROW crcn_CRC_8_MAXIM_DOW,   1, crc_i_m8,   crc_gupd,     crc_gfin, 16
CROW crcn_CRC_8_SAE_J1850,   1, crc_i_j8,   crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_ARC,        2, crc_i_arc,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_IBM_3740,   2, crc_i_ibm,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_XMODEM,     2, crc_i_xmd,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_MODBUS,     2, crc_i_mdb,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_USB,        2, crc_i_usb,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_16_KERMIT,     2, crc_i_ker,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_32_ISO_HDLC,   4, crc_i_hdlc, crc_gupd,     crc_gfin, 16
CROW crcn_CRC_32_MPEG_2,     4, crc_i_mpg,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_32_BZIP2,      4, crc_i_bz2,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_32C,           4, crc_i_c32c, crc_c32c_upd, crc_gfin, 16
CROW crcn_CRC_32K,           4, crc_i_32k,  crc_gupd,     crc_gfin, 16
CROW crcn_CRC_64_ECMA_182,   8, crc_i_ecma, crc_gupd,     crc_gfin, 16
CROW crcn_CRC_64_XZ,         8, crc_i_xz,   crc_gupd,     crc_gfin, 16
CROW crcn_CRC_64_GO_ISO,     8, crc_i_go,   crc_gupd,     crc_gfin, 16
CROW crcn_Adler_32,          4, crc_adl_init, crc_adl_upd, crc_adl_fin, 16
CROW crcn_Fletcher_16,       2, crc_zero32, crc_f16_upd,  crc_f16_fin, 32
CROW crcn_Fletcher_32,       4, crc_zero32, crc_f32_upd,  crc_f32_fin, 32
CROW crcn_Fletcher_64,       8, crc_zero32, crc_f64_upd,  crc_f64_fin, 32
CROW crcn_BSD_checksum,      2, crc_zero32, crc_bsd_upd,  crc_bsd_fin, 32
CROW crcn_System_V_checksum, 2, crc_zero32, crc_sum_upd,  crc_sysv_fin, 32
CROW crcn_Internet_Checksum, 2, crc_zero32, crc_inet_upd, crc_inet_fin, 32
CROW crcn_Sum8,              1, crc_zero32, crc_sum_upd,  crc_sum8_fin, 32
CROW crcn_Sum16,             2, crc_zero32, crc_sum_upd,  crc_sum16_fin, 32
CROW crcn_Sum32,             4, crc_zero32, crc_sum_upd,  crc_sum32_fin, 32
CROW crcn_XOR8,              1, crc_zero32, crc_xor_upd,  crc_xor8_fin, 32
CROW crcn_XOR16,             2, crc_zero32, crc_xor_upd,  crc_xor16_fin, 32
CROW crcn_LRC,               1, crc_zero32, crc_sum_upd,  crc_lrc_fin, 32
crc_table_end LABEL BYTE
crc_count DWORD (crc_table_end - crc_table) / SIZEOF ALGO

crcv_m9   BYTE "123456789",0
crcv_ma   BYTE "a",0
crcv_wiki BYTE "Wikipedia",0
crcv_abc  BYTE "abcdef",0
crcv_rfc  BYTE 0,1,0F2h,3,0F4h,0F5h,0F6h,0F7h   ; RFC 1071 example -> 220d
INCLUDE crc_vecs.inc
crc_nvec DWORD (crc_vecs_end - crc_vecs) / SIZEOF VEC

.code
;============================================================== helpers
; write rax (low ecx bytes) big-endian to [rdx]
crc_wbe PROC
    mov  r8d, ecx
    neg  ecx
    lea  ecx, [rcx*8+64]
    shl  rax, cl
    bswap rax
@@: mov  [rdx], al
    shr  rax, 8
    inc  rdx
    dec  r8d
    jnz  @B
    ret
crc_wbe ENDP

; rax = x^n mod P (rcx = n, r9 = param). reflected: state form (low w bits, reflected);
; non-reflected: normal form (bit i = x^i). Uses rdx, r11.
crc_xpow PROC
    mov  rdx, rcx
    mov  ecx, [r9].CRCP.cw
    mov  r11, [r9].CRCP.cpolys
    cmp  [r9].CRCP.crefl, 0
    je   nr
    mov  eax, 1
    dec  ecx
    shl  rax, cl
    test rdx, rdx
    jz   rdone
rl: shr  rax, 1
    jnc  @F
    xor  rax, r11
@@: dec  rdx
    jnz  rl
rdone:
    ret
nr: neg  ecx
    add  ecx, 64
    mov  eax, 1
    shl  rax, cl
    test rdx, rdx
    jz   ndone
nl: shl  rax, 1
    jnc  @F
    xor  rax, r11
@@: dec  rdx
    jnz  nl
ndone:
    shr  rax, cl
    ret
crc_xpow ENDP

; build state-form params, slicing tables and fold constants. rcx = param
crc_build PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  esi, [rbx].CRCP.cw
    mov  rdi, [rbx].CRCP.ctbl
    cmp  [rbx].CRCP.crefl, 0
    je   nrp
    ; reflect poly and init over w bits
    mov  rax, [rbx].CRCP.cpoly
    xor  edx, edx
    mov  ecx, esi
@@: shr  rax, 1
    rcl  rdx, 1
    dec  ecx
    jnz  @B
    mov  [rbx].CRCP.cpolys, rdx
    mov  rax, [rbx].CRCP.cinit
    xor  edx, edx
    mov  ecx, esi
@@: shr  rax, 1
    rcl  rdx, 1
    dec  ecx
    jnz  @B
    mov  [rbx].CRCP.cinits, rdx
    ; T0 reflected
    mov  r8, [rbx].CRCP.cpolys
    xor  r9d, r9d
rt0:mov  rax, r9
    mov  ecx, 8
@@: shr  rax, 1
    jnc  rt1
    xor  rax, r8
rt1:dec  ecx
    jnz  @B
    mov  [rdi+r9*8], rax
    inc  r9d
    cmp  r9d, 256
    jb   rt0
    ; Tk[b] = (T(k-1)[b] >> 8) ^ T0[T(k-1)[b] & 0xff]
    lea  r10, [rdi+2048]
    mov  r12d, 7*256
rtk:mov  rax, [r10-2048]
    movzx ecx, al
    shr  rax, 8
    xor  rax, [rdi+rcx*8]
    mov  [r10], rax
    add  r10, 8
    dec  r12d
    jnz  rtk
    jmp  consts
nrp:
    mov  ecx, 64
    sub  ecx, esi
    mov  rax, [rbx].CRCP.cpoly
    shl  rax, cl
    mov  [rbx].CRCP.cpolys, rax
    mov  rax, [rbx].CRCP.cinit
    shl  rax, cl
    mov  [rbx].CRCP.cinits, rax
    mov  r8, [rbx].CRCP.cpolys
    xor  r9d, r9d
nt0:mov  rax, r9
    shl  rax, 56
    mov  ecx, 8
@@: shl  rax, 1
    jnc  nt1
    xor  rax, r8
nt1:dec  ecx
    jnz  @B
    mov  [rdi+r9*8], rax
    inc  r9d
    cmp  r9d, 256
    jb   nt0
    ; Tk[b] = (T(k-1)[b] << 8) ^ T0[T(k-1)[b] >> 56]
    lea  r10, [rdi+2048]
    mov  r12d, 7*256
ntk:mov  rax, [r10-2048]
    mov  rcx, rax
    shr  rcx, 56
    shl  rax, 8
    xor  rax, [rdi+rcx*8]
    mov  [r10], rax
    add  r10, 8
    dec  r12d
    jnz  ntk
consts:
    ; fold constants for D = 128k, k = 1..16
    ; reflected: lo = x^(D+63), hi = x^(D-1), shifted to the top of 64 bits
    ; normal   : lo = x^D,      hi = x^(D+64)
    mov  r9, rbx
    mov  r12d, 1
kl: mov  ecx, r12d
    shl  ecx, 7
    cmp  [rbx].CRCP.crefl, 0
    je   kn
    add  ecx, 63
    call crc_xpow
    mov  ecx, 64
    sub  ecx, esi
    shl  rax, cl
    mov  r10, r12
    shl  r10, 4
    mov  [rdi+r10+CRC_KOFF], rax
    mov  ecx, r12d
    shl  ecx, 7
    dec  ecx
    call crc_xpow
    mov  ecx, 64
    sub  ecx, esi
    shl  rax, cl
    mov  r10, r12
    shl  r10, 4
    mov  [rdi+r10+CRC_KOFF+8], rax
    jmp  knext
kn: call crc_xpow
    mov  r10, r12
    shl  r10, 4
    mov  [rdi+r10+CRC_KOFF], rax
    mov  ecx, r12d
    shl  ecx, 7
    add  ecx, 64
    call crc_xpow
    mov  r10, r12
    shl  r10, 4
    mov  [rdi+r10+CRC_KOFF+8], rax
knext:
    inc  r12d
    cmp  r12d, 16
    jbe  kl
    ; CRC-32C 3-way combine constants x^(8n-33) for n = 1024, 2048 in slot 0
    lea  rax, crcp_c32c
    cmp  rbx, rax
    jne  done
    mov  ecx, 8*1024-33
    call crc_xpow
    mov  [rdi+CRC_KOFF], rax
    mov  ecx, 8*2048-33
    call crc_xpow
    mov  [rdi+CRC_KOFF+8], rax
done:
    mov  [rbx].CRCP.cready, 1
    add  rsp, 40
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
crc_build ENDP

; rcx = ctx, rdx = param
crc_ginit PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    cmp  [rsi].CRCP.cready, 0
    jne  @F
    mov  rcx, rsi
    call crc_build
@@: mov  rax, [rsi].CRCP.cinits
    mov  [rbx], rax
    mov  [rbx+8], rsi
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
crc_ginit ENDP

CINIT MACRO nm, p
nm PROC
    lea  rdx, p
    jmp  crc_ginit
nm ENDP
ENDM
CINIT crc_i_s8,   crcp_s8
CINIT crc_i_m8,   crcp_m8
CINIT crc_i_j8,   crcp_j8
CINIT crc_i_arc,  crcp_arc
CINIT crc_i_ibm,  crcp_ibm
CINIT crc_i_xmd,  crcp_xmd
CINIT crc_i_mdb,  crcp_mdb
CINIT crc_i_usb,  crcp_usb
CINIT crc_i_ker,  crcp_ker
CINIT crc_i_hdlc, crcp_hdlc
CINIT crc_i_mpg,  crcp_mpg
CINIT crc_i_bz2,  crcp_bz2
CINIT crc_i_c32c, crcp_c32c
CINIT crc_i_32k,  crcp_32k
CINIT crc_i_ecma, crcp_ecma
CINIT crc_i_xz,   crcp_xz
CINIT crc_i_go,   crcp_go

crc_gfin PROC
    mov  rax, [rcx]
    mov  r9, [rcx+8]
    mov  ecx, [r9].CRCP.cw
    cmp  [r9].CRCP.crefl, 0
    jne  @F
    neg  ecx
    add  ecx, 64
    shr  rax, cl
    mov  ecx, [r9].CRCP.cw
@@: xor  rax, [r9].CRCP.cxor
    shr  ecx, 3
    jmp  crc_wbe
crc_gfin ENDP

;============================================================== table engine
; rax = state, rdx = p, r8 = n, r9 = param  ->  rax = state, rdx += n, r8 = 0
; clobbers rcx, r10, r11
crc_tblrun PROC
    mov  r10, [r9].CRCP.ctbl
    cmp  [r9].CRCP.crefl, 0
    je   nonref
    cmp  r8, 8
    jb   rtail
rs8:mov  rcx, [rdx]
    xor  rcx, rax
    movzx r11d, cl
    mov  rax, [r10+r11*8+7*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+6*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+5*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+4*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+3*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+2*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+1*2048]
    shr  rcx, 8
    xor  rax, [r10+rcx*8]
    add  rdx, 8
    sub  r8, 8
    cmp  r8, 8
    jae  rs8
rtail:
    test r8, r8
    jz   done
rb: movzx r11d, BYTE PTR [rdx]
    movzx ecx, al
    xor  r11d, ecx
    shr  rax, 8
    xor  rax, [r10+r11*8]
    inc  rdx
    dec  r8
    jnz  rb
done:
    ret
nonref:
    cmp  r8, 8
    jb   ntail
ns8:mov  rcx, [rdx]
    bswap rcx
    xor  rcx, rax
    movzx r11d, cl
    mov  rax, [r10+r11*8]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+1*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+2*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+3*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+4*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+5*2048]
    shr  rcx, 8
    movzx r11d, cl
    xor  rax, [r10+r11*8+6*2048]
    shr  rcx, 8
    xor  rax, [r10+rcx*8+7*2048]
    add  rdx, 8
    sub  r8, 8
    cmp  r8, 8
    jae  ns8
ntail:
    test r8, r8
    jz   done
nb: mov  rcx, rax
    shr  rcx, 56
    movzx r11d, BYTE PTR [rdx]
    xor  r11d, ecx
    shl  rax, 8
    xor  rax, [r10+r11*8]
    inc  rdx
    dec  r8
    jnz  nb
    ret
crc_tblrun ENDP

;============================================================== carry-less folding
; rax = state, rdx = p, r8 = n (>= 256), r9 = param
; -> rax = state, rdx/r8 advanced (r8 < 16 on return); r9 preserved
FOLD1 MACRO acc, off
    movdqa xmm10, acc
    pclmulqdq acc, xmm4, 00h
    pclmulqdq xmm10, xmm4, 11h
    pxor   acc, xmm10
    movdqu xmm11, XMMWORD PTR [rdx+off]
    pshufb xmm11, xmm5
    pxor   acc, xmm11
ENDM
FOLDR MACRO src, dst, k
    movdqa xmm4, XMMWORD PTR [r10+CRC_KOFF+16*k]
    movdqa xmm10, src
    pclmulqdq src, xmm4, 00h
    pclmulqdq xmm10, xmm4, 11h
    pxor   dst, src
    pxor   dst, xmm10
ENDM
ZFOLD MACRO acc, t1, t2, off
    vpclmulqdq t1, acc, zmm22, 00h
    vpclmulqdq acc, acc, zmm22, 11h
    vmovdqu64  t2, ZMMWORD PTR [rdx+off]
    vpshufb    t2, t2, zmm20
    vpternlogq acc, t1, t2, 96h
ENDM
ZFOLDR MACRO src, k
    vbroadcasti32x4 zmm22, XMMWORD PTR [r10+CRC_KOFF+16*k]
    vpclmulqdq zmm23, src, zmm22, 00h
    vpclmulqdq zmm24, src, zmm22, 11h
    vpternlogq zmm19, zmm23, zmm24, 96h
ENDM

crc_fold PROC FRAME
    sub  rsp, 88h
    .allocstack 88h
    movaps [rsp+20h], xmm6
    .savexmm128 xmm6, 20h
    movaps [rsp+30h], xmm7
    .savexmm128 xmm7, 30h
    movaps [rsp+40h], xmm8
    .savexmm128 xmm8, 40h
    movaps [rsp+50h], xmm9
    .savexmm128 xmm9, 50h
    movaps [rsp+60h], xmm10
    .savexmm128 xmm10, 60h
    movaps [rsp+70h], xmm11
    .savexmm128 xmm11, 70h
    .endprolog
    mov  r10, [r9].CRCP.ctbl
    lea  r11, crc_shuf_id
    cmp  [r9].CRCP.crefl, 0
    jne  @F
    lea  r11, crc_shuf_rev
@@:
IFNDEF CRC_NO_AVX512
    mov  ecx, g_cpu
    and  ecx, HF_AVX512 OR HF_VPCLMUL
    cmp  ecx, HF_AVX512 OR HF_VPCLMUL
    jne  sse
    cmp  r8, 512
    jae  avx512
ENDIF
sse:
    movdqa xmm5, XMMWORD PTR [r11]
    movdqu xmm0, XMMWORD PTR [rdx]
    movdqu xmm1, XMMWORD PTR [rdx+16]
    movdqu xmm2, XMMWORD PTR [rdx+32]
    movdqu xmm3, XMMWORD PTR [rdx+48]
    movdqu xmm6, XMMWORD PTR [rdx+64]
    movdqu xmm7, XMMWORD PTR [rdx+80]
    movdqu xmm8, XMMWORD PTR [rdx+96]
    movdqu xmm9, XMMWORD PTR [rdx+112]
    pshufb xmm0, xmm5
    pshufb xmm1, xmm5
    pshufb xmm2, xmm5
    pshufb xmm3, xmm5
    pshufb xmm6, xmm5
    pshufb xmm7, xmm5
    pshufb xmm8, xmm5
    pshufb xmm9, xmm5
    movq   xmm10, rax
    cmp    [r9].CRCP.crefl, 0
    jne    @F
    pslldq xmm10, 8
@@: pxor   xmm0, xmm10
    add  rdx, 128
    sub  r8, 128
    movdqa xmm4, XMMWORD PTR [r10+CRC_KOFF+16*8]
    cmp  r8, 128
    jb   sred
sl: FOLD1 xmm0, 0
    FOLD1 xmm1, 16
    FOLD1 xmm2, 32
    FOLD1 xmm3, 48
    FOLD1 xmm6, 64
    FOLD1 xmm7, 80
    FOLD1 xmm8, 96
    FOLD1 xmm9, 112
    add  rdx, 128
    sub  r8, 128
    cmp  r8, 128
    jae  sl
sred:
    FOLDR xmm0, xmm9, 7
    FOLDR xmm1, xmm9, 6
    FOLDR xmm2, xmm9, 5
    FOLDR xmm3, xmm9, 4
    FOLDR xmm6, xmm9, 3
    FOLDR xmm7, xmm9, 2
    FOLDR xmm8, xmm9, 1
    movdqa xmm0, xmm9
tail1:
    movdqa xmm4, XMMWORD PTR [r10+CRC_KOFF+16*1]
    cmp  r8, 16
    jb   fin
t1: FOLD1 xmm0, 0
    add  rdx, 16
    sub  r8, 16
    cmp  r8, 16
    jae  t1
fin:
    pshufb xmm0, xmm5
    movdqu [rsp], xmm0
    mov  [rsp+10h], rdx
    mov  [rsp+18h], r8
    xor  eax, eax
    mov  rdx, rsp
    mov  r8d, 16
    call crc_tblrun
    mov  rdx, [rsp+10h]
    mov  r8, [rsp+18h]
    movaps xmm6, [rsp+20h]
    movaps xmm7, [rsp+30h]
    movaps xmm8, [rsp+40h]
    movaps xmm9, [rsp+50h]
    movaps xmm10, [rsp+60h]
    movaps xmm11, [rsp+70h]
    add  rsp, 88h
    ret
avx512:
    vbroadcasti32x4 zmm20, XMMWORD PTR [r11]
    vmovdqu64 zmm16, ZMMWORD PTR [rdx]
    vmovdqu64 zmm17, ZMMWORD PTR [rdx+64]
    vmovdqu64 zmm18, ZMMWORD PTR [rdx+128]
    vmovdqu64 zmm19, ZMMWORD PTR [rdx+192]
    vpshufb   zmm16, zmm16, zmm20
    vpshufb   zmm17, zmm17, zmm20
    vpshufb   zmm18, zmm18, zmm20
    vpshufb   zmm19, zmm19, zmm20
    vmovq     xmm21, rax
    cmp       [r9].CRCP.crefl, 0
    jne       @F
    vpslldq   xmm21, xmm21, 8
@@: vpxorq    zmm16, zmm16, zmm21
    add  rdx, 256
    sub  r8, 256
    vbroadcasti32x4 zmm22, XMMWORD PTR [r10+CRC_KOFF+16*16]
    cmp  r8, 256
    jb   zred
zl: ZFOLD zmm16, zmm23, zmm24, 0
    ZFOLD zmm17, zmm25, zmm26, 64
    ZFOLD zmm18, zmm27, zmm28, 128
    ZFOLD zmm19, zmm29, zmm30, 192
    add  rdx, 256
    sub  r8, 256
    cmp  r8, 256
    jae  zl
zred:
    ZFOLDR zmm16, 12
    ZFOLDR zmm17, 8
    ZFOLDR zmm18, 4
    vmovdqu64 xmm22, XMMWORD PTR [r10+CRC_KOFF+16*3]
    vinserti32x4 zmm22, zmm22, XMMWORD PTR [r10+CRC_KOFF+16*2], 1
    vinserti32x4 zmm22, zmm22, XMMWORD PTR [r10+CRC_KOFF+16*1], 2
    vpclmulqdq zmm23, zmm19, zmm22, 00h
    vpclmulqdq zmm24, zmm19, zmm22, 11h
    vpxorq     zmm23, zmm23, zmm24
    vextracti32x4 xmm24, zmm23, 1
    vextracti32x4 xmm25, zmm23, 2
    vextracti32x4 xmm26, zmm19, 3
    vpternlogq xmm23, xmm24, xmm25, 96h
    vpxorq     xmm23, xmm23, xmm26
    vmovdqa64  xmm0, xmm23
    vzeroupper
    movdqa xmm5, XMMWORD PTR [r11]
    jmp  tail1
crc_fold ENDP

; generic update: rcx = ctx, rdx = p, r8 = n
crc_gupd PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rax, [rbx]
    mov  r9, [rbx+8]
    cmp  r8, 256
    jb   @F
    test g_cpu, HF_PCLMUL
    jz   @F
    call crc_fold
@@: call crc_tblrun
    mov  [rbx], rax
    add  rsp, 32
    pop  rbx
    ret
crc_gupd ENDP

; CRC-32C: hardware crc32 (SSE4.2), 3-way interleaved + PCLMUL combine
crc_c32c_upd PROC
    test g_cpu, HF_SSE42
    jz   crc_gupd
    cmp  r8, 1024                      ; AVX-512 VPCLMUL folding beats crc32 (~45 vs ~17 GB/s on Zen 5)
    jb   @F
    mov  eax, g_cpu
    and  eax, HF_AVX512 OR HF_VPCLMUL
    cmp  eax, HF_AVX512 OR HF_VPCLMUL
    je   crc_gupd
@@:
    mov  r9, rcx
    mov  eax, [r9]
    cmp  r8, 3072
    jb   single
    test g_cpu, HF_PCLMUL
    jz   single
    mov  r11, [r9+8]
    mov  r11, [r11].CRCP.ctbl
    movq xmm4, QWORD PTR [r11+CRC_KOFF]       ; x^(8*1024-33)
    movq xmm5, QWORD PTR [r11+CRC_KOFF+8]     ; x^(8*2048-33)
blk:xor  ecx, ecx
    xor  r10d, r10d
    mov  r11d, 128
il: crc32 rax, QWORD PTR [rdx]
    crc32 rcx, QWORD PTR [rdx+1024]
    crc32 r10, QWORD PTR [rdx+2048]
    add  rdx, 8
    dec  r11d
    jnz  il
    add  rdx, 2048
    sub  r8, 3072
    movq xmm0, rax
    pclmulqdq xmm0, xmm5, 0
    movq xmm1, rcx
    pclmulqdq xmm1, xmm4, 0
    pxor xmm0, xmm1
    movq rcx, xmm0
    xor  eax, eax
    crc32 rax, rcx
    xor  eax, r10d
    cmp  r8, 3072
    jae  blk
single:
    cmp  r8, 8
    jb   tail
q:  crc32 rax, QWORD PTR [rdx]
    add  rdx, 8
    sub  r8, 8
    cmp  r8, 8
    jae  q
tail:
    test r8, r8
    jz   fin
b:  crc32 eax, BYTE PTR [rdx]
    inc  rdx
    dec  r8
    jnz  b
fin:
    mov  [r9], rax
    ret
crc_c32c_upd ENDP

;============================================================== Adler-32
crc_adl_init PROC
    mov  DWORD PTR [rcx], 1
    ret
crc_adl_init ENDP

crc_adl_fin PROC
    mov  eax, [rcx]
    bswap eax
    mov  [rdx], eax
    ret
crc_adl_fin ENDP

ADLMOD MACRO reg
    mov  rax, reg
    xor  edx, edx
    div  rcx
    mov  reg, rdx
ENDM

crc_adl_upd PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub  rsp, 28h
    .allocstack 28h
    movaps [rsp], xmm6
    .savexmm128 xmm6, 0
    movaps [rsp+10h], xmm7
    .savexmm128 xmm7, 10h
    .endprolog
    mov  r11, rcx
    mov  r9d, [r11]
    mov  r10d, r9d
    and  r9d, 0FFFFh            ; a
    shr  r10d, 16               ; b
    mov  rsi, rdx
    test g_cpu, HF_AVX512
    jnz  z512
    test g_cpu, HF_AVX2
    jnz  y256
    jmp  scalar

z512:
    cmp  r8, 64
    jb   zdone
    vmovdqu64 zmm20, ZMMWORD PTR crc_adw
    vbroadcasti32x4 zmm21, XMMWORD PTR crc_one16
zblk:
    cmp  r8, 64
    jb   zdone
    mov  rdi, r8
    and  rdi, -64
    mov  eax, 32768
    cmp  rdi, rax
    cmova rdi, rax
    sub  r8, rdi
    shr  rdi, 6                 ; vector count
    mov  ecx, edi
    vpxord zmm16, zmm16, zmm16
    vpxord zmm17, zmm17, zmm17  ; vs1 (qword)
    vpxord zmm18, zmm18, zmm18  ; vs3 (qword)
    vpxord zmm19, zmm19, zmm19  ; vs2 (dword)
zl: vmovdqu64 zmm22, ZMMWORD PTR [rsi]
    vpaddq   zmm18, zmm18, zmm17
    vpsadbw  zmm23, zmm22, zmm16
    vpaddq   zmm17, zmm17, zmm23
    vpmaddubsw zmm22, zmm22, zmm20
    vpmaddwd zmm22, zmm22, zmm21
    vpaddd   zmm19, zmm19, zmm22
    add  rsi, 64
    dec  ecx
    jnz  zl
    ; horizontal sums
    vextracti64x4 ymm22, zmm17, 1
    vpaddq   ymm22, ymm22, ymm17
    vextracti32x4 xmm23, ymm22, 1
    vpaddq   xmm22, xmm22, xmm23
    vpshufd  xmm23, xmm22, 0EEh
    vpaddq   xmm22, xmm22, xmm23
    vmovq    rax, xmm22          ; s1 sum
    vextracti64x4 ymm22, zmm18, 1
    vpaddq   ymm22, ymm22, ymm18
    vextracti32x4 xmm23, ymm22, 1
    vpaddq   xmm22, xmm22, xmm23
    vpshufd  xmm23, xmm22, 0EEh
    vpaddq   xmm22, xmm22, xmm23
    vmovq    rcx, xmm22          ; s3 sum
    vextracti64x4 ymm22, zmm19, 1
    vpaddd   ymm22, ymm22, ymm19
    vextracti32x4 xmm23, ymm22, 1
    vpaddd   xmm22, xmm22, xmm23
    vpshufd  xmm23, xmm22, 0EEh
    vpaddd   xmm22, xmm22, xmm23
    vpshufd  xmm23, xmm22, 055h
    vpaddd   xmm22, xmm22, xmm23
    vmovd    edx, xmm22          ; s2 sum
    ; b += cnt*64*a + 64*s3 + s2 ; a += s1
    shl  rcx, 6
    add  rcx, rdx
    shl  rdi, 6
    imul rdi, r9
    add  rcx, rdi
    add  r10, rcx
    add  r9, rax
    mov  ecx, 65521
    ADLMOD r9
    ADLMOD r10
    jmp  zblk
zdone:
    vzeroupper
    jmp  scalar

y256:
    cmp  r8, 32
    jb   ydone
    vmovdqu  ymm4, YMMWORD PTR crc_adw+32
    vmovdqu  ymm5, YMMWORD PTR crc_one16
yblk:
    cmp  r8, 32
    jb   ydone
    mov  rdi, r8
    and  rdi, -32
    mov  eax, 32768
    cmp  rdi, rax
    cmova rdi, rax
    sub  r8, rdi
    shr  rdi, 5
    mov  ecx, edi
    vpxor ymm0, ymm0, ymm0
    vpxor ymm1, ymm1, ymm1
    vpxor ymm2, ymm2, ymm2
    vpxor ymm3, ymm3, ymm3
yl: vmovdqu  ymm6, YMMWORD PTR [rsi]
    vpaddq   ymm2, ymm2, ymm1
    vpsadbw  ymm7, ymm6, ymm0
    vpaddq   ymm1, ymm1, ymm7
    vpmaddubsw ymm6, ymm6, ymm4
    vpmaddwd ymm6, ymm6, ymm5
    vpaddd   ymm3, ymm3, ymm6
    add  rsi, 32
    dec  ecx
    jnz  yl
    vextracti128 xmm6, ymm1, 1
    vpaddq   xmm6, xmm6, xmm1
    vpshufd  xmm7, xmm6, 0EEh
    vpaddq   xmm6, xmm6, xmm7
    vmovq    rax, xmm6
    vextracti128 xmm6, ymm2, 1
    vpaddq   xmm6, xmm6, xmm2
    vpshufd  xmm7, xmm6, 0EEh
    vpaddq   xmm6, xmm6, xmm7
    vmovq    rcx, xmm6
    vextracti128 xmm6, ymm3, 1
    vpaddd   xmm6, xmm6, xmm3
    vpshufd  xmm7, xmm6, 0EEh
    vpaddd   xmm6, xmm6, xmm7
    vpshufd  xmm7, xmm6, 055h
    vpaddd   xmm6, xmm6, xmm7
    vmovd    edx, xmm6
    shl  rcx, 5
    add  rcx, rdx
    shl  rdi, 5
    imul rdi, r9
    add  rcx, rdi
    add  r10, rcx
    add  r9, rax
    mov  ecx, 65521
    ADLMOD r9
    ADLMOD r10
    jmp  yblk
ydone:
    vzeroupper

scalar:
    test r8, r8
    jz   fin
    mov  rdi, 5552
    cmp  r8, rdi
    cmovb rdi, r8
    sub  r8, rdi
inner:
    movzx eax, BYTE PTR [rsi]
    inc  rsi
    add  r9, rax
    add  r10, r9
    dec  rdi
    jnz  inner
    mov  ecx, 65521
    ADLMOD r9
    ADLMOD r10
    jmp  scalar
fin:
    shl  r10d, 16
    or   r10d, r9d
    mov  [r11], r10d
    movaps xmm6, [rsp]
    movaps xmm7, [rsp+10h]
    add  rsp, 28h
    pop  rdi
    pop  rsi
    ret
crc_adl_upd ENDP

;============================================================== Fletcher
; ctx: [0] sum1, [8] sum2, [16] pending word, [24] pending byte count
crc_zero32 PROC
    xor  eax, eax
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rax
    mov  [rcx+24], rax
    ret
crc_zero32 ENDP

; rcx ctx, rdx p, r8 n, r9 = word bytes (1/2/4), r10 = modulus
FLBODY MACRO ldi, ws
    LOCAL lp
lp: ldi
    add  r12, rax
    add  r13, r12
    add  rsi, ws
    dec  ecx
    jnz  lp
ENDM

crc_fl_upd PROC FRAME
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
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  r14, r9
    mov  r15, r10
    mov  r12, [rbx]
    mov  r13, [rbx+8]
    mov  r11d, [rbx+24]
    test r11d, r11d
    jz   bulk
pl: test rdi, rdi
    jz   done
    movzx eax, BYTE PTR [rsi]
    mov  ecx, r11d
    shl  ecx, 3
    shl  rax, cl
    or   [rbx+16], rax
    inc  rsi
    dec  rdi
    inc  r11d
    cmp  r11, r14
    jb   pl
    add  r12, [rbx+16]
    add  r13, r12
    mov  QWORD PTR [rbx+16], 0
    xor  r11d, r11d
bulk:
    mov  rax, rdi
    xor  edx, edx
    div  r14                    ; rax = words available
    test rax, rax
    jz   tailb
    mov  ecx, 4096
    cmp  rax, rcx
    cmovb rcx, rax
    mov  rax, rcx
    mul  r14
    sub  rdi, rax
    cmp  r14, 2
    je   w2
    ja   w4
    FLBODY <movzx eax, BYTE PTR [rsi]>, 1
    jmp  red
w2: FLBODY <movzx eax, WORD PTR [rsi]>, 2
    jmp  red
w4: FLBODY <mov eax, DWORD PTR [rsi]>, 4
red:mov  rax, r12
    xor  edx, edx
    div  r15
    mov  r12, rdx
    mov  rax, r13
    xor  edx, edx
    div  r15
    mov  r13, rdx
    jmp  bulk
tailb:
    test rdi, rdi
    jz   done
    mov  QWORD PTR [rbx+16], 0
tl: movzx eax, BYTE PTR [rsi]
    mov  ecx, r11d
    shl  ecx, 3
    shl  rax, cl
    or   [rbx+16], rax
    inc  rsi
    inc  r11d
    dec  rdi
    jnz  tl
done:
    mov  rax, r12
    xor  edx, edx
    div  r15
    mov  [rbx], rdx
    mov  rax, r13
    xor  edx, edx
    div  r15
    mov  [rbx+8], rdx
    mov  [rbx+24], r11d
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
crc_fl_upd ENDP

; rcx ctx, rdx out, r9 = word bytes, r10 = modulus
crc_fl_fin PROC
    mov  r11, rdx
    mov  r8, [rcx]
    mov  rdx, [rcx+8]
    cmp  DWORD PTR [rcx+24], 0
    je   @F
    add  r8, [rcx+16]
    add  rdx, r8
@@: mov  rcx, rdx
    mov  rax, r8
    xor  edx, edx
    div  r10
    mov  r8, rdx
    mov  rax, rcx
    xor  edx, edx
    div  r10
    mov  rax, rdx               ; sum2
    mov  ecx, r9d
    shl  ecx, 3
    shl  rax, cl
    or   rax, r8
    mov  ecx, r9d
    add  ecx, ecx
    mov  rdx, r11
    jmp  crc_wbe
crc_fl_fin ENDP

crc_f16_upd PROC
    mov  r9d, 1
    mov  r10d, 255
    jmp  crc_fl_upd
crc_f16_upd ENDP
crc_f32_upd PROC
    mov  r9d, 2
    mov  r10d, 65535
    jmp  crc_fl_upd
crc_f32_upd ENDP
crc_f64_upd PROC
    mov  r9d, 4
    mov  r10d, 0FFFFFFFFh
    jmp  crc_fl_upd
crc_f64_upd ENDP
crc_f16_fin PROC
    mov  r9d, 1
    mov  r10d, 255
    jmp  crc_fl_fin
crc_f16_fin ENDP
crc_f32_fin PROC
    mov  r9d, 2
    mov  r10d, 65535
    jmp  crc_fl_fin
crc_f32_fin ENDP
crc_f64_fin PROC
    mov  r9d, 4
    mov  r10d, 0FFFFFFFFh
    jmp  crc_fl_fin
crc_f64_fin ENDP

;============================================================== BSD (sum -r)
crc_bsd_upd PROC
    movzx eax, WORD PTR [rcx]
    test r8, r8
    jz   fin
@@: ror  ax, 1
    movzx r9d, BYTE PTR [rdx]
    add  ax, r9w
    inc  rdx
    dec  r8
    jnz  @B
fin:mov  [rcx], ax
    ret
crc_bsd_upd ENDP
crc_bsd_fin PROC
    movzx eax, WORD PTR [rcx]
    mov  ecx, 2
    jmp  crc_wbe
crc_bsd_fin ENDP

;============================================================== byte sum (Sum8/16/32, SysV, LRC)
crc_sum_upd PROC
    mov  rax, [rcx]
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    cmp  r8, 32
    jb   s16
l32:movdqu xmm3, XMMWORD PTR [rdx]
    movdqu xmm4, XMMWORD PTR [rdx+16]
    psadbw xmm3, xmm0
    psadbw xmm4, xmm0
    paddq  xmm1, xmm3
    paddq  xmm2, xmm4
    add  rdx, 32
    sub  r8, 32
    cmp  r8, 32
    jae  l32
s16:paddq  xmm1, xmm2
    pshufd xmm2, xmm1, 0EEh
    paddq  xmm1, xmm2
    movq   r9, xmm1
    add    rax, r9
    test r8, r8
    jz   fin
@@: movzx r9d, BYTE PTR [rdx]
    add  rax, r9
    inc  rdx
    dec  r8
    jnz  @B
fin:mov  [rcx], rax
    ret
crc_sum_upd ENDP

crc_sum8_fin PROC
    mov  rax, [rcx]
    mov  ecx, 1
    jmp  crc_wbe
crc_sum8_fin ENDP
crc_sum16_fin PROC
    mov  rax, [rcx]
    mov  ecx, 2
    jmp  crc_wbe
crc_sum16_fin ENDP
crc_sum32_fin PROC
    mov  rax, [rcx]
    mov  ecx, 4
    jmp  crc_wbe
crc_sum32_fin ENDP
crc_lrc_fin PROC
    mov  rax, [rcx]
    neg  rax
    mov  ecx, 1
    jmp  crc_wbe
crc_lrc_fin ENDP
crc_sysv_fin PROC
    mov  eax, [rcx]             ; s mod 2^32
    mov  r8d, eax
    shr  r8d, 16
    movzx eax, ax
    add  eax, r8d               ; r
    mov  r8d, eax
    shr  r8d, 16
    movzx eax, ax
    add  eax, r8d
    mov  ecx, 2
    jmp  crc_wbe
crc_sysv_fin ENDP

;============================================================== XOR8 / XOR16
; ctx: [0] 64-bit xor accumulator (byte at stream offset o goes to bits 8*(o mod 8)), [8] offset
crc_xor_upd PROC
    mov  r11, rcx
    mov  r9, [r11]
    mov  r10, [r11+8]
hd: test r8, r8
    jz   fin
    test r10d, 7
    jz   bulk
    movzx eax, BYTE PTR [rdx]
    mov  ecx, r10d
    and  ecx, 7
    shl  ecx, 3
    shl  rax, cl
    xor  r9, rax
    inc  rdx
    inc  r10
    dec  r8
    jmp  hd
bulk:
    add  r10, r8                ; offset after everything; low 3 bits stay valid for tail
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    cmp  r8, 32
    jb   b8f
b32:movdqu xmm2, XMMWORD PTR [rdx]
    movdqu xmm3, XMMWORD PTR [rdx+16]
    pxor xmm0, xmm2
    pxor xmm1, xmm3
    add  rdx, 32
    sub  r8, 32
    cmp  r8, 32
    jae  b32
b8f:pxor xmm0, xmm1
    pshufd xmm1, xmm0, 0EEh
    pxor xmm0, xmm1
    movq rax, xmm0
    xor  r9, rax
b8: cmp  r8, 8
    jb   tl
    xor  r9, [rdx]
    add  rdx, 8
    sub  r8, 8
    jmp  b8
tl: xor  ecx, ecx
tll:test r8, r8
    jz   fin
    movzx eax, BYTE PTR [rdx]
    shl  rax, cl
    xor  r9, rax
    add  ecx, 8
    inc  rdx
    dec  r8
    jmp  tll
fin:mov  [r11], r9
    mov  [r11+8], r10
    ret
crc_xor_upd ENDP

crc_xor8_fin PROC
    mov  rax, [rcx]
    mov  r8, rax
    shr  r8, 32
    xor  eax, r8d
    mov  r8d, eax
    shr  r8d, 16
    xor  eax, r8d
    xor  al, ah
    mov  ecx, 1
    jmp  crc_wbe
crc_xor8_fin ENDP
crc_xor16_fin PROC
    mov  rax, [rcx]
    mov  r8, rax
    shr  r8, 32
    xor  eax, r8d
    mov  r8d, eax
    shr  r8d, 16
    xor  eax, r8d
    movzx eax, ax
    mov  ecx, 2
    jmp  crc_wbe
crc_xor16_fin ENDP

;============================================================== Internet checksum (RFC 1071)
; ctx: [0] end-around-carry sum of little-endian qwords (even-aligned), [8] plain sum of
; big-endian word contributions of single bytes, [16] stream offset
crc_inet_upd PROC
    mov  r11, rcx
    mov  r9, [r11]
    mov  r10, [r11+8]
    mov  rcx, [r11+16]
    test r8, r8
    jz   fin
    test ecx, 1
    jz   @F
    movzx eax, BYTE PTR [rdx]   ; odd offset: low byte of the BE word
    add  r10, rax
    inc  rdx
    inc  rcx
    dec  r8
@@: add  rcx, r8
    cmp  r8, 8
    jb   tl
q:  add  r9, [rdx]
    adc  r9, 0
    add  rdx, 8
    sub  r8, 8
    cmp  r8, 8
    jae  q
tl: xor  eax, eax               ; even position flag
tll:test r8, r8
    jz   fin
    movzx eax, BYTE PTR [rdx]
    shl  eax, 8
    add  r10, rax
    inc  rdx
    dec  r8
    jz   fin
    movzx eax, BYTE PTR [rdx]
    add  r10, rax
    inc  rdx
    dec  r8
    jmp  tll
fin:mov  [r11], r9
    mov  [r11+8], r10
    mov  [r11+16], rcx
    ret
crc_inet_upd ENDP

crc_inet_fin PROC
    mov  rax, [rcx]
    mov  r8, rax
    shr  r8, 32
    mov  eax, eax
    add  rax, r8
@@: mov  r8, rax
    shr  r8, 16
    jz   @F
    movzx eax, ax
    add  rax, r8
    jmp  @B
@@: rol  ax, 8                  ; little-endian word sum -> big-endian
    movzx eax, ax
    add  rax, [rcx+8]
@@: mov  r8, rax
    shr  r8, 16
    jz   @F
    movzx eax, ax
    add  rax, r8
    jmp  @B
@@: not  eax
    movzx eax, ax
    mov  ecx, 2
    jmp  crc_wbe
crc_inet_fin ENDP
END
