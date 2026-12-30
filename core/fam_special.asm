; HASHGEN-MASM family: special / content-oriented hashes
;
; Primitive hashes (MD4, MD5, SHA-1, SHA-256, RIPEMD-160, Tiger) are NOT re-implemented here:
; they are looked up by exact name in ALGO_TABLE on first init (special_lookup) and called
; through their ainit/aupd/afin with 256-byte sub-contexts inside our own ctx. If a primitive
; is missing from the build, its calls become no-ops and the digest is zeros.
;
; Row notes / fixed conventions
;   ED2K      MD4 over 9,728,000-byte chunks; if the file has more than one chunk, MD4 of the
;             concatenated chunk digests. Modern (eMule >= 0.50a, "new") convention: a file whose
;             size is an exact multiple of the chunk size does NOT get an extra empty chunk, so a
;             file of exactly 9,728,000 bytes hashes to plain MD4. Empty file = MD4("").
;   TTH       THEX Tiger tree: leaves Tiger(0x00 || 1024 bytes), nodes Tiger(0x01 || L || R), an odd
;             last node is promoted unchanged. Empty input = Tiger(0x00). Raw 24 bytes (hex); the
;             usual display is base32. Streaming with a binary-counter stack.
;   Git blob  SHA-x("blob " + decimal length + NUL + content); content buffered in HFBUF.
;   Dropbox   SHA-256 of the concatenated SHA-256 digests of 4 MiB blocks (empty = SHA-256("")).
;   AWS S3    8 MiB parts (aws cli default). <= 1 part: plain MD5 hex; otherwise
;             hex(MD5(concat part MD5s)) + "-" + part count. ASCII text (AF_TEXT).
;   BTv2 root BEP 52 pieces root: SHA-256 over 16 KiB blocks (last block hashed as-is), leaf layer
;             padded to a power of two with all-zero 32-byte hashes, merkle root. A file of one
;             block gives SHA-256(block). BEP 52 defines no root for empty files: we output zeros.
;   QuickXorHash  Microsoft OneDrive QuickXorHash, raw 20 bytes as hex (OneDrive shows base64).
;   SHA-256d  SHA-256(SHA-256(x));  Hash160 = RIPEMD-160(SHA-256(x)).
;   TLSH      TLSH 4.x default: 128 buckets, 1-byte checksum, window 5, "T1" + 70 uppercase hex,
;             text. "TNULL" when length < 50 or the digest is invalid (q3 == 0 or <= 64 nonzero
;             buckets), as the tlsh tool prints. Lengths above 4224281216 clamp the L value.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC special_table, special_count, special_vecs, special_nvec

P_MD4    EQU 0
P_MD5    EQU 1
P_SHA1   EQU 2
P_SHA256 EQU 3
P_RMD    EQU 4
P_TIGER  EQU 5
NPRIM    EQU 6

.data
ALIGN 8
sp_alg   QWORD NPRIM DUP(0)      ; lazily resolved ALGO* of the primitives
sp_ready DWORD 0

.const
pn_md4  BYTE "MD4",0
pn_md5  BYTE "MD5",0
pn_sha1 BYTE "SHA-1",0
pn_s256 BYTE "SHA-256",0
pn_rmd  BYTE "RIPEMD-160",0
pn_tig  BYTE "Tiger",0
ALIGN 8
sp_names QWORD OFFSET pn_md4, OFFSET pn_md5, OFFSET pn_sha1, OFFSET pn_s256, OFFSET pn_rmd, OFFSET pn_tig
sp_zero  BYTE 32 DUP(0)
sp_b64   BYTE "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
sp_hexu  BYTE "0123456789ABCDEF"
sp_blob  BYTE "blob "

; TLSH Pearson table
tl_vt BYTE 1,87,49,12,176,178,102,166,121,193,6,84,249,230,44,163,14,197,213,181,161,85,218,80,64,239,24,226,236,142,38,200
      BYTE 110,177,104,103,141,253,255,50,77,101,81,18,45,96,31,222,25,107,190,70,86,237,240,34,72,242,20,214,244,227,149,235
      BYTE 97,234,57,22,60,250,82,175,208,5,127,199,111,62,135,248,174,169,211,58,66,154,106,195,245,171,17,187,182,179,0,243
      BYTE 132,56,148,75,128,133,158,100,130,126,91,13,153,246,216,219,119,68,223,78,83,88,201,99,122,11,92,32,136,114,52,10
      BYTE 138,30,48,183,156,35,61,26,143,74,251,94,129,162,63,152,170,7,115,167,241,206,3,150,55,59,151,220,90,53,23,131
      BYTE 125,173,15,238,79,95,89,16,105,137,225,224,217,160,37,123,118,73,2,157,46,116,9,145,134,228,207,212,202,215,69,229
      BYTE 27,188,67,124,168,252,42,4,29,108,21,247,19,205,39,203,233,40,186,147,198,192,155,33,164,191,98,204,165,180,117,76
      BYTE 140,36,210,172,41,54,159,8,185,232,113,196,231,47,146,120,51,65,28,144,254,221,93,189,194,139,112,43,71,109,184,209
ALIGN 4
tl_top DWORD 1,2,3,5,7,11,17,25,38,57,86,129,194,291,437,656,854,1110,1443,1876,2439,3171,3475,3823,4205,4626,5088,5597,6157,6772
       DWORD 7450,8195,9014,9916,10907,11998,13198,14518,15970,17567,19323,21256,23382,25720,28292,31121,34233,37656,41422,45564
       DWORD 50121,55133,60646,66711,73382,80721,88793,97672,107439,118183,130002,143002,157302,173032,190335,209369,230306,253337
       DWORD 278670,306538,337191,370911,408002,448802,493682,543050,597356,657091,722800,795081,874589,962048,1058252,1164078
       DWORD 1280486,1408534,1549388,1704327,1874759,2062236,2268459,2495305,2744836,3019320,3321252,3653374,4018711,4420582
       DWORD 4862641,5348905,5883796,6472176,7119394,7831333,8614467,9475909,10423501,11465851,12612437,13873681,15261050
       DWORD 16787154,18465870,20312458,22343706,24578077,27035886,29739474,32713425,35984770,39583245,43541573,47895730
       DWORD 52685306,57953837,63749221,70124148,77136564,84850228,93335252,102668779,112935659,124229227,136652151,150317384
       DWORD 165349128,181884040,200072456,220079703,242087671,266296456,292926096,322218735,354440623,389884688,428873168
       DWORD 471760495,518936559,570830240,627913311,690704607,759775136,835752671,919327967,1011260767,1112386880,1223623232
       DWORD 1345985727,1480584256,1628642751,1791507135,1970657856,2167723648,2384496256,2622945920,2885240448,3173764736
       DWORD 3491141248,3840255616,4224281216

.code

; ===================================================================== registry helpers
special_lookup PROC FRAME
    SAVE_ALL 40
    cmp  sp_ready, 0
    jne  done
    xor  r12d, r12d
nloop:
    lea  rax, sp_names
    mov  r13, [rax+r12*8]
    lea  rbx, ALGO_TABLE
    mov  r14d, ALGO_COUNT
rloop:
    test r14d, r14d
    jz   nfound
    mov  rsi, [rbx].ALGO.aname
    mov  rdi, r13
cmpl:
    mov  al, [rsi]
    cmp  al, [rdi]
    jne  nxt
    test al, al
    jz   found
    inc  rsi
    inc  rdi
    jmp  cmpl
nxt:
    add  rbx, SIZEOF ALGO
    dec  r14d
    jmp  rloop
found:
    cmp  [rbx].ALGO.actx, 256
    ja   nxt
    lea  rax, sp_alg
    mov  [rax+r12*8], rbx
nfound:
    inc  r12d
    cmp  r12d, NPRIM
    jb   nloop
    mov  sp_ready, 1
done:
    RESTORE_ALL 40
    ret
special_lookup ENDP

; pinit(ecx = prim, rdx = subctx)
special_pinit PROC
    lea  rax, sp_alg
    mov  rax, [rax+rcx*8]
    test rax, rax
    jz   nop1
    mov  rcx, rdx
    jmp  [rax].ALGO.ainit
nop1:
    ret
special_pinit ENDP

; pupd(ecx = prim, rdx = subctx, r8 = p, r9 = n)
special_pupd PROC
    lea  rax, sp_alg
    mov  rax, [rax+rcx*8]
    test rax, rax
    jz   nop2
    mov  rcx, rdx
    mov  rdx, r8
    mov  r8, r9
    jmp  [rax].ALGO.aupd
nop2:
    ret
special_pupd ENDP

; pfin(ecx = prim, rdx = subctx, r8 = out)   (missing primitive: 32 zero bytes)
special_pfin PROC
    lea  rax, sp_alg
    mov  rax, [rax+rcx*8]
    test rax, rax
    jz   zero
    mov  rcx, rdx
    mov  rdx, r8
    jmp  [rax].ALGO.afin
zero:
    xor  eax, eax
    mov  [r8], rax
    mov  [r8+8], rax
    mov  [r8+16], rax
    mov  [r8+24], rax
    ret
special_pfin ENDP

; copy(rcx = dst, rdx = src, r8 = n)
special_copy PROC
    test r8, r8
    jz   d
l:  mov  al, [rdx]
    mov  [rcx], al
    inc  rdx
    inc  rcx
    dec  r8
    jnz  l
d:  ret
special_copy ENDP

; utoa(rcx = value, rdx = dst) -> rax = digits written (no NUL)
special_utoa PROC
    mov  r9, rdx
    mov  r8d, 10
    mov  rax, rcx
    xor  r10d, r10d
cnt:inc  r10
    xor  edx, edx
    div  r8
    test rax, rax
    jnz  cnt
    mov  rax, rcx
    lea  r11, [r9+r10]
fil:dec  r11
    xor  edx, edx
    div  r8
    add  dl, '0'
    mov  [r11], dl
    test rax, rax
    jnz  fil
    mov  rax, r10
    ret
special_utoa ENDP

; zero(rcx = dst, edx = n)
special_zero PROC
    test edx, edx
    jz   d
l:  mov  BYTE PTR [rcx], 0
    inc  rcx
    dec  edx
    jnz  l
d:  ret
special_zero ENDP

; ===================================================================== chunked: ED2K / Dropbox / S3
CK_IN    EQU 0
CK_OUT   EQU 256
CK_POS   EQU 512
CK_N     EQU 520
CK_FIRST EQU 528
CK_SIZE  EQU 560
CK_ALG   EQU 568
CK_DL    EQU 572
CK_TMP   EQU 576
CK_MODE  EQU 608            ; 0 = single chunk returns its digest (ED2K, S3), 1 = always outer (Dropbox)
CK_CTX   EQU 640

special_ck_reset PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    xor  eax, eax
    mov  [rbx+CK_POS], rax
    mov  [rbx+CK_N], rax
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_IN]
    call special_pinit
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_OUT]
    call special_pinit
    add  rsp, 32
    pop  rbx
    ret
special_ck_reset ENDP

CKINIT MACRO nm, alg, sz, dl, mode
nm PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    call special_lookup
    mov  DWORD PTR [rbx+CK_ALG], alg
    mov  QWORD PTR [rbx+CK_SIZE], sz
    mov  DWORD PTR [rbx+CK_DL], dl
    mov  DWORD PTR [rbx+CK_MODE], mode
    mov  rcx, rbx
    add  rsp, 32
    pop  rbx
    jmp  special_ck_reset
nm ENDP
ENDM

CKINIT special_ed2k_init, P_MD4,    9728000, 16, 0
CKINIT special_dbx_init,  P_SHA256, 4194304, 32, 1
CKINIT special_s3_init,   P_MD5,    8388608, 16, 0

special_ck_close PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_IN]
    lea  r8,  [rbx+CK_TMP]
    call special_pfin
    cmp  QWORD PTR [rbx+CK_N], 0
    jne  @F
    lea  rcx, [rbx+CK_FIRST]
    lea  rdx, [rbx+CK_TMP]
    mov  r8d, 32
    call special_copy
@@: mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_OUT]
    lea  r8,  [rbx+CK_TMP]
    mov  r9d, [rbx+CK_DL]
    call special_pupd
    inc  QWORD PTR [rbx+CK_N]
    mov  QWORD PTR [rbx+CK_POS], 0
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_IN]
    call special_pinit
    add  rsp, 32
    pop  rbx
    ret
special_ck_close ENDP

special_ck_upd PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
lp: test rdi, rdi
    jz   done
    mov  r12, [rbx+CK_SIZE]
    sub  r12, [rbx+CK_POS]
    cmp  r12, rdi
    cmova r12, rdi
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_IN]
    mov  r8, rsi
    mov  r9, r12
    call special_pupd
    add  rsi, r12
    sub  rdi, r12
    add  r12, [rbx+CK_POS]
    mov  [rbx+CK_POS], r12
    cmp  r12, [rbx+CK_SIZE]
    jne  lp
    mov  rcx, rbx
    call special_ck_close
    jmp  lp
done:
    RESTORE_ALL 40
    ret
special_ck_upd ENDP

; rcx = ctx -> rax = pointer to the result digest
special_ck_core PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    cmp  QWORD PTR [rbx+CK_POS], 0
    jne  close
    cmp  QWORD PTR [rbx+CK_N], 0
    jne  noclose
    cmp  DWORD PTR [rbx+CK_MODE], 0
    jne  noclose
close:
    mov  rcx, rbx
    call special_ck_close
noclose:
    cmp  DWORD PTR [rbx+CK_MODE], 0
    jne  outer
    cmp  QWORD PTR [rbx+CK_N], 1
    jne  outer
    lea  rax, [rbx+CK_FIRST]
    jmp  fin
outer:
    mov  ecx, [rbx+CK_ALG]
    lea  rdx, [rbx+CK_OUT]
    lea  r8,  [rbx+CK_TMP]
    call special_pfin
    lea  rax, [rbx+CK_TMP]
fin:
    add  rsp, 32
    pop  rbx
    ret
special_ck_core ENDP

special_ck_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    call special_ck_core
    mov  rcx, rsi
    mov  rdx, rax
    mov  r8d, [rbx+CK_DL]
    call special_copy
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
special_ck_fin ENDP

special_s3_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, rsi
    mov  edx, 64
    call special_zero
    mov  rcx, rbx
    call special_ck_core
    mov  rcx, rax
    mov  edx, 16
    mov  r8, rsi
    call hf_tohex8
    mov  rcx, [rbx+CK_N]
    cmp  rcx, 1
    jbe  @F
    mov  BYTE PTR [rsi+32], '-'
    lea  rdx, [rsi+33]
    call special_utoa
@@: add  rsp, 40
    pop  rsi
    pop  rbx
    ret
special_s3_fin ENDP

; ===================================================================== merkle stack: TTH / BTv2
MK_H     EQU 0
MK_POS   EQU 256
MK_N     EQU 264
MK_ALG   EQU 272
MK_DL    EQU 276
MK_LEAF  EQU 280
MK_MODE  EQU 288            ; 0 = THEX (prefixes, promotion), 1 = BEP 52 (zero padding)
MK_TMP   EQU 304            ; prefix byte at +15, L at +16, R at +16+DL
MK_CUR   EQU 384
MK_Z     EQU 416
MK_STK   EQU 448            ; 64 levels x 32 bytes
MK_CTX   EQU 448 + 64*32

; pair(rcx = ctx, rdx = left, r8 = right, r9 = out)
special_mk_pair PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  r12, r8
    mov  r13, r9
    mov  r14d, [rbx+MK_DL]
    lea  rcx, [rbx+MK_TMP+16]
    mov  r8, r14
    call special_copy
    lea  rcx, [rbx+MK_TMP+16+r14]
    mov  rdx, r12
    mov  r8, r14
    call special_copy
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    call special_pinit
    lea  r8, [rbx+MK_TMP+16]
    lea  r9, [r14+r14]
    cmp  DWORD PTR [rbx+MK_MODE], 0
    jne  @F
    dec  r8
    inc  r9
@@: mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    call special_pupd
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    mov  r8, r13
    call special_pfin
    RESTORE_ALL 40
    ret
special_mk_pair ENDP

special_mk_start PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  QWORD PTR [rbx+MK_POS], 0
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    call special_pinit
    cmp  DWORD PTR [rbx+MK_MODE], 0
    jne  @F
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    lea  r8, sp_zero
    mov  r9d, 1
    call special_pupd
@@: add  rsp, 32
    pop  rbx
    ret
special_mk_start ENDP

special_mk_leaf PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    lea  r8, [rbx+MK_CUR]
    call special_pfin
    xor  r12d, r12d
    mov  r13, [rbx+MK_N]
lp: bt   r13, r12
    jnc  store
    mov  rcx, rbx
    mov  rdx, r12
    shl  rdx, 5
    lea  rdx, [rbx+MK_STK+rdx]
    lea  r8, [rbx+MK_CUR]
    mov  r9, r8
    call special_mk_pair
    inc  r12
    jmp  lp
store:
    shl  r12, 5
    lea  rcx, [rbx+MK_STK+r12]
    lea  rdx, [rbx+MK_CUR]
    mov  r8d, 32
    call special_copy
    inc  QWORD PTR [rbx+MK_N]
    RESTORE_ALL 40
    ret
special_mk_leaf ENDP

MKINIT MACRO nm, alg, dl, leaf, mode
nm PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    call special_lookup
    mov  DWORD PTR [rbx+MK_ALG], alg
    mov  DWORD PTR [rbx+MK_DL], dl
    mov  QWORD PTR [rbx+MK_LEAF], leaf
    mov  DWORD PTR [rbx+MK_MODE], mode
    mov  QWORD PTR [rbx+MK_N], 0
    mov  BYTE PTR [rbx+MK_TMP+15], 1
    mov  rcx, rbx
    add  rsp, 32
    pop  rbx
    jmp  special_mk_start
nm ENDP
ENDM

MKINIT special_tth_init, P_TIGER,  24, 1024,  0
MKINIT special_bt2_init, P_SHA256, 32, 16384, 1

special_mk_upd PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
lp: test rdi, rdi
    jz   done
    mov  r12, [rbx+MK_LEAF]
    sub  r12, [rbx+MK_POS]
    cmp  r12, rdi
    cmova r12, rdi
    mov  ecx, [rbx+MK_ALG]
    mov  rdx, rbx
    mov  r8, rsi
    mov  r9, r12
    call special_pupd
    add  rsi, r12
    sub  rdi, r12
    add  r12, [rbx+MK_POS]
    mov  [rbx+MK_POS], r12
    cmp  r12, [rbx+MK_LEAF]
    jne  lp
    mov  rcx, rbx
    call special_mk_leaf
    mov  rcx, rbx
    call special_mk_start
    jmp  lp
done:
    RESTORE_ALL 40
    ret
special_mk_upd ENDP

special_tth_fin PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  rsi, rdx
    cmp  QWORD PTR [rbx+MK_POS], 0
    jne  lf
    cmp  QWORD PTR [rbx+MK_N], 0
    jne  fold
lf: mov  rcx, rbx
    call special_mk_leaf
fold:
    xor  r12d, r12d                 ; have
    xor  r13d, r13d                 ; level
    mov  r14, [rbx+MK_N]
lp: bt   r14, r13
    jnc  nx
    mov  rdx, r13
    shl  rdx, 5
    lea  rdx, [rbx+MK_STK+rdx]
    test r12d, r12d
    jnz  pr
    lea  rcx, [rbx+MK_CUR]
    mov  r8d, 32
    call special_copy
    mov  r12d, 1
    jmp  nx
pr: mov  rcx, rbx
    lea  r8, [rbx+MK_CUR]
    mov  r9, r8
    call special_mk_pair
nx: inc  r13d
    cmp  r13d, 64
    jb   lp
    mov  rcx, rsi
    lea  rdx, [rbx+MK_CUR]
    mov  r8d, 24
    call special_copy
    RESTORE_ALL 40
    ret
special_tth_fin ENDP

special_bt2_fin PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  rsi, rdx
    cmp  QWORD PTR [rbx+MK_POS], 0
    jne  lf
    cmp  QWORD PTR [rbx+MK_N], 0
    jne  tree
    mov  rcx, rsi
    mov  edx, 32
    call special_zero
    jmp  done
lf: mov  rcx, rbx
    call special_mk_leaf
tree:
    mov  r14, [rbx+MK_N]
    xor  r15d, r15d                 ; L = ceil(log2 N)
@@: mov  eax, 1
    mov  ecx, r15d
    shl  rax, cl
    cmp  rax, r14
    jae  @F
    inc  r15d
    jmp  @B
@@: lea  rcx, [rbx+MK_Z]
    mov  edx, 32
    call special_zero
    xor  r12d, r12d                 ; have
    xor  r13d, r13d                 ; level
lp: cmp  r13d, r15d
    jae  endl
    mov  rdx, r13
    shl  rdx, 5
    lea  rdx, [rbx+MK_STK+rdx]
    bt   r14, r13
    jnc  clr
    mov  rcx, rbx
    lea  r9, [rbx+MK_CUR]
    mov  r8, r9
    test r12d, r12d
    jnz  @F
    lea  r8, [rbx+MK_Z]
@@: call special_mk_pair
    mov  r12d, 1
    jmp  zl
clr:test r12d, r12d
    jz   zl
    mov  rcx, rbx
    lea  rdx, [rbx+MK_CUR]
    lea  r8, [rbx+MK_Z]
    mov  r9, rdx
    call special_mk_pair
zl: mov  rcx, rbx
    lea  rdx, [rbx+MK_Z]
    mov  r8, rdx
    mov  r9, rdx
    call special_mk_pair
    inc  r13d
    jmp  lp
endl:
    test r12d, r12d
    jnz  @F
    mov  rdx, r15
    shl  rdx, 5
    lea  rdx, [rbx+MK_STK+rdx]
    lea  rcx, [rbx+MK_CUR]
    mov  r8d, 32
    call special_copy
@@: mov  rcx, rsi
    lea  rdx, [rbx+MK_CUR]
    mov  r8d, 32
    call special_copy
done:
    RESTORE_ALL 40
    ret
special_bt2_fin ENDP

; ===================================================================== Git blob
GB_BUF   EQU 256
GB_ALG   EQU 288
GB_HDR   EQU 296
GB_CTX   EQU 336

GBINIT MACRO nm, alg
nm PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    call special_lookup
    mov  DWORD PTR [rbx+GB_ALG], alg
    lea  rcx, [rbx+GB_BUF]
    add  rsp, 32
    pop  rbx
    jmp  hf_buf_init
nm ENDP
ENDM
GBINIT special_gb1_init, P_SHA1
GBINIT special_gb2_init, P_SHA256

special_gb_upd PROC
    add  rcx, GB_BUF
    jmp  hf_buf_append
special_gb_upd ENDP

special_gb_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  eax, DWORD PTR sp_blob
    mov  DWORD PTR [rbx+GB_HDR], eax
    mov  BYTE PTR [rbx+GB_HDR+4], ' '
    mov  rcx, [rbx+GB_BUF+8]
    lea  rdx, [rbx+GB_HDR+5]
    call special_utoa
    mov  BYTE PTR [rbx+GB_HDR+5+rax], 0
    add  rax, 6
    mov  [rsp+32], rax
    mov  ecx, [rbx+GB_ALG]
    mov  rdx, rbx
    call special_pinit
    mov  ecx, [rbx+GB_ALG]
    mov  rdx, rbx
    lea  r8, [rbx+GB_HDR]
    mov  r9, [rsp+32]
    call special_pupd
    mov  ecx, [rbx+GB_ALG]
    mov  rdx, rbx
    mov  r8, [rbx+GB_BUF]
    mov  r9, [rbx+GB_BUF+8]
    call special_pupd
    mov  ecx, [rbx+GB_ALG]
    mov  rdx, rbx
    mov  r8, rsi
    call special_pfin
    lea  rcx, [rbx+GB_BUF]
    call hf_buf_free
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
special_gb_fin ENDP

; ===================================================================== SHA-256d / Hash160
DH_TMP   EQU 256
DH_ALG2  EQU 288
DH_CTX   EQU 304

DHINIT MACRO nm, alg2
nm PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    call special_lookup
    mov  DWORD PTR [rbx+DH_ALG2], alg2
    mov  ecx, P_SHA256
    mov  rdx, rbx
    add  rsp, 32
    pop  rbx
    jmp  special_pinit
nm ENDP
ENDM
DHINIT special_s256d_init, P_SHA256
DHINIT special_h160_init,  P_RMD

special_dh_upd PROC
    mov  r9, r8
    mov  r8, rdx
    mov  rdx, rcx
    mov  ecx, P_SHA256
    jmp  special_pupd
special_dh_upd ENDP

special_dh_fin PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  ecx, P_SHA256
    mov  rdx, rbx
    lea  r8, [rbx+DH_TMP]
    call special_pfin
    mov  ecx, [rbx+DH_ALG2]
    mov  rdx, rbx
    call special_pinit
    mov  ecx, [rbx+DH_ALG2]
    mov  rdx, rbx
    lea  r8, [rbx+DH_TMP]
    mov  r9d, 32
    call special_pupd
    mov  ecx, [rbx+DH_ALG2]
    mov  rdx, rbx
    mov  r8, rsi
    call special_pfin
    add  rsp, 40
    pop  rsi
    pop  rbx
    ret
special_dh_fin ENDP

; ===================================================================== QuickXorHash
; Byte k of the stream is XORed at bit 11*k mod 160 of a 160-bit ring. That position only
; depends on k mod 160, so bytes are first XOR-folded into 160 lanes (SIMD), and the lanes are
; spread into the ring at final. Then the 64-bit length is XORed into bytes 12..19 (LE).
QX_TOT   EQU 160
QX_IDX   EQU 168
QX_CTX   EQU 176

special_qx_init PROC
    mov  rdx, rcx
    xor  eax, eax
    mov  ecx, QX_CTX / 8
@@: mov  [rdx], rax
    add  rdx, 8
    dec  ecx
    jnz  @B
    ret
special_qx_init ENDP

special_qx_upd PROC
    add  [rcx+QX_TOT], r8
    mov  r9d, [rcx+QX_IDX]
head:
    test r8, r8
    jz   done
    test r9d, r9d
    jz   blocks
    mov  al, [rdx]
    xor  [rcx+r9], al
    inc  rdx
    dec  r8
    inc  r9d
    cmp  r9d, 160
    jne  head
    xor  r9d, r9d
blocks:
    cmp  r8, 160
    jb   tail
    test DWORD PTR g_cpu, HF_AVX2
    jz   sse
    vmovdqu ymm0, YMMWORD PTR [rcx]
    vmovdqu ymm1, YMMWORD PTR [rcx+32]
    vmovdqu ymm2, YMMWORD PTR [rcx+64]
    vmovdqu ymm3, YMMWORD PTR [rcx+96]
    vmovdqu ymm4, YMMWORD PTR [rcx+128]
av: vpxor  ymm0, ymm0, YMMWORD PTR [rdx]
    vpxor  ymm1, ymm1, YMMWORD PTR [rdx+32]
    vpxor  ymm2, ymm2, YMMWORD PTR [rdx+64]
    vpxor  ymm3, ymm3, YMMWORD PTR [rdx+96]
    vpxor  ymm4, ymm4, YMMWORD PTR [rdx+128]
    add  rdx, 160
    sub  r8, 160
    cmp  r8, 160
    jae  av
    vmovdqu YMMWORD PTR [rcx], ymm0
    vmovdqu YMMWORD PTR [rcx+32], ymm1
    vmovdqu YMMWORD PTR [rcx+64], ymm2
    vmovdqu YMMWORD PTR [rcx+96], ymm3
    vmovdqu YMMWORD PTR [rcx+128], ymm4
    vzeroupper
    jmp  tail
sse:
    k = 0
    REPT 10
    movdqu xmm0, XMMWORD PTR [rdx+k]
    movdqu xmm1, XMMWORD PTR [rcx+k]
    pxor   xmm0, xmm1
    movdqu XMMWORD PTR [rcx+k], xmm0
    k = k + 16
    ENDM
    add  rdx, 160
    sub  r8, 160
    cmp  r8, 160
    jae  sse
tail:
    test r8, r8
    jz   done
    mov  al, [rdx]
    xor  [rcx+r9], al
    inc  rdx
    inc  r9d
    dec  r8
    jmp  tail
done:
    mov  [rcx+QX_IDX], r9d
    ret
special_qx_upd ENDP

special_qx_fin PROC
    mov  r11, rcx
    xor  eax, eax
    mov  [rdx], rax
    mov  [rdx+8], rax
    mov  [rdx+16], rax
    xor  r8d, r8d                   ; lane
    xor  r9d, r9d                   ; bit position
lp: movzx eax, BYTE PTR [r11+r8]
    test eax, eax
    jz   nx
    mov  ecx, r9d
    and  ecx, 7
    shl  eax, cl
    mov  r10d, r9d
    shr  r10d, 3
    xor  [rdx+r10], al
    inc  r10d
    cmp  r10d, 20
    jb   @F
    xor  r10d, r10d
@@: shr  eax, 8
    xor  [rdx+r10], al
nx: add  r9d, 11
    cmp  r9d, 160
    jb   @F
    sub  r9d, 160
@@: inc  r8d
    cmp  r8d, 160
    jb   lp
    mov  rax, [r11+QX_TOT]
    xor  [rdx+12], rax
    ret
special_qx_fin ENDP

; ===================================================================== TLSH
TL_BK    EQU 0              ; 256 DWORD buckets
TL_W     EQU 1024           ; previous 4 bytes, most recent first
TL_CS    EQU 1028
TL_LEN   EQU 1032
TL_CTX   EQU 1040

special_tl_init PROC
    mov  rdx, rcx
    xor  eax, eax
    mov  ecx, TL_CTX / 8
@@: mov  [rdx], rax
    add  rdx, 8
    dec  ecx
    jnz  @B
    ret
special_tl_init ENDP

; ecx = vt[vt[vt[ms ^ i] ^ j] ^ k]   (r10 = table)
TLFB MACRO ms, ri, rj, rk
    mov  ecx, ri
    xor  ecx, ms
    movzx ecx, BYTE PTR [r10+rcx]
    xor  ecx, rj
    movzx ecx, BYTE PTR [r10+rcx]
    xor  ecx, rk
    movzx ecx, BYTE PTR [r10+rcx]
ENDM
TLB MACRO ms, ri, rj, rk
    TLFB ms, ri, rj, rk
    inc  DWORD PTR [rbx+rcx*4]
ENDM

special_tl_upd PROC FRAME
    SAVE_ALL 40
    mov  rbx, rcx
    mov  rsi, rdx
    lea  rdi, [rdx+r8]
    movzx r12d, BYTE PTR [rbx+TL_W]
    movzx r13d, BYTE PTR [rbx+TL_W+1]
    movzx r14d, BYTE PTR [rbx+TL_W+2]
    movzx r15d, BYTE PTR [rbx+TL_W+3]
    mov  ebp, [rbx+TL_CS]
    mov  r11, [rbx+TL_LEN]
    lea  r10, tl_vt
lp: cmp  rsi, rdi
    jae  done
    movzx eax, BYTE PTR [rsi]
    inc  rsi
    cmp  r11, 4
    jb   shift
    TLFB 1, eax, r12d, ebp
    mov  ebp, ecx
    TLB  49,  eax, r12d, r13d
    TLB  12,  eax, r12d, r14d
    TLB  178, eax, r13d, r14d
    TLB  166, eax, r13d, r15d
    TLB  84,  eax, r12d, r15d
    TLB  230, eax, r14d, r15d
shift:
    mov  r15d, r14d
    mov  r14d, r13d
    mov  r13d, r12d
    mov  r12d, eax
    inc  r11
    jmp  lp
done:
    mov  [rbx+TL_W], r12b
    mov  [rbx+TL_W+1], r13b
    mov  [rbx+TL_W+2], r14b
    mov  [rbx+TL_W+3], r15b
    mov  [rbx+TL_CS], ebp
    mov  [rbx+TL_LEN], r11
    RESTORE_ALL 40
    ret
special_tl_upd ENDP

; hexu(cl = byte, rdx = dst)
special_hexu PROC
    lea  r8, sp_hexu
    movzx eax, cl
    shr  eax, 4
    mov  al, [r8+rax]
    mov  [rdx], al
    movzx eax, cl
    and  eax, 15
    mov  al, [r8+rax]
    mov  [rdx+1], al
    ret
special_hexu ENDP

TL_SORT  EQU 32
TL_CODE  EQU 32 + 512
special_tl_fin PROC FRAME
    SAVE_ALL 584
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, rsi
    mov  edx, 80
    call special_zero
    cmp  QWORD PTR [rbx+TL_LEN], 50
    jb   tnull
    ; sorted copy of the 128 effective buckets (insertion sort)
    xor  ecx, ecx
@@: mov  eax, [rbx+rcx*4]
    mov  [rsp+TL_SORT+rcx*4], eax
    inc  ecx
    cmp  ecx, 128
    jb   @B
    mov  ecx, 1
srt:mov  eax, [rsp+TL_SORT+rcx*4]
    lea  edx, [ecx-1]
sin:cmp  [rsp+TL_SORT+rdx*4], eax
    jbe  sput
    mov  r8d, [rsp+TL_SORT+rdx*4]
    mov  [rsp+TL_SORT+rdx*4+4], r8d
    dec  edx
    jns  sin
sput:
    movsxd rdx, edx
    mov  [rsp+TL_SORT+rdx*4+4], eax
    inc  ecx
    cmp  ecx, 128
    jb   srt
    mov  r12d, [rsp+TL_SORT+31*4]   ; q1
    mov  r13d, [rsp+TL_SORT+63*4]   ; q2
    mov  r14d, [rsp+TL_SORT+95*4]   ; q3
    test r14d, r14d
    jz   tnull
    xor  ecx, ecx
    xor  edx, edx
@@: cmp  DWORD PTR [rbx+rcx*4], 0
    je   nz0
    inc  edx
nz0:inc  ecx
    cmp  ecx, 128
    jb   @B
    cmp  edx, 64
    jbe  tnull
    ; code bytes
    xor  r8d, r8d                   ; byte i
cb: xor  r9d, r9d                   ; h
    xor  ecx, ecx                   ; j*2
cj: lea  eax, [r8*4]
    mov  edx, ecx
    shr  edx, 1
    add  eax, edx
    mov  eax, [rbx+rax*4]
    xor  edx, edx
    cmp  eax, r12d
    jbe  @F
    inc  edx
    cmp  eax, r13d
    jbe  @F
    inc  edx
    cmp  eax, r14d
    jbe  @F
    inc  edx
@@: shl  edx, cl
    or   r9d, edx
    add  ecx, 2
    cmp  ecx, 8
    jb   cj
    mov  BYTE PTR [rsp+TL_CODE+r8], r9b
    inc  r8d
    cmp  r8d, 32
    jb   cb
    ; L value
    mov  r8, [rbx+TL_LEN]
    lea  r9, tl_top
    xor  r15d, r15d
@@: mov  eax, [r9+r15*4]
    cmp  r8, rax
    jbe  lv
    inc  r15d
    cmp  r15d, 170
    jb   @B
    mov  r15d, 169
lv: ; Q ratios
    mov  eax, r12d
    imul rax, rax, 100
    xor  edx, edx
    div  r14
    and  eax, 15
    mov  edi, eax
    mov  eax, r13d
    imul rax, rax, 100
    xor  edx, edx
    div  r14
    and  eax, 15
    shl  eax, 4
    or   edi, eax                   ; QB
    mov  BYTE PTR [rsi], 'T'
    mov  BYTE PTR [rsi+1], '1'
    mov  ecx, [rbx+TL_CS]
    rol  cl, 4
    lea  rdx, [rsi+2]
    call special_hexu
    mov  ecx, r15d
    rol  cl, 4
    lea  rdx, [rsi+4]
    call special_hexu
    mov  ecx, edi
    rol  cl, 4
    lea  rdx, [rsi+6]
    call special_hexu
    mov  r12d, 31
    lea  r13, [rsi+8]
@@: movzx ecx, BYTE PTR [rsp+TL_CODE+r12]
    mov  rdx, r13
    call special_hexu
    add  r13, 2
    dec  r12d
    jns  @B
    jmp  done
tnull:
    mov  DWORD PTR [rsi], 'LUNT'    ; "TNUL"
    mov  BYTE PTR [rsi+4], 'L'
done:
    RESTORE_ALL 584
    ret
special_tl_fin ENDP

; ===================================================================== tables
.const
n_ed2k  BYTE "ED2K",0
n_tth   BYTE "TTH",0
n_gb1   BYTE "Git blob SHA-1",0
n_gb2   BYTE "Git blob SHA-256",0
n_dbx   BYTE "Dropbox Content Hash",0
n_s3    BYTE "AWS S3 ETag",0
n_bt2   BYTE "BitTorrent v2 root",0
n_qx    BYTE "QuickXorHash",0
n_s256d BYTE "SHA-256d",0
n_h160  BYTE "Hash160",0
n_tl    BYTE "TLSH",0
ALIGN 8
special_table \
ALGO <OFFSET n_ed2k,  CAT_SPECIAL, 16,  CK_CTX, 0,       OFFSET special_ed2k_init, OFFSET special_ck_upd, OFFSET special_ck_fin>
ALGO <OFFSET n_tth,   CAT_SPECIAL, 24,  MK_CTX, 0,       OFFSET special_tth_init,  OFFSET special_mk_upd, OFFSET special_tth_fin>
ALGO <OFFSET n_gb1,   CAT_SPECIAL, 20,  GB_CTX, 0,       OFFSET special_gb1_init,  OFFSET special_gb_upd, OFFSET special_gb_fin>
ALGO <OFFSET n_gb2,   CAT_SPECIAL, 32,  GB_CTX, 0,       OFFSET special_gb2_init,  OFFSET special_gb_upd, OFFSET special_gb_fin>
ALGO <OFFSET n_dbx,   CAT_SPECIAL, 32,  CK_CTX, 0,       OFFSET special_dbx_init,  OFFSET special_ck_upd, OFFSET special_ck_fin>
ALGO <OFFSET n_s3,    CAT_SPECIAL, 64,  CK_CTX, AF_TEXT, OFFSET special_s3_init,   OFFSET special_ck_upd, OFFSET special_s3_fin>
ALGO <OFFSET n_bt2,   CAT_SPECIAL, 32,  MK_CTX, 0,       OFFSET special_bt2_init,  OFFSET special_mk_upd, OFFSET special_bt2_fin>
ALGO <OFFSET n_qx,    CAT_SPECIAL, 20,  QX_CTX, 0,       OFFSET special_qx_init,   OFFSET special_qx_upd, OFFSET special_qx_fin>
ALGO <OFFSET n_s256d, CAT_SPECIAL, 32,  DH_CTX, 0,       OFFSET special_s256d_init, OFFSET special_dh_upd, OFFSET special_dh_fin>
ALGO <OFFSET n_h160,  CAT_SPECIAL, 20,  DH_CTX, 0,       OFFSET special_h160_init, OFFSET special_dh_upd, OFFSET special_dh_fin>
ALGO <OFFSET n_tl,    CAT_SPECIAL, 80,  TL_CTX, AF_TEXT, OFFSET special_tl_init,   OFFSET special_tl_upd, OFFSET special_tl_fin>
special_table_end LABEL BYTE
special_count DWORD (special_table_end - special_table) / SIZEOF ALGO

INCLUDE special_vecs.inc

END
