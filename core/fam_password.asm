; HASHGEN-MASM family: password - MACs, KDFs and password hashes
;
; The underlying hashes (MD4, MD5, SHA-1, SHA-256, SHA-512, SHA3-256) are not re-implemented:
; they are looked up by name in ALGO_TABLE at run time and driven through their init/update/final
; with a sub-context ("hash handle", HH) inside our ctx. HMAC precomputes the inner/outer keyed
; states once and then just copies them, so PBKDF2 costs two compressions per iteration.
; Implemented locally: BLAKE2b with variable output (Argon2 H'), Argon2 BlaMka compression
; (AVX2 + scalar), Salsa20/8 (SSE2), Blowfish/EksBlowfish, DES (LM).
;
; Fixed parameters of the rows:
;   HMAC-*          K = "HashForge64" (11 bytes), message = data             (streaming)
;   HKDF-SHA256/512 IKM = message, salt = "HashForge64", info = "", L = 32 / 64
;   PBKDF2-HMAC-*   P = message, S = "HashForge64", c = 10000, dkLen = 20 / 32 / 64
;   bcrypt          $2b$, cost 10, salt = bytes 00..0F, password truncated to 72 bytes + NUL
;                   (message length is used, not strlen); output = 60-char crypt string
;   scrypt          N = 16384, r = 8, p = 1, S = "HashForge64", dkLen = 32
;   Argon2d/i/id    v = 0x13, t = 3, m = 65536 KiB, p = 4, S = "HashForge64", no K / X, tag 32
;   md5crypt        $1$, salt "HashForge" truncated to 8 chars ("HashForg") as every md5crypt does
;   sha256crypt     $5$, salt "HashForge", rounds 5000 (default, not printed)
;   sha512crypt     $6$, salt "HashForge", rounds 5000
;   NTLM            MD4(UTF-16LE(message)), message decoded as UTF-8 (MultiByteToWideChar)
;   MySQL 4.1+      SHA1(SHA1(message)), raw hex (no '*')
;   LM hash         ASCII a-z uppercased, NUL padded / truncated to 14 bytes, DES("KGS!@#$%")
; Note: sha-crypt is O(len^2) in the password length by design (DP step); heavy rows are opt-in.
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC password_table, password_count, password_vecs, password_nvec

EXTERN lstrcmpA:PROC, VirtualAlloc:PROC, VirtualFree:PROC, MultiByteToWideChar:PROC

; ---- hash handle ----
HH_CTX  EQU 16
HH_SIZE EQU 272
; ---- HMAC ----
HM_I    EQU 0
HM_O    EQU 272
HM_W    EQU 544
HM_BS   EQU 816
HM_DL   EQU 820
HM_OK   EQU 824
HM_SIZE EQU 832
; ---- buffered row ctx ----
C_HM    EQU 32                  ; HMAC / first HH
C_HH2   EQU 304                 ; second HH (crypt)
C_X     EQU 864                 ; scratch (after a full HM)

.const
ALIGN 16
s_hf64  BYTE "HashForge64",0
one1    BYTE 1
zero1   BYTE 0,0,0,0
n_md4   BYTE "MD4",0
n_md5   BYTE "MD5",0
n_sha1  BYTE "SHA-1",0
n_s256  BYTE "SHA-256",0
n_s512  BYTE "SHA-512",0
n_s3    BYTE "SHA3-256",0
ALIGN 8
; HD: name, block size, digest size
HD_MD5  QWORD OFFSET n_md5
        DWORD 64, 16
HD_SHA1 QWORD OFFSET n_sha1
        DWORD 64, 20
HD_S256 QWORD OFFSET n_s256
        DWORD 64, 32
HD_S512 QWORD OFFSET n_s512
        DWORD 128, 64
HD_S3   QWORD OFFSET n_s3
        DWORD 136, 32

.code
; ===================================================================== registry access
password_find PROC FRAME                ; rcx = name -> rax = ALGO* (actx <= 256) or 0
    SAVE_ALL 28h
    mov  rsi, rcx
    lea  rbx, ALGO_TABLE
    mov  r12d, ALGO_COUNT
lp: test r12d, r12d
    jz   nf
    mov  rcx, [rbx].ALGO.aname
    mov  rdx, rsi
    call lstrcmpA
    test eax, eax
    jz   found
    add  rbx, SIZEOF ALGO
    dec  r12d
    jmp  lp
found:
    mov  rax, rbx
    cmp  [rbx].ALGO.actx, HH_SIZE - HH_CTX
    jbe  fin
nf: xor  eax, eax
fin:
    RESTORE_ALL 28h
    ret
password_find ENDP

password_hh_init PROC
    mov  rax, [rcx]
    add  rcx, HH_CTX
    jmp  QWORD PTR [rax].ALGO.ainit
password_hh_init ENDP
password_hh_upd PROC
    mov  rax, [rcx]
    add  rcx, HH_CTX
    jmp  QWORD PTR [rax].ALGO.aupd
password_hh_upd ENDP
password_hh_fin PROC
    mov  rax, [rcx]
    add  rcx, HH_CTX
    jmp  QWORD PTR [rax].ALGO.afin
password_hh_fin ENDP
password_hh_copy PROC                   ; rcx = dst HH, rdx = src HH
    mov  r8d, HH_SIZE / 16
@@: movdqu xmm0, [rdx]
    movdqu [rcx], xmm0
    add  rcx, 16
    add  rdx, 16
    dec  r8d
    jnz  @B
    ret
password_hh_copy ENDP

password_hh_open PROC FRAME             ; rcx = HH, rdx = name -> eax = 1 ok (initialised)
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rcx, rdx
    call password_find
    mov  [rbx], rax
    test rax, rax
    jz   z
    mov  rcx, rbx
    call password_hh_init
    mov  eax, 1
z:  add  rsp, 32
    pop  rbx
    ret
password_hh_open ENDP

; ===================================================================== HMAC
password_hm_setup PROC FRAME            ; rcx = HM, rdx = HD, r8 = key, r9 = klen -> eax ok
    SAVE_ALL 108h                       ; pad @32 (144), kh @176 (64)
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  r13, r9
    mov  DWORD PTR [rbx+HM_OK], 0
    mov  eax, [rsi+12]
    mov  [rbx+HM_DL], eax
    lea  rcx, [rbx+HM_I]
    mov  rdx, [rsi]
    call password_hh_open
    test eax, eax
    jz   fin
    mov  eax, [rsi+8]
    mov  [rbx+HM_BS], eax
    mov  rax, [rbx+HM_I]
    mov  eax, [rax].ALGO.aout
    mov  [rbx+HM_DL], eax
    mov  eax, [rbx+HM_BS]
    cmp  r13, rax
    jbe  kok
    lea  rcx, [rbx+HM_I]
    mov  rdx, r12
    mov  r8, r13
    call password_hh_upd
    lea  rcx, [rbx+HM_I]
    lea  rdx, [rsp+176]
    call password_hh_fin
    lea  rcx, [rbx+HM_I]
    call password_hh_init
    lea  r12, [rsp+176]
    mov  r13d, [rbx+HM_DL]
kok:
    lea  rdi, [rsp+32]
    xor  eax, eax
    mov  ecx, 144
    rep  stosb
    lea  rdi, [rsp+32]
    mov  rsi, r12
    mov  rcx, r13
    rep  movsb
    mov  ecx, [rbx+HM_BS]
    lea  rdi, [rsp+32]
@@: xor  BYTE PTR [rdi+rcx-1], 36h
    dec  ecx
    jnz  @B
    lea  rcx, [rbx+HM_I]
    lea  rdx, [rsp+32]
    mov  r8d, [rbx+HM_BS]
    call password_hh_upd
    mov  rax, [rbx+HM_I]
    mov  [rbx+HM_O], rax
    lea  rcx, [rbx+HM_O]
    call password_hh_init
    mov  ecx, [rbx+HM_BS]
    lea  rdi, [rsp+32]
@@: xor  BYTE PTR [rdi+rcx-1], 6Ah
    dec  ecx
    jnz  @B
    lea  rcx, [rbx+HM_O]
    lea  rdx, [rsp+32]
    mov  r8d, [rbx+HM_BS]
    call password_hh_upd
    mov  DWORD PTR [rbx+HM_OK], 1
    mov  eax, 1
fin:
    RESTORE_ALL 108h
    ret
password_hm_setup ENDP

password_hm_begin PROC                  ; rcx = HM
    lea  rdx, [rcx+HM_I]
    add  rcx, HM_W
    jmp  password_hh_copy
password_hm_begin ENDP
password_hm_upd PROC                    ; rcx = HM, rdx, r8
    add  rcx, HM_W
    jmp  password_hh_upd
password_hm_upd ENDP

password_hm_end PROC FRAME              ; rcx = HM, rdx = out
    SAVE_ALL 68h
    mov  rbx, rcx
    mov  rsi, rdx
    lea  rcx, [rbx+HM_W]
    lea  rdx, [rsp+32]
    call password_hh_fin
    lea  rcx, [rbx+HM_W]
    lea  rdx, [rbx+HM_O]
    call password_hh_copy
    lea  rcx, [rbx+HM_W]
    lea  rdx, [rsp+32]
    mov  r8d, [rbx+HM_DL]
    call password_hh_upd
    lea  rcx, [rbx+HM_W]
    mov  rdx, rsi
    call password_hh_fin
    RESTORE_ALL 68h
    ret
password_hm_end ENDP

password_hm_mac PROC FRAME              ; rcx = HM, rdx = msg, r8 = len, r9 = out
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  r13, r9
    call password_hm_begin
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, r12
    call password_hm_upd
    mov  rcx, rbx
    mov  rdx, r13
    call password_hm_end
    RESTORE_ALL 28h
    ret
password_hm_mac ENDP

; PBKDF2: rcx = keyed HM, rdx = salt, r8 = slen, r9 = c, [5] = out, [6] = dklen
password_pbkdf2 PROC FRAME
    SAVE_ALL 0A8h                       ; U @32, T @96, ctr @160
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  r13, r9
    mov  rdi, [rsp+0A8h+104]
    mov  r14, [rsp+0A8h+112]
    mov  r15d, 1
blk:
    test r14, r14
    jz   done
    mov  rcx, rbx
    call password_hm_begin
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, r12
    call password_hm_upd
    mov  eax, r15d
    bswap eax
    mov  [rsp+160], eax
    mov  rcx, rbx
    lea  rdx, [rsp+160]
    mov  r8d, 4
    call password_hm_upd
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call password_hm_end
    movdqu xmm0, [rsp+32]
    movdqu xmm1, [rsp+48]
    movdqu xmm2, [rsp+64]
    movdqu xmm3, [rsp+80]
    movdqu [rsp+96], xmm0
    movdqu [rsp+112], xmm1
    movdqu [rsp+128], xmm2
    movdqu [rsp+144], xmm3
    lea  rbp, [r13-1]
it: test rbp, rbp
    jz   itd
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    mov  r8d, [rbx+HM_DL]
    lea  r9, [rsp+32]
    call password_hm_mac
    movdqu xmm0, [rsp+32]
    movdqu xmm1, [rsp+48]
    movdqu xmm2, [rsp+64]
    movdqu xmm3, [rsp+80]
    movdqu xmm4, [rsp+96]
    movdqu xmm5, [rsp+112]
    pxor xmm4, xmm0
    pxor xmm5, xmm1
    movdqu [rsp+96], xmm4
    movdqu [rsp+112], xmm5
    movdqu xmm4, [rsp+128]
    movdqu xmm5, [rsp+144]
    pxor xmm4, xmm2
    pxor xmm5, xmm3
    movdqu [rsp+128], xmm4
    movdqu [rsp+144], xmm5
    dec  rbp
    jmp  it
itd:
    mov  ecx, [rbx+HM_DL]
    cmp  rcx, r14
    jbe  @F
    mov  rcx, r14
@@: sub  r14, rcx
    lea  rax, [rsp+96]
    xchg rsi, rax
    rep  movsb
    mov  rsi, rax
    inc  r15d
    jmp  blk
done:
    RESTORE_ALL 0A8h
    ret
password_pbkdf2 ENDP

; zero rdx bytes at rcx (leaf)
password_zero PROC
@@: test rdx, rdx
    jz   @F
    mov  BYTE PTR [rcx+rdx-1], 0
    dec  rdx
    jmp  @B
@@: ret
password_zero ENDP

; ===================================================================== HMAC rows (streaming)
password_hmac_init PROC FRAME           ; rcx = ctx (HM), rdx = HD
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    lea  r8, s_hf64
    mov  r9d, 11
    call password_hm_setup
    test eax, eax
    jz   @F
    mov  rcx, rbx
    call password_hm_begin
@@: add  rsp, 32
    pop  rbx
    ret
password_hmac_init ENDP
password_hmac_upd PROC
    cmp  DWORD PTR [rcx+HM_OK], 0
    je   @F
    jmp  password_hm_upd
@@: ret
password_hmac_upd ENDP
password_hmac_fin PROC
    cmp  DWORD PTR [rcx+HM_OK], 0
    je   @F
    jmp  password_hm_end
@@: mov  r8d, [rcx+HM_DL]
    mov  rcx, rdx
    mov  rdx, r8
    jmp  password_zero
password_hmac_fin ENDP
HMI MACRO nm, hd
nm PROC
    lea  rdx, hd
    jmp  password_hmac_init
nm ENDP
ENDM
HMI password_hmd5_init, HD_MD5
HMI password_hsha1_init, HD_SHA1
HMI password_hs256_init, HD_S256
HMI password_hs512_init, HD_S512
HMI password_hs3_init, HD_S3

; ===================================================================== buffered rows
password_buf_init PROC
    jmp  hf_buf_init
password_buf_init ENDP
password_buf_upd PROC
    jmp  hf_buf_append
password_buf_upd ENDP

; PBKDF2 rows: rcx = ctx, rdx = out, r8 = HD
password_pbk_fin PROC FRAME
    SAVE_ALL 38h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  rcx, rsi
    mov  edx, [r12+12]
    call password_zero
    lea  rcx, [rbx+C_HM]
    mov  rdx, r12
    mov  r8, [rbx]
    mov  r9, [rbx+8]
    call password_hm_setup
    test eax, eax
    jz   fr
    lea  rcx, [rbx+C_HM]
    lea  rdx, s_hf64
    mov  r8d, 11
    mov  r9d, 10000
    mov  [rsp+32], rsi
    mov  eax, [r12+12]
    mov  [rsp+40], rax
    call password_pbkdf2
fr: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 38h
    ret
password_pbk_fin ENDP

; HKDF rows: rcx = ctx, rdx = out, r8 = HD  (L = digest size, info = "")
password_hkdf_fin PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    mov  rcx, rsi
    mov  edx, [r12+12]
    call password_zero
    lea  rcx, [rbx+C_HM]
    mov  rdx, r12
    lea  r8, s_hf64
    mov  r9d, 11
    call password_hm_setup
    test eax, eax
    jz   fr
    lea  rcx, [rbx+C_HM]
    mov  rdx, [rbx]
    mov  r8, [rbx+8]
    lea  r9, [rbx+C_X]
    call password_hm_mac                ; PRK
    lea  rcx, [rbx+C_HM]
    mov  rdx, r12
    lea  r8, [rbx+C_X]
    mov  r9d, [r12+12]
    call password_hm_setup
    lea  rcx, [rbx+C_HM]
    lea  rdx, one1
    mov  r8d, 1
    mov  r9, rsi
    call password_hm_mac                ; T(1) = HMAC(PRK, info || 01)
fr: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 28h
    ret
password_hkdf_fin ENDP

THUNK MACRO nm, target, hd
nm PROC
    lea  r8, hd
    jmp  target
nm ENDP
ENDM
THUNK password_pbk1_fin, password_pbk_fin, HD_SHA1
THUNK password_pbk256_fin, password_pbk_fin, HD_S256
THUNK password_pbk512_fin, password_pbk_fin, HD_S512
THUNK password_hkdf256_fin, password_hkdf_fin, HD_S256
THUNK password_hkdf512_fin, password_hkdf_fin, HD_S512

; ===================================================================== NTLM
password_ntlm_fin PROC FRAME
    SAVE_ALL 38h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, rsi
    mov  edx, 16
    call password_zero
    lea  rcx, [rbx+C_HM]
    lea  rdx, n_md4
    call password_hh_open
    test eax, eax
    jz   fr
    mov  r12, [rbx+8]
    xor  r13d, r13d
    xor  r14d, r14d
    test r12, r12
    jz   hsh
    mov  eax, 3FFFFFFFh
    cmp  r12, rax
    jbe  @F
    mov  r12, rax
@@: xor  ecx, ecx
    lea  rdx, [r12+r12]
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fr
    mov  r13, rax
    mov  ecx, 65001
    xor  edx, edx
    mov  r8, [rbx]
    mov  r9d, r12d
    mov  [rsp+32], r13
    mov  [rsp+40], r12
    call MultiByteToWideChar
    lea  r14, [rax+rax]
hsh:
    lea  rcx, [rbx+C_HM]
    mov  rdx, r13
    mov  r8, r14
    call password_hh_upd
    lea  rcx, [rbx+C_HM]
    mov  rdx, rsi
    call password_hh_fin
    test r13, r13
    jz   fr
    mov  rcx, r13
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
fr: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 38h
    ret
password_ntlm_fin ENDP

; ===================================================================== MySQL 4.1+ (streaming)
password_my_init PROC
    lea  rdx, n_sha1
    jmp  password_hh_open
password_my_init ENDP
password_my_upd PROC
    cmp  QWORD PTR [rcx], 0
    je   @F
    jmp  password_hh_upd
@@: ret
password_my_upd ENDP
password_my_fin PROC FRAME
    SAVE_ALL 48h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rcx, rsi
    mov  edx, 20
    call password_zero
    cmp  QWORD PTR [rbx], 0
    je   fin
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    call password_hh_fin
    mov  rcx, rbx
    call password_hh_init
    mov  rcx, rbx
    lea  rdx, [rsp+32]
    mov  r8d, 20
    call password_hh_upd
    mov  rcx, rbx
    mov  rdx, rsi
    call password_hh_fin
fin:
    RESTORE_ALL 48h
    ret
password_my_fin ENDP

; ===================================================================== LM (streaming, first 14 bytes)
password_lm_init PROC
    xor  eax, eax
    mov  [rcx], rax
    mov  [rcx+8], rax
    mov  [rcx+16], rax
    ret
password_lm_init ENDP
password_lm_upd PROC
    mov  rax, [rcx]
@@: test r8, r8
    jz   @F
    cmp  rax, 14
    jae  @F
    mov  r9b, [rdx]
    mov  [rcx+rax+8], r9b
    inc  rax
    inc  rdx
    dec  r8
    jmp  @B
@@: mov  [rcx], rax
    ret
password_lm_upd ENDP
password_lm_fin PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    xor  ecx, ecx
up: mov  al, [rbx+rcx+8]
    cmp  al, 'a'
    jb   @F
    cmp  al, 'z'
    ja   @F
    sub  al, 32
    mov  [rbx+rcx+8], al
@@: inc  ecx
    cmp  ecx, 14
    jb   up
    lea  rcx, [rbx+8]
    mov  rdx, rsi
    call password_des_lm
    lea  rcx, [rbx+15]
    lea  rdx, [rsi+8]
    call password_des_lm
    RESTORE_ALL 28h
    ret
password_lm_fin ENDP

INCLUDE password_des.inc
INCLUDE password_crypt.inc
INCLUDE password_bcrypt.inc
INCLUDE password_scrypt.inc
INCLUDE password_argon2.inc

; ===================================================================== tables
.const
n_hmd5   BYTE "HMAC-MD5",0
n_hsha1  BYTE "HMAC-SHA1",0
n_hs256  BYTE "HMAC-SHA256",0
n_hs512  BYTE "HMAC-SHA512",0
n_hs3    BYTE "HMAC-SHA3-256",0
n_hk256  BYTE "HKDF-SHA256",0
n_hk512  BYTE "HKDF-SHA512",0
n_pb1    BYTE "PBKDF2-HMAC-SHA1",0
n_pb256  BYTE "PBKDF2-HMAC-SHA256",0
n_pb512  BYTE "PBKDF2-HMAC-SHA512",0
n_bcr    BYTE "bcrypt",0
n_scr    BYTE "scrypt",0
n_a2d    BYTE "Argon2d",0
n_a2i    BYTE "Argon2i",0
n_a2id   BYTE "Argon2id",0
n_md5c   BYTE "md5crypt",0
n_s256c  BYTE "sha256crypt",0
n_s512c  BYTE "sha512crypt",0
n_ntlm   BYTE "NTLM",0
n_mysql  BYTE "MySQL 4.1+",0
n_lm     BYTE "LM hash",0

PCTX EQU 1024                           ; HFBUF + HM + scratch
ALIGN 8
password_table \
ALGO <OFFSET n_hmd5,  CAT_PASSWORD, 16, HM_SIZE, 0, OFFSET password_hmd5_init,  OFFSET password_hmac_upd, OFFSET password_hmac_fin>   ; K = "HashForge64"
ALGO <OFFSET n_hsha1, CAT_PASSWORD, 20, HM_SIZE, 0, OFFSET password_hsha1_init, OFFSET password_hmac_upd, OFFSET password_hmac_fin>   ; K = "HashForge64"
ALGO <OFFSET n_hs256, CAT_PASSWORD, 32, HM_SIZE, 0, OFFSET password_hs256_init, OFFSET password_hmac_upd, OFFSET password_hmac_fin>   ; K = "HashForge64"
ALGO <OFFSET n_hs512, CAT_PASSWORD, 64, HM_SIZE, 0, OFFSET password_hs512_init, OFFSET password_hmac_upd, OFFSET password_hmac_fin>   ; K = "HashForge64"
ALGO <OFFSET n_hs3,   CAT_PASSWORD, 32, HM_SIZE, 0, OFFSET password_hs3_init,   OFFSET password_hmac_upd, OFFSET password_hmac_fin>   ; K = "HashForge64", block 136
ALGO <OFFSET n_hk256, CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_hkdf256_fin> ; salt "HashForge64", info "", L 32
ALGO <OFFSET n_hk512, CAT_PASSWORD, 64, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_hkdf512_fin> ; salt "HashForge64", info "", L 64
ALGO <OFFSET n_pb1,   CAT_PASSWORD, 20, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_pbk1_fin>    ; S "HashForge64", c 10000, 20 B
ALGO <OFFSET n_pb256, CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_pbk256_fin>  ; S "HashForge64", c 10000, 32 B
ALGO <OFFSET n_pb512, CAT_PASSWORD, 64, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_pbk512_fin>  ; S "HashForge64", c 10000, 64 B
ALGO <OFFSET n_bcr,   CAT_PASSWORD, 60, PCTX, AF_HEAVY OR AF_TEXT, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_bcrypt_fin> ; $2b$, cost 10, salt 00..0F
ALGO <OFFSET n_scr,   CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_scrypt_fin>  ; N 16384, r 8, p 1, S "HashForge64", 32 B
ALGO <OFFSET n_a2d,   CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_a2d_fin>     ; t 3, m 65536 KiB, p 4, S "HashForge64", tag 32
ALGO <OFFSET n_a2i,   CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_a2i_fin>     ; same
ALGO <OFFSET n_a2id,  CAT_PASSWORD, 32, PCTX, AF_HEAVY, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_a2id_fin>    ; same
ALGO <OFFSET n_md5c,  CAT_PASSWORD, 34, PCTX, AF_HEAVY OR AF_TEXT, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_md5crypt_fin> ; $1$, salt "HashForg"
ALGO <OFFSET n_s256c, CAT_PASSWORD, 56, PCTX, AF_HEAVY OR AF_TEXT, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_s256c_fin>    ; $5$, salt "HashForge", rounds 5000
ALGO <OFFSET n_s512c, CAT_PASSWORD, 99, PCTX, AF_HEAVY OR AF_TEXT, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_s512c_fin>    ; $6$, salt "HashForge", rounds 5000
ALGO <OFFSET n_ntlm,  CAT_PASSWORD, 16, PCTX, 0, OFFSET password_buf_init, OFFSET password_buf_upd, OFFSET password_ntlm_fin>    ; MD4(UTF-16LE(UTF-8 message))
ALGO <OFFSET n_mysql, CAT_PASSWORD, 20, HH_SIZE, 0, OFFSET password_my_init, OFFSET password_my_upd, OFFSET password_my_fin>     ; SHA1(SHA1(pw)), raw hex
ALGO <OFFSET n_lm,    CAT_PASSWORD, 16, 32, 0, OFFSET password_lm_init, OFFSET password_lm_upd, OFFSET password_lm_fin>               ; uppercase, 14-byte pad, DES
password_table_end LABEL BYTE
password_count DWORD (password_table_end - password_table) / SIZEOF ALGO

INCLUDE password_vecs.inc
END
