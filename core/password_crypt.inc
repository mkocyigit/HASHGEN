; md5crypt ($1$) and SHA-crypt ($5$ / $6$) on top of registry MD5 / SHA-256 / SHA-512
.const
c64_alpha BYTE "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
; (b2, b1, b0, nchars) groups, 0FFh = zero byte, nchars 0 ends
c64_md5  BYTE 0,6,12,4, 1,7,13,4, 2,8,14,4, 3,9,15,4, 4,10,5,4, 0FFh,0FFh,11,2, 0,0,0,0
c64_s256 BYTE 0,10,20,4, 21,1,11,4, 12,22,2,4, 3,13,23,4, 24,4,14,4, 15,25,5,4, 6,16,26,4
         BYTE 27,7,17,4, 18,28,8,4, 9,19,29,4, 0FFh,31,30,3, 0,0,0,0
c64_s512 BYTE 0,21,42,4, 22,43,1,4, 44,2,23,4, 3,24,45,4, 25,46,4,4, 47,5,26,4, 6,27,48,4
         BYTE 28,49,7,4, 50,8,29,4, 9,30,51,4, 31,52,10,4, 53,11,32,4, 12,33,54,4, 34,55,13,4
         BYTE 56,14,35,4, 15,36,57,4, 37,58,16,4, 59,17,38,4, 18,39,60,4, 40,61,19,4, 62,20,41,4
         BYTE 0FFh,0FFh,63,2, 0,0,0,0
md5c_pre BYTE "$1$HashForg$"            ; salt "HashForge" truncated to 8
md5c_dol BYTE "$1$"
s256_pre BYTE "$5$HashForge$"
s512_pre BYTE "$6$HashForge$"
sc_salt  BYTE "HashForge"
ALIGN 8
; SHA-crypt descriptor: name, hlen, prefix, prefix len, table
SCD_S256 QWORD OFFSET n_s256, 32, OFFSET s256_pre, 13, OFFSET c64_s256, 56
SCD_S512 QWORD OFFSET n_s512, 64, OFFSET s512_pre, 13, OFFSET c64_s512, 99

.code
; rcx = digest, rdx = group table, r8 = dst -> rax = end   (leaf)
password_c64 PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    lea  r11, c64_alpha
grp:
    movzx r9d, BYTE PTR [rdx+3]
    test r9d, r9d
    jz   done
    xor  eax, eax
    mov  r10d, 3
gb: shl  eax, 8
    movzx ebx, BYTE PTR [rdx]
    cmp  ebx, 0FFh
    je   @F
    movzx ebx, BYTE PTR [rcx+rbx]
    or   eax, ebx
@@: inc  rdx
    dec  r10d
    jnz  gb
    inc  rdx
@@: mov  ebx, eax
    and  ebx, 63
    mov  bl, [r11+rbx]
    mov  [r8], bl
    inc  r8
    shr  eax, 6
    dec  r9d
    jnz  @B
    jmp  grp
done:
    mov  rax, r8
    pop  rbx
    ret
password_c64 ENDP

; copy r8 bytes rdx -> rcx (leaf)
password_cpy PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov  rdi, rcx
    mov  rsi, rdx
    mov  rcx, r8
    rep  movsb
    pop  rdi
    pop  rsi
    ret
password_cpy ENDP

CH1 EQU C_HM
CH2 EQU C_HH2
CDG EQU 576                             ; digest A / C (64)
CDP EQU 640                             ; DP (64)
CDS EQU 704                             ; DS (64)
CSP EQU 768                             ; S' (16)

HUPD MACRO h, p, n
    lea  rcx, [rbx+h]
    mov  rdx, p
    mov  r8, n
    call password_hh_upd
ENDM

password_md5crypt_fin PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rcx, rdi
    mov  edx, 34
    call password_zero
    lea  rcx, [rbx+CH1]
    lea  rdx, n_md5
    call password_hh_open
    test eax, eax
    jz   fr
    mov  rax, [rbx+CH1]
    mov  [rbx+CH2], rax
    mov  r12, [rbx]
    mov  r13, [rbx+8]
    lea  rsi, sc_salt
    ; alt = MD5(pw salt pw)
    lea  rcx, [rbx+CH2]
    call password_hh_init
    HUPD CH2, r12, r13
    HUPD CH2, rsi, 8
    HUPD CH2, r12, r13
    lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    lea  rax, md5c_dol
    HUPD CH1, r12, r13
    lea  rax, md5c_dol
    HUPD CH1, rax, 3
    HUPD CH1, rsi, 8
    mov  r14, r13
alt:
    test r14, r14
    jz   altd
    mov  r15d, 16
    cmp  r14, r15
    cmovb r15, r14
    lea  rax, [rbx+CDG]
    HUPD CH1, rax, r15
    sub  r14, r15
    jmp  alt
altd:
    mov  r14, r13
bits:
    test r14, r14
    jz   bitsd
    lea  rax, zero1
    test r14b, 1
    cmovz rax, r12
    HUPD CH1, rax, 1
    shr  r14, 1
    jmp  bits
bitsd:
    lea  rcx, [rbx+CH1]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    xor  r14d, r14d                     ; i
    xor  r15d, r15d                     ; i % 3
    xor  ebp, ebp                       ; i % 7
lp: lea  rcx, [rbx+CH2]
    call password_hh_init
    lea  rax, [rbx+CDG]
    test r14d, 1
    jz   @F
    HUPD CH2, r12, r13
    jmp  s1
@@: HUPD CH2, rax, 16
s1: test r15d, r15d
    jz   @F
    HUPD CH2, rsi, 8
@@: test ebp, ebp
    jz   @F
    HUPD CH2, r12, r13
@@: lea  rax, [rbx+CDG]
    test r14d, 1
    jz   @F
    HUPD CH2, rax, 16
    jmp  s2
@@: HUPD CH2, r12, r13
s2: lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    inc  r15d
    cmp  r15d, 3
    jb   @F
    xor  r15d, r15d
@@: inc  ebp
    cmp  ebp, 7
    jb   @F
    xor  ebp, ebp
@@: inc  r14d
    cmp  r14d, 1000
    jb   lp
    mov  rcx, rdi
    lea  rdx, md5c_pre
    mov  r8d, 12
    call password_cpy
    lea  rcx, [rbx+CDG]
    lea  rdx, c64_md5
    lea  r8, [rdi+12]
    call password_c64
fr: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 28h
    ret
password_md5crypt_fin ENDP

; SHA-crypt: rcx = ctx, rdx = out, r8 = SCD
password_shac_fin PROC FRAME
    SAVE_ALL 48h                        ; [rsp+32] = SCD, [rsp+40] = P' buffer
    mov  rbx, rcx
    mov  rdi, rdx
    mov  [rsp+32], r8
    mov  QWORD PTR [rsp+40], 0
    mov  rax, [rsp+32]
    mov  edx, [rax+40]
    mov  rcx, rdi
    call password_zero
    mov  rax, [rsp+32]
    lea  rcx, [rbx+CH1]
    mov  rdx, [rax]
    call password_hh_open
    test eax, eax
    jz   fr
    mov  rax, [rbx+CH1]
    mov  [rbx+CH2], rax
    mov  r12, [rbx]                     ; P
    mov  r13, [rbx+8]                   ; len
    mov  rax, [rsp+32]
    mov  r15, [rax+8]                   ; hlen
    lea  rsi, sc_salt
    ; B = H(P S P)
    lea  rcx, [rbx+CH2]
    call password_hh_init
    HUPD CH2, r12, r13
    HUPD CH2, rsi, 9
    HUPD CH2, r12, r13
    lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    ; A = H(P S B^len bits...)
    HUPD CH1, r12, r13
    HUPD CH1, rsi, 9
    mov  r14, r13
@@: cmp  r14, r15
    jbe  @F
    lea  rax, [rbx+CDG]
    HUPD CH1, rax, r15
    sub  r14, r15
    jmp  @B
@@: lea  rax, [rbx+CDG]
    HUPD CH1, rax, r14
    mov  r14, r13
bits:
    test r14, r14
    jz   bitsd
    test r14b, 1
    jz   @F
    lea  rax, [rbx+CDG]
    HUPD CH1, rax, r15
    jmp  bn
@@: HUPD CH1, r12, r13
bn: shr  r14, 1
    jmp  bits
bitsd:
    lea  rcx, [rbx+CH1]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    ; DP = H(P x len)
    lea  rcx, [rbx+CH2]
    call password_hh_init
    mov  r14, r13
@@: test r14, r14
    jz   @F
    HUPD CH2, r12, r13
    dec  r14
    jmp  @B
@@: lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDP]
    call password_hh_fin
    ; P' = DP repeated to len
    test r13, r13
    jz   pdone
    xor  ecx, ecx
    mov  rdx, r13
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fr
    mov  [rsp+40], rax
    mov  r14, r13
    mov  rbp, rax
@@: mov  r8, r15
    cmp  r8, r14
    cmova r8, r14
    sub  r14, r8
    mov  rcx, rbp
    add  rbp, r8
    lea  rdx, [rbx+CDP]
    call password_cpy
    test r14, r14
    jnz  @B
pdone:
    mov  r12, [rsp+40]                  ; from now on P = P'
    ; DS = H(S x (16 + A0))
    lea  rcx, [rbx+CH2]
    call password_hh_init
    movzx r14d, BYTE PTR [rbx+CDG]
    add  r14d, 16
@@: HUPD CH2, rsi, 9
    dec  r14d
    jnz  @B
    lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDS]
    call password_hh_fin
    lea  rsi, [rbx+CDS]                 ; S' = DS[0..9)
    ; rounds
    xor  r14d, r14d
    mov  QWORD PTR [rbx+CSP], 0         ; i%3 | i%7 counters
lp: lea  rcx, [rbx+CH2]
    call password_hh_init
    lea  rax, [rbx+CDG]
    test r14d, 1
    jz   @F
    HUPD CH2, r12, r13
    jmp  s1
@@: HUPD CH2, rax, r15
s1: cmp  DWORD PTR [rbx+CSP], 0
    je   @F
    HUPD CH2, rsi, 9
@@: cmp  DWORD PTR [rbx+CSP+4], 0
    je   @F
    HUPD CH2, r12, r13
@@: lea  rax, [rbx+CDG]
    test r14d, 1
    jz   @F
    HUPD CH2, rax, r15
    jmp  s2
@@: HUPD CH2, r12, r13
s2: lea  rcx, [rbx+CH2]
    lea  rdx, [rbx+CDG]
    call password_hh_fin
    mov  eax, [rbx+CSP]
    inc  eax
    cmp  eax, 3
    jb   @F
    xor  eax, eax
@@: mov  [rbx+CSP], eax
    mov  eax, [rbx+CSP+4]
    inc  eax
    cmp  eax, 7
    jb   @F
    xor  eax, eax
@@: mov  [rbx+CSP+4], eax
    inc  r14d
    cmp  r14d, 5000
    jb   lp
    mov  rax, [rsp+32]
    mov  rcx, rdi
    mov  rdx, [rax+16]
    mov  r8, [rax+24]
    call password_cpy
    mov  rax, [rsp+32]
    lea  rcx, [rbx+CDG]
    mov  rdx, [rax+32]
    mov  r8, rdi
    add  r8, [rax+24]
    call password_c64
fr: mov  rcx, [rsp+40]
    test rcx, rcx
    jz   @F
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
@@: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 48h
    ret
password_shac_fin ENDP
THUNK password_s256c_fin, password_shac_fin, SCD_S256
THUNK password_s512c_fin, password_shac_fin, SCD_S512
