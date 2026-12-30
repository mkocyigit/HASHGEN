; DES (bit-array implementation, only used for the two LM blocks)
.const
des_ip  BYTE 58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8
        BYTE 57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
des_fp  BYTE 40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29
        BYTE 36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
des_e   BYTE 32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17
        BYTE 16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1
des_p   BYTE 16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
des_pc1 BYTE 57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36
        BYTE 63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4
des_pc2 BYTE 14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2
        BYTE 41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
des_sh  BYTE 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1
des_s   BYTE 14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8
        BYTE 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13
        BYTE 15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5
        BYTE 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9
        BYTE 10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1
        BYTE 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12
        BYTE 7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9
        BYTE 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14
        BYTE 2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6
        BYTE 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3
        BYTE 12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8
        BYTE 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13
        BYTE 4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6
        BYTE 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12
        BYTE 13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2
        BYTE 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11
des_lmc BYTE "KGS!@#$%"

.code
; dst[i] = src[tbl[i]-1], i < n     rcx = dst, rdx = src, r8 = tbl, r9 = n   (leaf)
password_perm PROC
    xor  eax, eax
@@: movzx r10d, BYTE PTR [r8+rax]
    mov  r10b, [rdx+r10-1]
    mov  [rcx+rax], r10b
    inc  eax
    cmp  eax, r9d
    jb   @B
    ret
password_perm ENDP

; unpack r8 bytes at rdx to bits (MSB first) at rcx   (leaf)
password_unpack PROC
@@: mov  al, [rdx]
    mov  r9d, 8
b:  xor  r10d, r10d
    shl  al, 1
    adc  r10d, 0
    mov  [rcx], r10b
    inc  rcx
    dec  r9d
    jnz  b
    inc  rdx
    dec  r8
    jnz  @B
    ret
password_unpack ENDP

; LM half: rcx = 7 key bytes, rdx = out (8 bytes) = DES_k("KGS!@#$%")
DL_K64 EQU 32
DL_CD  EQU 96
DL_KS  EQU 152          ; 16 * 48
DL_M   EQU 920
DL_LR  EQU 984          ; L 0..31, R 32..63
DL_ER  EQU 1048
DL_F   EQU 1096
DL_PO  EQU 1128
DL_K56 EQU 1160
DL_END EQU 1224
password_des_lm PROC FRAME
    SAVE_ALL 4C8h                       ; >= DL_END, 8 mod 16
    mov  rsi, rcx
    mov  r15, rdx
    ; 56 key bits -> 64-bit key with dummy parity bits
    lea  rcx, [rsp+DL_K56]
    mov  rdx, rsi
    mov  r8d, 7
    call password_unpack
    xor  eax, eax
    xor  ecx, ecx
kx: mov  r9b, [rsp+rcx+DL_K56]
    mov  [rsp+rax+DL_K64], r9b
    inc  ecx
    inc  eax
    mov  edx, eax
    and  edx, 7
    cmp  edx, 7
    jne  @F
    mov  BYTE PTR [rsp+rax+DL_K64], 0
    inc  eax
@@: cmp  eax, 64
    jb   kx
    lea  rcx, [rsp+DL_CD]
    lea  rdx, [rsp+DL_K64]
    lea  r8, des_pc1
    mov  r9d, 56
    call password_perm
    ; subkeys
    xor  r12d, r12d
ks: lea  rax, des_sh
    movzx r13d, BYTE PTR [rax+r12]
rot:
    ; rotate C (0..27) and D (28..55) left by one
    mov  al, [rsp+DL_CD]
    mov  dl, [rsp+DL_CD+28]
    xor  ecx, ecx
@@: mov  r8b, [rsp+rcx+1+DL_CD]
    mov  [rsp+rcx+DL_CD], r8b
    mov  r8b, [rsp+rcx+29+DL_CD]
    mov  [rsp+rcx+28+DL_CD], r8b
    inc  ecx
    cmp  ecx, 27
    jb   @B
    mov  [rsp+DL_CD+27], al
    mov  [rsp+DL_CD+55], dl
    dec  r13d
    jnz  rot
    imul ecx, r12d, 48
    lea  rcx, [rsp+rcx+DL_KS]
    lea  rdx, [rsp+DL_CD]
    lea  r8, des_pc2
    mov  r9d, 48
    call password_perm
    inc  r12d
    cmp  r12d, 16
    jb   ks
    ; data
    lea  rcx, [rsp+DL_PO]
    lea  rdx, des_lmc
    mov  r8d, 8
    call password_unpack
    lea  rcx, [rsp+DL_LR]
    lea  rdx, [rsp+DL_PO]
    lea  r8, des_ip
    mov  r9d, 64
    call password_perm
    xor  r12d, r12d
rnd:
    lea  rcx, [rsp+DL_ER]
    lea  rdx, [rsp+DL_LR+32]
    lea  r8, des_e
    mov  r9d, 48
    call password_perm
    imul eax, r12d, 48
    xor  ecx, ecx
@@: mov  dl, [rsp+rax+DL_KS]
    xor  [rsp+rcx+DL_ER], dl
    inc  eax
    inc  ecx
    cmp  ecx, 48
    jb   @B
    ; S-boxes
    xor  r13d, r13d                     ; box
sb: imul eax, r13d, 6
    lea  rdi, [rsp+rax+DL_ER]
    movzx eax, BYTE PTR [rdi]
    shl  eax, 1
    or   al, [rdi+5]                    ; row
    shl  eax, 4
    movzx edx, BYTE PTR [rdi+1]
    shl  edx, 3
    or   eax, edx
    movzx edx, BYTE PTR [rdi+2]
    shl  edx, 2
    or   eax, edx
    movzx edx, BYTE PTR [rdi+3]
    shl  edx, 1
    or   eax, edx
    movzx edx, BYTE PTR [rdi+4]
    or   eax, edx
    mov  edx, r13d
    shl  edx, 6
    add  eax, edx
    lea  rdx, des_s
    movzx eax, BYTE PTR [rdx+rax]
    lea  rdi, [rsp+r13*4+DL_F]
    mov  ecx, 3
@@: mov  edx, eax
    shr  edx, cl
    and  edx, 1
    mov  [rdi], dl
    inc  rdi
    dec  ecx
    jns  @B
    inc  r13d
    cmp  r13d, 8
    jb   sb
    lea  rcx, [rsp+DL_PO]
    lea  rdx, [rsp+DL_F]
    lea  r8, des_p
    mov  r9d, 32
    call password_perm
    ; L, R = R, L ^ f
    xor  ecx, ecx
@@: mov  al, [rsp+rcx+DL_LR]
    xor  al, [rsp+rcx+DL_PO]
    mov  dl, [rsp+rcx+DL_LR+32]
    mov  [rsp+rcx+DL_LR], dl
    mov  [rsp+rcx+DL_LR+32], al
    inc  ecx
    cmp  ecx, 32
    jb   @B
    inc  r12d
    cmp  r12d, 16
    jb   rnd
    ; preoutput R16 L16
    xor  ecx, ecx
@@: mov  al, [rsp+rcx+DL_LR+32]
    mov  dl, [rsp+rcx+DL_LR]
    mov  [rsp+rcx+DL_M], al
    mov  [rsp+rcx+DL_M+32], dl
    inc  ecx
    cmp  ecx, 32
    jb   @B
    lea  rcx, [rsp+DL_PO]
    lea  rdx, [rsp+DL_M]
    lea  r8, des_fp
    mov  r9d, 64
    call password_perm
    ; pack
    xor  ecx, ecx
pk: xor  eax, eax
    mov  edx, 8
@@: shl  eax, 1
    or   al, [rsp+rcx+DL_PO]
    inc  ecx
    dec  edx
    jnz  @B
    mov  [r15], al
    inc  r15
    cmp  ecx, 64
    jb   pk
    RESTORE_ALL 4C8h
    ret
password_des_lm ENDP
