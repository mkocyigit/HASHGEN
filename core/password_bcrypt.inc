; bcrypt ($2b$) - Blowfish / EksBlowfish
.const
ALIGN 16
INCLUDE password_bf.inc                 ; password_bf_P (18) immediately followed by password_bf_S (1024)
bc_salt  BYTE 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
bc_pre   BYTE "$2b$10$..CA.uOD/eaGAOmJB.yMBu"      ; 29 chars: cost 10 + radix-64 of salt 00..0F
bc_orph  BYTE "OrpheanBeholderScryDoubt"
bc_alpha BYTE "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

BC_ST   EQU 0               ; P (72) + S (4096)
BC_KEY  EQU 4224
BC_CD   EQU 4320
BC_OUT  EQU 4352
BC_SIZE EQU 8192

.code
BFR MACRO src, dst, n
    mov  ecx, src
    shr  ecx, 24
    mov  r8d, [rdi+rcx*4]
    mov  ecx, src
    shr  ecx, 16
    and  ecx, 0FFh
    add  r8d, [rdi+rcx*4+1024]
    mov  ecx, src
    shr  ecx, 8
    and  ecx, 0FFh
    xor  r8d, [rdi+rcx*4+2048]
    mov  ecx, src
    and  ecx, 0FFh
    add  r8d, [rdi+rcx*4+3072]
    xor  r8d, [rsi+4*n]
    xor  dst, r8d
ENDM

; eax = L, edx = R, rsi = P, rdi = S  (internal leaf; clobbers ecx, r8d)
password_bf_enc PROC
    xor  eax, [rsi]
    BFR eax, edx, 1
    BFR edx, eax, 2
    BFR eax, edx, 3
    BFR edx, eax, 4
    BFR eax, edx, 5
    BFR edx, eax, 6
    BFR eax, edx, 7
    BFR edx, eax, 8
    BFR eax, edx, 9
    BFR edx, eax, 10
    BFR eax, edx, 11
    BFR edx, eax, 12
    BFR eax, edx, 13
    BFR edx, eax, 14
    BFR eax, edx, 15
    BFR edx, eax, 16
    xor  edx, [rsi+68]
    xchg eax, edx
    ret
password_bf_enc ENDP

; rcx = key, edx = klen, r8 = 16-byte salt or 0, r9 = state
password_bf_expand PROC FRAME
    SAVE_ALL 38h
    mov  r12, rcx
    mov  r13d, edx
    mov  r14, r8
    mov  rsi, r9
    lea  rdi, [r9+72]
    xor  ebx, ebx
    xor  r15d, r15d
kp: xor  eax, eax
    mov  ecx, 4
kb: shl  eax, 8
    movzx edx, BYTE PTR [r12+rbx]
    or   eax, edx
    inc  ebx
    cmp  ebx, r13d
    jb   @F
    xor  ebx, ebx
@@: dec  ecx
    jnz  kb
    xor  [rsi+r15*4], eax
    inc  r15d
    cmp  r15d, 18
    jb   kp
    xor  eax, eax
    mov  [rsp+32], rax
    mov  [rsp+40], rax
    test r14, r14
    jz   @F
    xor  ecx, ecx
sw: mov  eax, [r14+rcx*4]
    bswap eax
    mov  [rsp+rcx*4+32], eax
    inc  ecx
    cmp  ecx, 4
    jb   sw
@@: xor  eax, eax
    xor  edx, edx
    xor  r15d, r15d
    xor  ebp, ebp
lp: xor  eax, [rsp+rbp*4+32]
    xor  edx, [rsp+rbp*4+36]
    add  ebp, 2
    and  ebp, 3
    call password_bf_enc
    mov  [rsi+r15*4], eax
    mov  [rsi+r15*4+4], edx
    add  r15d, 2
    cmp  r15d, 1042
    jb   lp
    RESTORE_ALL 38h
    ret
password_bf_expand ENDP

; bcrypt radix-64: rcx = src, rdx = n, r8 = dst
password_bcb64 PROC
    lea  r11, bc_alpha
lp: test rdx, rdx
    jz   done
    movzx eax, BYTE PTR [rcx]
    mov  r9d, eax
    shr  r9d, 2
    mov  r9b, [r11+r9]
    mov  [r8], r9b
    inc  r8
    and  eax, 3
    shl  eax, 4
    cmp  rdx, 1
    je   last
    movzx r10d, BYTE PTR [rcx+1]
    mov  r9d, r10d
    shr  r9d, 4
    or   eax, r9d
    mov  al, [r11+rax]
    mov  [r8], al
    inc  r8
    mov  eax, r10d
    and  eax, 15
    shl  eax, 2
    cmp  rdx, 2
    je   last
    movzx r10d, BYTE PTR [rcx+2]
    mov  r9d, r10d
    shr  r9d, 6
    or   eax, r9d
    mov  al, [r11+rax]
    mov  [r8], al
    inc  r8
    and  r10d, 63
    mov  al, [r11+r10]
    mov  [r8], al
    inc  r8
    add  rcx, 3
    sub  rdx, 3
    jmp  lp
last:
    mov  al, [r11+rax]
    mov  [r8], al
done:
    ret
password_bcb64 ENDP

password_bcrypt_fin PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  r15, rdx
    mov  rcx, r15
    mov  edx, 60
    call password_zero
    xor  ecx, ecx
    mov  edx, BC_SIZE
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fr
    mov  r14, rax
    mov  rdi, r14
    lea  rsi, password_bf_P
    mov  ecx, 4168
    rep  movsb
    mov  r13, [rbx+8]
    mov  eax, 72
    cmp  r13, rax
    cmova r13, rax
    lea  rdi, [r14+BC_KEY]
    mov  rsi, [rbx]
    mov  rcx, r13
    rep  movsb
    mov  BYTE PTR [rdi], 0
    inc  r13d
    lea  rcx, [r14+BC_KEY]
    mov  edx, r13d
    lea  r8, bc_salt
    mov  r9, r14
    call password_bf_expand
    mov  r12d, 1024                     ; 2^cost
ek: lea  rcx, [r14+BC_KEY]
    mov  edx, r13d
    xor  r8d, r8d
    mov  r9, r14
    call password_bf_expand
    lea  rcx, bc_salt
    mov  edx, 16
    xor  r8d, r8d
    mov  r9, r14
    call password_bf_expand
    dec  r12d
    jnz  ek
    lea  rdx, bc_orph
    xor  ecx, ecx
@@: mov  eax, [rdx+rcx*4]
    bswap eax
    mov  [r14+rcx*4+BC_CD], eax
    inc  ecx
    cmp  ecx, 6
    jb   @B
    mov  rsi, r14
    lea  rdi, [r14+72]
    mov  r12d, 64
enc:
    xor  ebp, ebp
@@: mov  eax, [r14+rbp*4+BC_CD]
    mov  edx, [r14+rbp*4+4+BC_CD]
    call password_bf_enc
    mov  [r14+rbp*4+BC_CD], eax
    mov  [r14+rbp*4+4+BC_CD], edx
    add  ebp, 2
    cmp  ebp, 6
    jb   @B
    dec  r12d
    jnz  enc
    xor  ecx, ecx
@@: mov  eax, [r14+rcx*4+BC_CD]
    bswap eax
    mov  [r14+rcx*4+BC_OUT], eax
    inc  ecx
    cmp  ecx, 6
    jb   @B
    mov  rcx, r15
    lea  rdx, bc_pre
    mov  r8d, 29
    call password_cpy
    lea  rcx, [r14+BC_OUT]
    mov  edx, 23
    lea  r8, [r15+29]
    call password_bcb64
    mov  rcx, r14
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
fr: mov  rcx, rbx
    call hf_buf_free
    RESTORE_ALL 28h
    ret
password_bcrypt_fin ENDP
