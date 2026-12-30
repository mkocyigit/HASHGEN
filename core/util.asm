; HASHGEN-MASM - shared helpers for families
;
; Growable input buffer for algorithms that are only defined over the complete message
; (one-shot functions such as CityHash). Layout (HFBUF, 32 bytes, place it inside the ctx):
;   +0  base       QWORD  reserved region (0 = none)
;   +8  len        QWORD  bytes stored
;   +16 committed  QWORD  bytes committed
;   +24 reserved   QWORD  bytes reserved
;
;   hf_buf_init   (rcx = HFBUF*)                 frees a previous region if base != 0, then zeroes
;   hf_buf_append (rcx = HFBUF*, rdx = p, r8 = n) eax = 1 ok, 0 out of memory
;   hf_buf_free   (rcx = HFBUF*)                 releases the region, zeroes the header
OPTION CASEMAP:NONE
INCLUDE common.inc

PUBLIC hf_buf_init, hf_buf_append, hf_buf_free

EXTERN VirtualAlloc:PROC, VirtualFree:PROC

HFB_RESERVE EQU 1000000000h            ; 64 GiB of address space per buffer
HFB_GRAIN   EQU 2000000h               ; commit in 32 MiB steps

.code
hf_buf_free PROC FRAME
    push rbx
    .pushreg rbx
    sub  rsp, 32
    .allocstack 32
    .endprolog
    mov  rbx, rcx
    mov  rcx, [rbx]
    test rcx, rcx
    jz   @F
    xor  edx, edx
    mov  r8d, 8000h                     ; MEM_RELEASE
    call VirtualFree
@@: xor  eax, eax
    mov  [rbx], rax
    mov  [rbx+8], rax
    mov  [rbx+16], rax
    mov  [rbx+24], rax
    add  rsp, 32
    pop  rbx
    ret
hf_buf_free ENDP

hf_buf_init PROC
    jmp  hf_buf_free
hf_buf_init ENDP

hf_buf_append PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    test r12, r12
    jz   ok
    cmp  QWORD PTR [rbx], 0
    jne  have
    xor  ecx, ecx
    mov  rdx, HFB_RESERVE
    mov  r8d, 2000h                     ; MEM_RESERVE
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fail
    mov  [rbx], rax
    mov  rax, HFB_RESERVE
    mov  [rbx+24], rax
have:
    mov  r13, [rbx+8]
    add  r13, r12                       ; needed
    cmp  r13, [rbx+24]
    ja   fail
    cmp  r13, [rbx+16]
    jbe  copy
    mov  rdx, r13                       ; new commit size, rounded up to the grain
    add  rdx, HFB_GRAIN - 1
    and  rdx, NOT (HFB_GRAIN - 1)
    cmp  rdx, [rbx+24]
    jbe  @F
    mov  rdx, [rbx+24]
@@: mov  r14, rdx
    mov  rcx, [rbx]
    add  rcx, [rbx+16]
    sub  rdx, [rbx+16]
    mov  r8d, 1000h                     ; MEM_COMMIT
    mov  r9d, 4
    call VirtualAlloc
    test rax, rax
    jz   fail
    mov  [rbx+16], r14
copy:
    mov  rdi, [rbx]
    add  rdi, [rbx+8]
    mov  rcx, r12
    rep  movsb
    mov  [rbx+8], r13
ok: mov  eax, 1
    jmp  fin
fail:
    xor  eax, eax
fin:
    RESTORE_ALL 28h
    ret
hf_buf_append ENDP
END
