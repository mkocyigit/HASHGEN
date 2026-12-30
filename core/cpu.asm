; HASHGEN-MASM - CPU feature detection (checks OS-enabled AVX/AVX-512 state via XGETBV)
OPTION CASEMAP:NONE
INCLUDE common.inc

.code
hf_cpu_features PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog
    xor  esi, esi
    mov  eax, 1
    xor  ecx, ecx
    cpuid
    mov  r8d, ecx                       ; leaf1 ecx
    bt   r8d, 20
    jnc  @F
    or   esi, HF_SSE42
@@: bt   r8d, 1
    jnc  @F
    or   esi, HF_PCLMUL
@@: bt   r8d, 25
    jnc  @F
    or   esi, HF_AESNI
@@: xor  r9d, r9d                       ; XCR0
    bt   r8d, 27                        ; OSXSAVE
    jnc  @F
    xor  ecx, ecx
    xgetbv
    mov  r9d, eax
@@: xor  eax, eax
    cpuid
    cmp  eax, 7
    jb   fin
    mov  eax, 7
    xor  ecx, ecx
    cpuid
    bt   ebx, 29
    jnc  @F
    or   esi, HF_SHANI
@@: bt   ebx, 8
    jnc  @F
    or   esi, HF_BMI2
@@: mov  eax, r9d
    and  eax, 6
    cmp  eax, 6                         ; XMM+YMM state enabled
    jne  fin
    bt   ebx, 5
    jnc  @F
    or   esi, HF_AVX2
@@: bt   ecx, 9
    jnc  @F
    or   esi, HF_VAES
@@: bt   ecx, 10
    jnc  @F
    or   esi, HF_VPCLMUL
@@: mov  eax, r9d
    and  eax, 0E6h
    cmp  eax, 0E6h                      ; opmask + ZMM state enabled
    jne  fin
    mov  eax, ebx
    and  eax, 0C0030000h                ; F(16) DQ(17) BW(30) VL(31)
    cmp  eax, 0C0030000h
    jne  fin
    or   esi, HF_AVX512
fin:
    mov  eax, esi
    pop  rsi
    pop  rbx
    ret
hf_cpu_features ENDP
END
