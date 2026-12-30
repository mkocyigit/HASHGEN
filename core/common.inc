; HASHGEN-MASM - shared definitions (included by every module)
; Assemble with:  ml64 /I core /I <outdir> ...

ALGO STRUCT
    aname   QWORD ?     ; UTF-8 display name, unique (e.g. "SHA-256")
    acat    DWORD ?     ; CAT_*
    aout    DWORD ?     ; digest bytes produced by afin (<= OUTSLOT)
    actx    DWORD ?     ; context bytes needed (<= CTXSLOT)
    aflags  DWORD ?     ; AF_*
    ainit   QWORD ?     ; void init  (rcx = ctx)
    aupd    QWORD ?     ; void update(rcx = ctx, rdx = data, r8 = len)   any len, incl. 0
    afin    QWORD ?     ; void final (rcx = ctx, rdx = out)              writes aout bytes
ALGO ENDS

; known-answer test vector: message = vmsg[0..vlen) repeated vrep times
VEC STRUCT
    vname   QWORD ?     ; UTF-8 algorithm name (must match ALGO.aname)
    vmsg    QWORD ?
    vlen    QWORD ?
    vrep    QWORD ?     ; >= 1
    vhex    QWORD ?     ; expected digest, lowercase hex, NUL terminated
VEC ENDS

CAT_CRYPTO   EQU 0      ; modern cryptographic hash
CAT_LEGACY   EQU 1      ; broken / historical cryptographic hash (compatibility only)
CAT_FAST     EQU 2      ; fast non-cryptographic hash
CAT_CHECKSUM EQU 3      ; CRC / checksum
CAT_PASSWORD EQU 4      ; password hashing / KDF / MAC
CAT_SPECIAL  EQU 5      ; special / content-oriented
NCAT         EQU 6

AF_REC   EQU 1          ; recommended (listed first)
AF_TEXT  EQU 2          ; digest is ASCII text (NUL padded), shown as-is instead of hex
AF_HEAVY EQU 4          ; slow by design (KDF), never auto-selected

CTXSLOT  EQU 4096       ; bytes reserved per algorithm context (16-byte aligned)
OUTSLOT  EQU 128        ; bytes reserved per digest
MAXALGO  EQU 384
RESSLOT  EQU 520        ; bytes per hex result (wide chars: 256 hex + NUL)

HF_SSE42  EQU 1
HF_SHANI  EQU 2
HF_AVX2   EQU 4
HF_AVX512 EQU 8         ; AVX-512 F+VL+BW+DQ usable (OS state enabled)
HF_PCLMUL EQU 16
HF_BMI2   EQU 32
HF_AESNI  EQU 64
HF_VAES   EQU 128
HF_VPCLMUL EQU 256

; save all nonvolatile GPRs; frame must be 8 mod 16
SAVE_ALL MACRO frame
    push rbp
    .pushreg rbp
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
    sub  rsp, frame
    .allocstack frame
    .endprolog
ENDM

RESTORE_ALL MACRO frame
    add  rsp, frame
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    pop  rbp
ENDM

EXTERNDEF ALGO_TABLE:ALGO
EXTERNDEF ALGO_COUNT:DWORD
EXTERNDEF ALGO_EN:BYTE          ; per-row enable flag (1 = computed by hf_begin/feed/end)
EXTERNDEF FAM_LIST:QWORD        ; {table, &count, vecs, &nvec} per family
EXTERNDEF FAM_END:QWORD
EXTERNDEF g_cpu:DWORD           ; HF_* feature bits, valid after hf_init
EXTERNDEF hf_init:PROC
EXTERNDEF hf_begin:PROC         ; (ctxArea)
EXTERNDEF hf_feed:PROC          ; (ctxArea, p, n)
EXTERNDEF hf_end:PROC           ; (ctxArea, outArea)
EXTERNDEF hf_tohex:PROC         ; (in, n, wchar* out)
EXTERNDEF hf_tohex8:PROC        ; (in, n, char* out)
EXTERNDEF hf_cpu_features:PROC
EXTERNDEF hf_buf_init:PROC
EXTERNDEF hf_buf_append:PROC
EXTERNDEF hf_buf_free:PROC
EXTERNDEF hf_hash_handle:PROC       ; (hFile, ctxArea, QWORD* done, DWORD* cancel) -> 1 ok / 0 cancelled / -1 error
EXTERNDEF hf_fmt:PROC               ; (ALGO*, digest, wchar* out)  hex, or text if AF_TEXT
EXTERNDEF hf_fmt8:PROC              ; (ALGO*, digest, char* out)
