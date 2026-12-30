; hashgen.exe - HASHGEN-MASM command line (pure MASM x64, no CRT)
;   hashgen --test [name]  known-answer tests of every family (optionally only algorithms whose name starts with [name])
;                       each vector is fed one-shot and in 1 / 37 / 4099 byte chunks
;   hashgen --bench [name] throughput per algorithm (256 MiB)
;   hashgen --list         list registered algorithms
;   hashgen <file>...      hash files with every algorithm
OPTION CASEMAP:NONE
INCLUDE common.inc

EXTERN GetStdHandle:PROC, WriteFile:PROC, ExitProcess:PROC, SetConsoleOutputCP:PROC
EXTERN GetCommandLineW:PROC, CommandLineToArgvW:PROC, lstrcmpW:PROC, lstrcmpA:PROC, lstrlenA:PROC
EXTERN VirtualAlloc:PROC, VirtualFree:PROC, CreateFileW:PROC, ReadFile:PROC, CloseHandle:PROC
EXTERN QueryPerformanceCounter:PROC, QueryPerformanceFrequency:PROC
EXTERN WideCharToMultiByte:PROC, wsprintfA:PROC, CompareStringOrdinal:PROC

IOSZ    EQU 8*1024*1024
BENCHSZ EQU 256*1024*1024

.data
hOut     QWORD 0
ioBuf    QWORD 0
filt     QWORD 0            ; UTF-8 name prefix filter or 0
filtLen  DWORD 0
fails    DWORD 0
zeroCancel DWORD 0
passes   DWORD 0
ALIGN 16
ctxArea  BYTE CTXSLOT DUP(0)
outArea  BYTE OUTSLOT*MAXALGO DUP(0)
.data?
ALIGN 16
bigCtx   BYTE CTXSLOT*MAXALGO DUP(?)
hexBuf   BYTE 600 DUP(?)
line     BYTE 2048 DUP(?)
filt8    BYTE 256 DUP(?)

.const
w_test   WORD '-','-','t','e','s','t',0
w_bench  WORD '-','-','b','e','n','c','h',0
w_list   WORD '-','-','l','i','s','t',0
w_algo   WORD '-','a',0
s_usage  BYTE "HASHGEN-MASM CLI",13,10,"  hashgen --test [ad] | --bench [ad] | --list | [-a ad-öneki] <dosya>...",13,10,0
s_pass   BYTE "[PASS] %-24s len=%u",13,10,0
s_fail   BYTE "[FAIL] %-24s len=%u chunk=%u",13,10,"   got %s",13,10,"   exp %s",13,10,0
s_miss   BYTE "[MISS] %s : kayıtlı algoritma yok",13,10,0
s_sum    BYTE 13,10,"%u geçti, %u başarısız  (%u algoritma kayıtlı)",13,10,0
s_cpu    BYTE "CPU: SSE4.2=%u SHA-NI=%u AVX2=%u AVX-512=%u PCLMUL=%u BMI2=%u AES-NI=%u VAES=%u VPCLMUL=%u",13,10,0
s_bline  BYTE "%-28s %7u MB/s",13,10,0
s_fname  BYTE "%s   (%u MiB, %u MiB/s)",13,10,0
s_ioerr  BYTE "okuma hatası: %s",13,10,0
s_hline  BYTE "  %-28s %s",13,10,0
s_nopen  BYTE "açılamadı: %s",13,10,0
s_lline  BYTE "%3u  %-28s %-9s %4u bit%s",13,10,0
s_rec    BYTE "  (önerilen)",0
s_none   BYTE 0
c0 BYTE "kripto",0
c1 BYTE "eski",0
c2 BYTE "hızlı",0
c3 BYTE "checksum",0
c4 BYTE "parola",0
c5 BYTE "özel",0
ALIGN 8
catNames QWORD OFFSET c0, OFFSET c1, OFFSET c2, OFFSET c3, OFFSET c4, OFFSET c5
chunks   QWORD 0, 1, 37, 4099

.code

print PROC FRAME
    SAVE_ALL 48h
    mov  rbx, rcx
    call lstrlenA
    mov  rcx, hOut
    mov  rdx, rbx
    mov  r8d, eax
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call WriteFile
    RESTORE_ALL 48h
    ret
print ENDP

; eax = 1 if algorithm name (rcx) passes the prefix filter
filter_ok PROC FRAME
    SAVE_ALL 28h
    mov  eax, 1
    mov  rdx, filt
    test rdx, rdx
    jz   fin
    mov  rbx, rcx
    call lstrlenA
    cmp  eax, filtLen
    jb   no
    ; case-insensitive ordinal prefix compare
    mov  rcx, rbx
    mov  edx, filtLen
    xor  r8d, r8d
fl: cmp  r8d, edx
    jae  yes
    movzx eax, BYTE PTR [rbx+r8]
    lea  r10, filt8
    movzx r9d, BYTE PTR [r10+r8]
    cmp  al, 'A'
    jb   @F
    cmp  al, 'Z'
    ja   @F
    or   al, 20h
@@: cmp  r9b, 'A'
    jb   @F
    cmp  r9b, 'Z'
    ja   @F
    or   r9b, 20h
@@: cmp  al, r9b
    jne  no
    inc  r8d
    jmp  fl
yes:
    mov  eax, 1
    jmp  fin
no: xor  eax, eax
fin:
    RESTORE_ALL 28h
    ret
filter_ok ENDP

; run_one(rcx ALGO*, rdx msg, r8 len, r9 chunk(0=one shot)) -> hexBuf
run_one PROC FRAME
    SAVE_ALL 28h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  rdi, r8
    mov  r12, r9
    lea  rcx, ctxArea
    call [rbx].ALGO.ainit
    test r12, r12
    jnz  chunked
    lea  rcx, ctxArea
    mov  rdx, rsi
    mov  r8, rdi
    call [rbx].ALGO.aupd
    jmp  finish
chunked:
    test rdi, rdi
    jz   finish
    mov  r8, r12
    cmp  r8, rdi
    cmova r8, rdi
    mov  r13, r8
    lea  rcx, ctxArea
    mov  rdx, rsi
    call [rbx].ALGO.aupd
    add  rsi, r13
    sub  rdi, r13
    jmp  chunked
finish:
    lea  rcx, ctxArea
    lea  rdx, outArea
    call [rbx].ALGO.afin
    mov  rcx, rbx
    lea  rdx, outArea
    lea  r8, hexBuf
    call hf_fmt8
    RESTORE_ALL 28h
    ret
run_one ENDP

; rax = ALGO* with name rcx, or 0
find_algo PROC FRAME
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
nf: xor  eax, eax
    jmp  fin
found:
    mov  rax, rbx
fin:
    RESTORE_ALL 28h
    ret
find_algo ENDP

; test one VEC (rcx)
test_vec PROC FRAME
    SAVE_ALL 58h
    mov  r12, rcx
    mov  rcx, [r12].VEC.vname
    call filter_ok
    test eax, eax
    jz   fin
    mov  rcx, [r12].VEC.vname
    call find_algo
    test rax, rax
    jnz  have
    inc  fails
    lea  rcx, line
    lea  rdx, s_miss
    mov  r8, [r12].VEC.vname
    call wsprintfA
    lea  rcx, line
    call print
    jmp  fin
have:
    mov  rbx, rax
    ; build message
    mov  rax, [r12].VEC.vlen
    mov  rcx, [r12].VEC.vrep
    test rcx, rcx
    jnz  @F
    inc  rcx
@@: mul  rcx
    mov  r13, rax                       ; total length
    mov  rsi, [r12].VEC.vmsg
    xor  r15d, r15d                     ; allocated buffer
    cmp  QWORD PTR [r12].VEC.vrep, 1
    jbe  built
    xor  ecx, ecx
    lea  rdx, [r13+1]
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    mov  r15, rax
    mov  rdi, rax
    mov  r14, [r12].VEC.vrep
rp: mov  rsi, [r12].VEC.vmsg
    mov  rcx, [r12].VEC.vlen
    rep  movsb
    dec  r14
    jnz  rp
    mov  rsi, r15
built:
    xor  r14d, r14d                     ; chunk index
ck: cmp  r14d, 4
    jae  allok
    lea  rax, chunks
    mov  r9, [rax+r14*8]
    cmp  r9, 1
    jne  @F
    cmp  r13, 200000                    ; byte-by-byte only for small inputs
    ja   cnext
@@: mov  [rsp+50h], r9
    mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, r13
    call run_one
    lea  rcx, hexBuf
    mov  rdx, [r12].VEC.vhex
    call lstrcmpA
    test eax, eax
    jnz  bad
cnext:
    inc  r14d
    jmp  ck
allok:
    inc  passes
    lea  rcx, line
    lea  rdx, s_pass
    mov  r8, [rbx].ALGO.aname
    mov  r9, r13
    call wsprintfA
    jmp  out1
bad:
    inc  fails
    lea  rcx, line
    lea  rdx, s_fail
    mov  r8, [rbx].ALGO.aname
    mov  r9, r13
    mov  rax, [rsp+50h]
    mov  [rsp+32], rax
    lea  rax, hexBuf
    mov  [rsp+40], rax
    mov  rax, [r12].VEC.vhex
    mov  [rsp+48], rax
    call wsprintfA
out1:
    lea  rcx, line
    call print
    test r15, r15
    jz   fin
    mov  rcx, r15
    xor  edx, edx
    mov  r8d, 8000h
    call VirtualFree
fin:
    RESTORE_ALL 58h
    ret
test_vec ENDP

selftest PROC FRAME
    SAVE_ALL 28h
    lea  r12, FAM_LIST
fam:
    lea  rax, FAM_END
    cmp  r12, rax
    jae  done
    mov  rsi, [r12+16]                  ; vecs
    mov  rax, [r12+24]
    mov  r13d, [rax]                    ; nvec
vl: test r13d, r13d
    jz   fnext
    mov  rcx, rsi
    call test_vec
    add  rsi, SIZEOF VEC
    dec  r13d
    jmp  vl
fnext:
    add  r12, 32
    jmp  fam
done:
    lea  rcx, line
    lea  rdx, s_sum
    mov  r8d, passes
    mov  r9d, fails
    mov  eax, ALGO_COUNT
    mov  [rsp+32], rax
    call wsprintfA
    lea  rcx, line
    call print
    xor  eax, eax
    cmp  fails, 0
    je   @F
    mov  eax, 1
@@: RESTORE_ALL 28h
    ret
selftest ENDP

list_algos PROC FRAME
    SAVE_ALL 38h
    lea  rbx, ALGO_TABLE
    xor  r12d, r12d
lp: cmp  r12d, ALGO_COUNT
    jae  fin
    lea  rcx, line
    lea  rdx, s_lline
    lea  r8d, [r12+1]
    mov  r9, [rbx].ALGO.aname
    mov  eax, [rbx].ALGO.acat
    lea  r10, catNames
    mov  rax, [r10+rax*8]
    mov  [rsp+32], rax
    mov  eax, [rbx].ALGO.aout
    shl  eax, 3
    mov  [rsp+40], rax
    lea  rax, s_none
    test [rbx].ALGO.aflags, AF_REC
    jz   @F
    lea  rax, s_rec
@@: mov  [rsp+48], rax
    call wsprintfA
    lea  rcx, line
    call print
    add  rbx, SIZEOF ALGO
    inc  r12d
    jmp  lp
fin:
    RESTORE_ALL 38h
    ret
list_algos ENDP

bench PROC FRAME
    SAVE_ALL 78h
    mov  eax, g_cpu
    lea  rcx, line
    lea  rdx, s_cpu
    mov  r8d, eax
    and  r8d, 1
    mov  r9d, eax
    shr  r9d, 1
    and  r9d, 1
    xor  r10d, r10d
    mov  r11d, 2
bits:
    mov  edx, eax
    mov  ecx, r11d
    shr  edx, cl
    and  edx, 1
    mov  [rsp+32+r10*8], rdx
    inc  r10d
    inc  r11d
    cmp  r11d, 9
    jb   bits
    lea  rcx, line
    lea  rdx, s_cpu
    call wsprintfA
    lea  rcx, line
    call print

    xor  ecx, ecx
    mov  edx, BENCHSZ
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    mov  r14, rax
    xor  ecx, ecx
fill:
    mov  eax, ecx
    imul eax, 131
    mov  edx, ecx
    shr  edx, 9
    add  eax, edx
    mov  [r14+rcx], al
    inc  ecx
    cmp  ecx, BENCHSZ
    jb   fill

    lea  rcx, [rsp+60h]
    call QueryPerformanceFrequency
    lea  rbx, ALGO_TABLE
    mov  r12d, ALGO_COUNT
bloop:
    test r12d, r12d
    jz   bdone
    mov  rcx, [rbx].ALGO.aname
    call filter_ok
    test eax, eax
    jz   bnext
    lea  rcx, [rsp+68h]
    call QueryPerformanceCounter
    mov  rcx, rbx
    mov  rdx, r14
    mov  r8d, BENCHSZ
    xor  r9d, r9d
    call run_one
    lea  rcx, [rsp+70h]
    call QueryPerformanceCounter
    mov  rcx, [rsp+70h]
    sub  rcx, [rsp+68h]
    jnz  @F
    inc  rcx
@@: mov  rax, BENCHSZ / 1048576
    mul  QWORD PTR [rsp+60h]
    div  rcx
    mov  r9, rax
    lea  rcx, line
    lea  rdx, s_bline
    mov  r8, [rbx].ALGO.aname
    call wsprintfA
    lea  rcx, line
    call print
bnext:
    add  rbx, SIZEOF ALGO
    dec  r12d
    jmp  bloop
bdone:
    RESTORE_ALL 78h
    ret
bench ENDP

; hash_file(rcx = wide path)
hash_file PROC FRAME
    SAVE_ALL 448h                       ; [rsp+40h] bytes read, [rsp+48h] utf8 path (1000)
    mov  r12, rcx
    mov  ecx, 65001
    xor  edx, edx
    mov  r8, r12
    mov  r9d, -1
    lea  rax, [rsp+48h]
    mov  [rsp+32], rax
    mov  QWORD PTR [rsp+40], 1000
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    call WideCharToMultiByte
    mov  rcx, r12
    mov  edx, 80000000h
    mov  r8d, 1
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 3
    mov  QWORD PTR [rsp+40], 08000000h
    mov  QWORD PTR [rsp+48], 0
    call CreateFileW
    cmp  rax, -1
    jne  opened
    lea  rcx, line
    lea  rdx, s_nopen
    lea  r8, [rsp+48h]
    call wsprintfA
    lea  rcx, line
    call print
    jmp  fin
opened:
    mov  r13, rax
    lea  rcx, [rsp+438h]
    call QueryPerformanceCounter
    mov  rcx, r13
    lea  rdx, bigCtx
    lea  r8, [rsp+40h]
    lea  r9, zeroCancel
    call hf_hash_handle
    mov  r15d, eax
    lea  rcx, [rsp+440h]
    call QueryPerformanceCounter
    mov  rcx, r13
    call CloseHandle
    cmp  r15d, 1
    je   eof
    lea  rcx, line
    lea  rdx, s_ioerr
    lea  r8, [rsp+48h]
    call wsprintfA
    lea  rcx, line
    call print
    jmp  fin
eof:
    lea  rcx, bigCtx
    lea  rdx, outArea
    call hf_end
    lea  rcx, [rsp+430h]
    call QueryPerformanceFrequency
    mov  rcx, [rsp+440h]
    sub  rcx, [rsp+438h]
    jnz  @F
    inc  rcx
@@: mov  rax, [rsp+40h]
    mul  QWORD PTR [rsp+430h]
    div  rcx
    shr  rax, 20                        ; MiB/s
    mov  [rsp+32], rax
    mov  r9, [rsp+40h]
    shr  r9, 20
    lea  rcx, line
    lea  rdx, s_fname
    lea  r8, [rsp+48h]
    call wsprintfA
    lea  rcx, line
    call print
    lea  rbx, ALGO_TABLE
    lea  rsi, outArea
    lea  rdi, ALGO_EN
    mov  r14d, ALGO_COUNT
pl: test r14d, r14d
    jz   fin
    cmp  BYTE PTR [rdi], 0
    je   pnext
    mov  rcx, rbx
    mov  rdx, rsi
    lea  r8, hexBuf
    call hf_fmt8
    lea  rcx, line
    lea  rdx, s_hline
    mov  r8, [rbx].ALGO.aname
    lea  r9, hexBuf
    call wsprintfA
    lea  rcx, line
    call print
pnext:
    add  rbx, SIZEOF ALGO
    add  rsi, OUTSLOT
    inc  rdi
    dec  r14d
    jmp  pl
fin:
    RESTORE_ALL 448h
    ret
hash_file ENDP

; set filter from argv[2] if present (rbx = argv, r12d = argc)
set_filter PROC FRAME
    SAVE_ALL 48h
    cmp  edx, 3
    jb   fin
    mov  r8, [rcx+16]
    mov  ecx, 65001
    xor  edx, edx
    mov  r9d, -1
    lea  rax, filt8
    mov  [rsp+32], rax
    mov  QWORD PTR [rsp+40], 255
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    call WideCharToMultiByte
    dec  eax
    mov  filtLen, eax
    lea  rax, filt8
    mov  filt, rax
fin:
    RESTORE_ALL 48h
    ret
set_filter ENDP

start PROC FRAME
    SAVE_ALL 48h
    mov  ecx, 65001
    call SetConsoleOutputCP
    mov  ecx, -11
    call GetStdHandle
    mov  hOut, rax
    call hf_init
    xor  ecx, ecx
    mov  edx, IOSZ
    mov  r8d, 3000h
    mov  r9d, 4
    call VirtualAlloc
    mov  ioBuf, rax

    call GetCommandLineW
    mov  rcx, rax
    lea  rdx, [rsp+40h]
    call CommandLineToArgvW
    mov  rbx, rax
    mov  r12d, DWORD PTR [rsp+40h]
    cmp  r12d, 2
    jge  haveargs
    lea  rcx, s_usage
    call print
    xor  ecx, ecx
    call ExitProcess
haveargs:
    mov  rcx, rbx
    mov  edx, r12d
    call set_filter
    mov  rcx, [rbx+8]
    lea  rdx, w_test
    call lstrcmpW
    test eax, eax
    jnz  @F
    call selftest
    mov  ecx, eax
    call ExitProcess
@@: mov  rcx, [rbx+8]
    lea  rdx, w_bench
    call lstrcmpW
    test eax, eax
    jnz  @F
    call bench
    xor  ecx, ecx
    call ExitProcess
@@: mov  rcx, [rbx+8]
    lea  rdx, w_list
    call lstrcmpW
    test eax, eax
    jnz  files
    call list_algos
    xor  ecx, ecx
    call ExitProcess
files:
    mov  r13d, 1
    mov  rcx, [rbx+8]
    lea  rdx, w_algo
    call lstrcmpW
    test eax, eax
    jnz  nofilt
    mov  r13d, 3                        ; hashgen -a <prefix> files...
    xor  esi, esi
en: cmp  esi, ALGO_COUNT
    jae  fl0
    mov  eax, esi
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  rcx, [rcx+rax].ALGO.aname
    call filter_ok
    lea  rcx, ALGO_EN
    mov  [rcx+rsi], al
    inc  esi
    jmp  en
nofilt:
    mov  filt, 0
fl0:
    cmp  r13d, r12d
    jge  fdone
fl: mov  rcx, [rbx+r13*8]
    call hash_file
    inc  r13d
    cmp  r13d, r12d
    jl   fl
fdone:
    xor  ecx, ecx
    call ExitProcess
start ENDP

END
