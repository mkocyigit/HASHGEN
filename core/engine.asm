; HASHGEN-MASM - parallel file hashing engine
;
; eax = hf_hash_handle(rcx = hFile, rdx = ctxArea, r8 = QWORD* bytesDone, r9 = DWORD* cancel)
;        1 = finished (call hf_end afterwards), 0 = cancelled, -1 = I/O error
;
; The file is memory-mapped in windows of EWIN bytes; the next window is mapped and prefetched
; while the current one is hashed. Inside a window every enabled algorithm is one task; all
; threads (the caller + helpers, one per logical CPU, capped by the task count) grab tasks with
; lock xadd. A synchronization barrier separates windows so every algorithm sees its data in order.
OPTION CASEMAP:NONE
INCLUDE common.inc

PUBLIC hf_hash_handle

EXTERN GetFileSizeEx:PROC, CreateFileMappingW:PROC, MapViewOfFile:PROC, UnmapViewOfFile:PROC
EXTERN CloseHandle:PROC, CreateThread:PROC, WaitForMultipleObjects:PROC
EXTERN GetActiveProcessorCount:PROC, InitializeSynchronizationBarrier:PROC
EXTERN EnterSynchronizationBarrier:PROC, DeleteSynchronizationBarrier:PROC
EXTERN PrefetchVirtualMemory:PROC, GetCurrentProcess:PROC

EWIN     EQU 16*1024*1024
EMAXTHR  EQU 64

.data
ALIGN 16
e_next   DWORD 0                        ; next task index (own cache line)
         DWORD 15 DUP(0)
e_ntask  DWORD 0
e_quit   DWORD 0
e_ctx    QWORD 0
e_view   QWORD 0
e_len    QWORD 0
ALIGN 16
e_bar    BYTE 64 DUP(0)                 ; SYNCHRONIZATION_BARRIER (32 bytes used)
e_thr    QWORD EMAXTHR DUP(0)
e_tasks  DWORD MAXALGO DUP(0)

.code

; run tasks of the current window until none are left
e_run_tasks PROC FRAME
    SAVE_ALL 28h
lp: mov  eax, 1
    lock xadd e_next, eax
    cmp  eax, e_ntask
    jae  fin
    lea  rcx, e_tasks
    mov  eax, [rcx+rax*4]               ; algorithm index
    mov  ebx, eax
    imul eax, SIZEOF ALGO
    lea  rsi, ALGO_TABLE
    add  rsi, rax
    mov  rcx, rbx
    imul rcx, CTXSLOT
    add  rcx, e_ctx
    mov  rdx, e_view
    mov  r8, e_len
    call [rsi].ALGO.aupd
    jmp  lp
fin:
    RESTORE_ALL 28h
    ret
e_run_tasks ENDP

e_barrier PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    lea  rcx, e_bar
    xor  edx, edx
    call EnterSynchronizationBarrier
    add  rsp, 40
    ret
e_barrier ENDP

; helper thread
e_worker PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
lp: call e_barrier                      ; window start
    cmp  e_quit, 0
    jne  fin
    call e_run_tasks
    call e_barrier                      ; window end
    jmp  lp
fin:
    xor  eax, eax
    add  rsp, 40
    ret
e_worker ENDP

; rax = mapped + prefetched view (rcx = hMap, rdx = offset, r8 = length) or 0
e_map PROC FRAME
    SAVE_ALL 58h
    mov  r12, r8
    mov  r9, rdx
    shr  rdx, 32
    mov  r8d, r9d                       ; offset low
    mov  r9d, edx
    mov  edx, 4                         ; FILE_MAP_READ
    xchg r8d, r9d                       ; r8 = high, r9 = low
    mov  [rsp+32], r12
    call MapViewOfFile
    mov  rbx, rax
    test rax, rax
    jz   fin
    mov  [rsp+40h], rbx                 ; WIN32_MEMORY_RANGE_ENTRY {va, size}
    mov  [rsp+48h], r12
    call GetCurrentProcess
    mov  rcx, rax
    mov  edx, 1
    lea  r8, [rsp+40h]
    xor  r9d, r9d
    call PrefetchVirtualMemory
fin:
    mov  rax, rbx
    RESTORE_ALL 58h
    ret
e_map ENDP

hf_hash_handle PROC FRAME
    SAVE_ALL 68h                        ; [rsp+40h] file size, [rsp+48h] hMap, [rsp+50h] nthreads-1
    mov  r12, rcx                       ; hFile
    mov  e_ctx, rdx
    mov  r13, r8                        ; pDone
    mov  r14, r9                        ; pCancel
    mov  QWORD PTR [r13], 0

    ; task list = enabled algorithms
    xor  eax, eax
    xor  ecx, ecx
    lea  rdx, ALGO_EN
    lea  r8, e_tasks
tl: cmp  ecx, ALGO_COUNT
    jae  tdone
    cmp  BYTE PTR [rdx+rcx], 0
    je   @F
    mov  [r8+rax*4], ecx
    inc  eax
@@: inc  ecx
    jmp  tl
tdone:
    mov  e_ntask, eax
    mov  e_quit, 0

    mov  rcx, e_ctx
    call hf_begin

    mov  rcx, r12
    lea  rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz   ioerr
    mov  rax, [rsp+40h]
    test rax, rax
    jz   done_ok                        ; empty file: nothing to feed
    cmp  e_ntask, 0
    je   done_ok

    mov  rcx, r12
    xor  edx, edx
    mov  r8d, 2                         ; PAGE_READONLY
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 0
    mov  QWORD PTR [rsp+40], 0
    call CreateFileMappingW
    test rax, rax
    jz   ioerr
    mov  [rsp+48h], rax

    ; thread count
    mov  ecx, 0FFFFh                    ; ALL_PROCESSOR_GROUPS
    call GetActiveProcessorCount
    cmp  eax, e_ntask
    jbe  @F
    mov  eax, e_ntask
@@: cmp  eax, EMAXTHR
    jbe  @F
    mov  eax, EMAXTHR
@@: cmp  eax, 1
    jge  @F
    mov  eax, 1
@@: mov  ebx, eax                       ; total threads
    lea  rcx, e_bar
    mov  edx, ebx
    mov  r8d, -1
    call InitializeSynchronizationBarrier
    lea  eax, [rbx-1]
    mov  [rsp+50h], rax
    xor  esi, esi
ct: cmp  esi, [rsp+50h]
    jae  ctdone
    xor  ecx, ecx
    xor  edx, edx
    lea  r8, e_worker
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 0
    mov  QWORD PTR [rsp+40], 0
    call CreateThread
    lea  rcx, e_thr
    mov  [rcx+rsi*8], rax
    inc  esi
    jmp  ct
ctdone:

    ; first window
    xor  r15d, r15d                     ; offset of the current window
    mov  rcx, [rsp+48h]
    xor  edx, edx
    mov  r8, [rsp+40h]
    cmp  r8, EWIN
    jbe  @F
    mov  r8d, EWIN
@@: mov  rdi, r8                        ; current length
    call e_map
    mov  rsi, rax                       ; current view
    test rsi, rsi
    jz   stop_err

win:
    mov  rax, r14
    cmp  DWORD PTR [rax], 0
    jne  stop_cancel
    ; map + prefetch the next window
    xor  ebx, ebx                       ; next view
    xor  ebp, ebp                       ; next length
    lea  rdx, [r15+rdi]
    mov  rax, [rsp+40h]
    sub  rax, rdx
    jz   @F
    cmp  rax, EWIN
    jbe  nlen
    mov  eax, EWIN
nlen:
    mov  rbp, rax
    mov  rcx, [rsp+48h]
    mov  r8, rbp
    call e_map
    mov  rbx, rax
    test rbx, rbx
    jz   stop_err_cur
@@:
    mov  e_view, rsi
    mov  e_len, rdi
    mov  e_next, 0
    call e_barrier
    call e_run_tasks
    call e_barrier
    mov  rcx, rsi
    call UnmapViewOfFile
    add  r15, rdi
    mov  [r13], r15
    test rbx, rbx
    jz   finished
    mov  rsi, rbx
    mov  rdi, rbp
    jmp  win

finished:
    mov  ebx, 1
    jmp  shutdown
stop_err_cur:
    mov  rcx, rsi
    call UnmapViewOfFile
stop_err:
    mov  ebx, -1
    jmp  shutdown
stop_cancel:
    mov  rcx, rsi
    call UnmapViewOfFile
    xor  ebx, ebx
shutdown:
    mov  e_quit, 1
    call e_barrier                      ; releases helpers waiting at "window start"
    mov  rcx, [rsp+50h]
    test ecx, ecx
    jz   nothr
    lea  rdx, e_thr
    mov  r8d, 1
    mov  r9d, -1
    call WaitForMultipleObjects
    xor  esi, esi
cl_: cmp  esi, [rsp+50h]
    jae  nothr
    lea  rcx, e_thr
    mov  rcx, [rcx+rsi*8]
    call CloseHandle
    inc  esi
    jmp  cl_
nothr:
    lea  rcx, e_bar
    call DeleteSynchronizationBarrier
    mov  rcx, [rsp+48h]
    call CloseHandle
    mov  eax, ebx
    jmp  fin
done_ok:
    mov  eax, 1
    jmp  fin
ioerr:
    mov  eax, -1
fin:
    RESTORE_ALL 68h
    ret
hf_hash_handle ENDP
END
