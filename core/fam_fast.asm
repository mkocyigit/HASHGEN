; HASHGEN-MASM family: fast  (fast non-cryptographic hashes)
;
; Output convention (docs/CONTRACT.md): integer results are written big-endian; 128-bit integer
; results high 64 bits first (XXH3-128 canonical form is the same). Algorithms whose reference
; prints a byte string (SipHash, HalfSipHash, MetroHash) are written as those bytes.
; Streaming algorithms use a block buffer inside the ctx; one-shot-only algorithms buffer the
; message with HFBUF (util.asm) and hash in final.
;
; Fixed parameters (see also the comment on each table row):
;   all seeds 0; SipHash key = bytes 00..0F; HighwayHash key = reference test key 00..1F;
;   rapidhash = rapidhash_withSeed(p, n, 0) (NOT rapidhash(), whose default seed is
;   0xbdd89aa982704029); t1ha0 = t1ha0_32le (portable); FarmHash64/32 = Fingerprint64/32;
;   MUM = v3 with exact 128-bit products (what 64-bit GCC/Clang targets compute);
;   aHash = fallback AHasher from RandomState::with_seeds(0,0,0,0), Hasher::write + finish.
; Test vectors (fast_vecs.inc) were produced with independent C ports that first reproduce each
; project's published vectors (xxHash sanity table, SipHash vectors.h, HighwayHash tests,
; CityHash/FarmHash self tests, t1ha selfcheck tables, komihash README, smhasher
; verification values, ...).
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC fast_table, fast_count, fast_vecs, fast_nvec

;------------------------------------------------------------------------------ shared macros
; Generic block-streaming update:  name(rcx=ctx, rdx=p, r8=len)
;   blk(rcx=ctx, rdx=p, r8=nblocks>0) processes whole blocks, BS = 1 shl SH (SH = 0: any BS, divides)
;   bufo/leno/toto: ctx offsets of the block buffer, buffered byte count, total length
;   lazy=1 keeps the last full block buffered until more data arrives (final needs it)
;   keepo<>0: after direct block processing, copy the 64 bytes preceding the tail to ctx+keepo
FAST_UPD MACRO name, blk, BS, SH, bufo, leno, toto, lazy, keepo
name PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rsi, rdx
    mov  r12, r8
    add  QWORD PTR [rbx+toto], r8
    mov  rax, [rbx+leno]
    test rax, rax
    jz   direct
    mov  ecx, BS
    sub  rcx, rax
    cmp  rcx, r12
    cmova rcx, r12
    lea  rdi, [rbx+bufo+rax]
    add  [rbx+leno], rcx
    sub  r12, rcx
    rep  movsb
    cmp  QWORD PTR [rbx+leno], BS
    jb   done
  IF lazy
    test r12, r12
    jz   done
  ENDIF
    mov  rcx, rbx
    lea  rdx, [rbx+bufo]
    mov  r8d, 1
    call blk
    mov  QWORD PTR [rbx+leno], 0
direct:
  IF lazy
    test r12, r12
    jz   done
    lea  r8, [r12-1]
  ELSE
    mov  r8, r12
  ENDIF
  IF SH
    shr  r8, SH
    jz   tail
    mov  rdi, r8
    shl  rdi, SH
  ELSE
    mov  rax, r8
    xor  edx, edx
    mov  ecx, BS
    div  rcx
    mov  r8, rax
    test rax, rax
    jz   tail
    imul rdi, rax, BS
  ENDIF
    mov  rcx, rbx
    mov  rdx, rsi
    call blk
    add  rsi, rdi
    sub  r12, rdi
  IF keepo
    movdqu xmm0, [rsi-64]
    movdqu xmm1, [rsi-48]
    movdqu xmm2, [rsi-32]
    movdqu xmm3, [rsi-16]
    movdqu [rbx+keepo], xmm0
    movdqu [rbx+keepo+16], xmm1
    movdqu [rbx+keepo+32], xmm2
    movdqu [rbx+keepo+48], xmm3
  ENDIF
tail:
    lea  rdi, [rbx+bufo]
    mov  rcx, r12
    rep  movsb
    mov  [rbx+leno], r12
done:
    add  rsp, 40
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
name ENDP
ENDM

; One-shot wrapper final for HFBUF-buffered algorithms (ctx+0 = HFBUF; the row uses
; hf_buf_init / hf_buf_append directly as init / update).
;   core(rcx=p, rdx=len) -> rax (64/32-bit) or rax=low64, rdx=high64 (128-bit)
;   kind: 32 / 64 (big-endian), 128 (big-endian, high first), 64LE, 128LE (byte order of the
;   little-endian words lo,hi as the reference prints them)
FAST_ONESHOT MACRO name, core, kind
name PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rbx, rcx
    mov  rdi, rdx
    mov  rcx, [rbx]
    mov  rdx, [rbx+8]
    test rcx, rcx
    jnz  @F
    lea  rcx, fast_zero
@@: call core
  IF kind EQ 32
    bswap eax
    mov  [rdi], eax
  ELSEIF kind EQ 64
    bswap rax
    mov  [rdi], rax
  ELSEIF kind EQ 128
    bswap rax
    bswap rdx
    mov  [rdi], rdx
    mov  [rdi+8], rax
  ELSEIF kind EQ 640
    mov  [rdi], rax
  ELSE
    mov  [rdi], rax
    mov  [rdi+8], rdx
  ENDIF
    mov  rcx, rbx
    call hf_buf_free
    add  rsp, 40
    pop  rdi
    pop  rbx
    ret
name ENDP
ENDM
K_64LE  EQU 640
K_128LE EQU 1280

.const
ALIGN 16
fast_zero BYTE 64 DUP (0)

INCLUDE fast_xxh.inc
INCLUDE fast_murmur.inc

INCLUDE fast_sip.inc
INCLUDE fast_wy.inc
INCLUDE fast_spooky.inc
INCLUDE fast_hh.inc
INCLUDE fast_city.inc
INCLUDE fast_t1ha.inc
INCLUDE fast_meow.inc
;------------------------------------------------------------------------------ table
.const
fn_xxh32   BYTE "xxHash32",0
fn_xxh64   BYTE "xxHash64",0
fn_xxh3    BYTE "XXH3-64",0
fn_xxh128  BYTE "XXH3-128",0
fn_mm1     BYTE "MurmurHash1",0
fn_mm2     BYTE "MurmurHash2",0
fn_mm2a    BYTE "MurmurHash2A",0
fn_mm64a   BYTE "MurmurHash64A",0
fn_mm3a    BYTE "MurmurHash3 x86_32",0
fn_mm3b    BYTE "MurmurHash3 x86_128",0
fn_mm3c    BYTE "MurmurHash3 x64_128",0
fn_sip24 BYTE "SipHash-2-4",0
fn_sip13 BYTE "SipHash-1-3",0
fn_hsip BYTE "HalfSipHash-2-4",0
fn_sea BYTE "SeaHash",0
fn_wy BYTE "wyhash",0
fn_rapid BYTE "rapidhash",0
fn_komi BYTE "komihash",0
fn_mum BYTE "MUM hash",0
fn_pengy BYTE "PengyHash",0
fn_fh32 BYTE "FastHash32",0
fn_fh64 BYTE "FastHash64",0
fn_ahash BYTE "aHash (fallback)",0
fn_sp32 BYTE "SpookyHash32",0
fn_sp64 BYTE "SpookyHash64",0
fn_sp128 BYTE "SpookyHash128",0
fn_m64 BYTE "MetroHash64",0
fn_m128 BYTE "MetroHash128",0
fn_hh64 BYTE "HighwayHash-64",0
fn_hh128 BYTE "HighwayHash-128",0
fn_hh256 BYTE "HighwayHash-256",0
fn_city32 BYTE "CityHash32",0
fn_city64 BYTE "CityHash64",0
fn_city128 BYTE "CityHash128",0
fn_farm64 BYTE "FarmHash64",0
fn_farm32 BYTE "FarmHash32",0
fn_t1ha0 BYTE "t1ha0",0
fn_t1ha1 BYTE "t1ha1",0
fn_t1ha2 BYTE "t1ha2",0
fn_meow BYTE "MeowHash",0

ALIGN 8
fast_table LABEL BYTE
ALGO <OFFSET fn_xxh32,  CAT_FAST, 4,  48,   0, OFFSET fast_xxh32_init, OFFSET fast_xxh32_upd, OFFSET fast_xxh32_fin>   ; seed 0
ALGO <OFFSET fn_xxh64,  CAT_FAST, 8,  80,   0, OFFSET fast_xxh64_init, OFFSET fast_xxh64_upd, OFFSET fast_xxh64_fin>   ; seed 0
ALGO <OFFSET fn_xxh3,   CAT_FAST, 8,  1152, 0, OFFSET fast_x3_init, OFFSET fast_x3_upd, OFFSET fast_x3_64_fin>         ; seed 0, default secret
ALGO <OFFSET fn_xxh128, CAT_FAST, 16, 1152, 0, OFFSET fast_x3_init, OFFSET fast_x3_upd, OFFSET fast_x3_128_fin>        ; canonical (high64 first)
ALGO <OFFSET fn_mm1,   CAT_FAST, 4,  32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_mm1_fin>      ; seed 0, one-shot
ALGO <OFFSET fn_mm2,   CAT_FAST, 4,  32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_mm2_fin>      ; seed 0, one-shot
ALGO <OFFSET fn_mm2a,  CAT_FAST, 4,  32, 0, OFFSET fast_mm2a_init, OFFSET fast_mm2a_upd, OFFSET fast_mm2a_fin>   ; seed 0
ALGO <OFFSET fn_mm64a, CAT_FAST, 8,  32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_mm64a_fin>    ; seed 0, one-shot
ALGO <OFFSET fn_mm3a,  CAT_FAST, 4,  32, 0, OFFSET fast_mm3_init32, OFFSET fast_mm3a_upd, OFFSET fast_mm3a_fin>  ; seed 0
ALGO <OFFSET fn_mm3b,  CAT_FAST, 16, 48, 0, OFFSET fast_mm3_init32, OFFSET fast_mm3b_upd, OFFSET fast_mm3b_fin>  ; seed 0, h4..h1 big-endian
ALGO <OFFSET fn_mm3c,  CAT_FAST, 16, 48, 0, OFFSET fast_mm3_init32, OFFSET fast_mm3c_upd, OFFSET fast_mm3c_fin>  ; seed 0, h2,h1 big-endian
ALGO <OFFSET fn_sip24, CAT_FAST, 8, 64, 0, OFFSET fast_sip_init, OFFSET fast_sip24_upd, OFFSET fast_sip24_fin>   ; key 000102..0F, LE output bytes
ALGO <OFFSET fn_sip13, CAT_FAST, 8, 64, 0, OFFSET fast_sip_init, OFFSET fast_sip13_upd, OFFSET fast_sip13_fin>   ; key 000102..0F, LE output bytes
ALGO <OFFSET fn_hsip, CAT_FAST, 4, 48, 0, OFFSET fast_hsip_init, OFFSET fast_hsip_upd, OFFSET fast_hsip_fin>   ; key 00010203 04050607, LE output bytes
ALGO <OFFSET fn_sea, CAT_FAST, 8, 80, 0, OFFSET fast_sea_init, OFFSET fast_sea_upd, OFFSET fast_sea_fin>   ; default seeds
ALGO <OFFSET fn_wy, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_wy_fin>   ; final4, seed 0, default secret, one-shot
ALGO <OFFSET fn_rapid, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_rapid_fin>   ; v1, rapidhash_withSeed(p,n,0), one-shot
ALGO <OFFSET fn_komi, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_komi_fin>   ; v5, seed 0, one-shot
ALGO <OFFSET fn_mum, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_mum_fin>   ; mum-hash v3, seed 0, one-shot
ALGO <OFFSET fn_pengy, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_pengy_fin>   ; v0.2, seed 0, one-shot
ALGO <OFFSET fn_fh32, CAT_FAST, 4, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_fh32_fin>   ; seed 0, one-shot
ALGO <OFFSET fn_fh64, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_fh64_fin>   ; seed 0, one-shot
ALGO <OFFSET fn_ahash, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_ah_fin>   ; fixed keys = PI2 (with_seeds(0,0,0,0)), write+finish
ALGO <OFFSET fn_sp32, CAT_FAST, 4, 320, 0, OFFSET fast_sp_init, OFFSET fast_sp_upd, OFFSET fast_sp32_fin>   ; V2, seeds 0 (low 32 bits of hash1)
ALGO <OFFSET fn_sp64, CAT_FAST, 8, 320, 0, OFFSET fast_sp_init, OFFSET fast_sp_upd, OFFSET fast_sp64_fin>   ; V2, seed 0
ALGO <OFFSET fn_sp128, CAT_FAST, 16, 320, 0, OFFSET fast_sp_init, OFFSET fast_sp_upd, OFFSET fast_sp128_fin>   ; V2, seeds 0, hash2 then hash1 big-endian
ALGO <OFFSET fn_m64, CAT_FAST, 8, 80, 0, OFFSET fast_m64_init, OFFSET fast_m64_upd, OFFSET fast_m64_fin>   ; seed 0, reference byte output (LE)
ALGO <OFFSET fn_m128, CAT_FAST, 16, 80, 0, OFFSET fast_m128_init, OFFSET fast_m128_upd, OFFSET fast_m128_fin>   ; seed 0, reference byte output (LE v0,v1)
ALGO <OFFSET fn_hh64, CAT_FAST, 8, 176, 0, OFFSET fast_hh_init, OFFSET fast_hh_upd, OFFSET fast_hh64_fin>   ; reference test key 00..1F
ALGO <OFFSET fn_hh128, CAT_FAST, 16, 176, 0, OFFSET fast_hh_init, OFFSET fast_hh_upd, OFFSET fast_hh128_fin>   ; test key, hash[1],hash[0] big-endian
ALGO <OFFSET fn_hh256, CAT_FAST, 32, 176, 0, OFFSET fast_hh_init, OFFSET fast_hh_upd, OFFSET fast_hh256_fin>   ; test key, hash[3..0] big-endian
ALGO <OFFSET fn_city32, CAT_FAST, 4, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_city32_fin>   ; v1.1, one-shot
ALGO <OFFSET fn_city64, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_city64_fin>   ; v1.1, one-shot
ALGO <OFFSET fn_city128, CAT_FAST, 16, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_city128_fin>   ; v1.1, high64 then low64, one-shot
ALGO <OFFSET fn_farm64, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_farm64_fin>   ; Fingerprint64 = farmhashna::Hash64, one-shot
ALGO <OFFSET fn_farm32, CAT_FAST, 4, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_farm32_fin>   ; Fingerprint32 = farmhashmk::Hash32, one-shot
ALGO <OFFSET fn_t1ha0, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_t1ha0_fin>   ; t1ha0_32le (portable), seed 0, one-shot
ALGO <OFFSET fn_t1ha1, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_t1ha1_fin>   ; t1ha1_le, seed 0, one-shot
ALGO <OFFSET fn_t1ha2, CAT_FAST, 8, 32, 0, OFFSET hf_buf_init, OFFSET hf_buf_append, OFFSET fast_t1ha2_fin>   ; t1ha2_atonce, seed 0, one-shot
ALGO <OFFSET fn_meow, CAT_FAST, 16, 416, 0, OFFSET fast_meow_init, OFFSET fast_meow_upd, OFFSET fast_meow_fin>   ; v0.5 calico, default seed, 128-bit big-endian; AES-NI or software AES
fast_table_end LABEL BYTE
fast_count DWORD (fast_table_end - fast_table) / SIZEOF ALGO

INCLUDE fast_vecs.inc
END
