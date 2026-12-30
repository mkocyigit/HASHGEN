# HASHGEN-MASM — algorithm family contract

HASHGEN-MASM is a Windows hash generator written in **pure MASM x64** (ml64): no C/C++, no CRT, no third-party libraries. Every algorithm family lives in exactly one file `core/fam_<name>.asm`. The build discovers families automatically (`core/fam_*.asm` → generated `families.inc`), and `hf_init` merges all family tables at run time into `ALGO_TABLE`. Recommended rows come first, then the rest ordered by category.

## Files you may touch
- `core/fam_<name>.asm`, which is your family.
- Optionally `core/<name>_*.inc` files that you `INCLUDE` from your family file, for large constant tables.
- Nothing else. Do **not** edit `common.inc`, `algos.asm`, `util.asm`, `cpu.asm`, `cli/`, `app/`, `build.bat`, or other families. If you think shared code needs a change, say so in your report.

## Build and test (isolated)
```
build.bat build_<name> <name>        (from the repo root, in cmd or PowerShell: cmd /c build.bat build_<name> <name>)
build_<name>\hashgen.exe --test         all vectors of your family
build_<name>\hashgen.exe --test SHA3-   only algorithms whose name starts with "SHA3-"
build_<name>\hashgen.exe --bench        MB/s per algorithm over 256 MiB
build_<name>\hashgen.exe --list
build_<name>\hashgen.exe <file>         hash a file with all algorithms of the build
```
Never run `build.bat` without arguments, because `build\` is shared. Delete `build_<name>\` when you finish. Every test vector is fed one-shot and also in 1-, 37- and 4099-byte chunks, so your `update` must handle arbitrary splits.

## Required exports (the stubs already show the shape)
```asm
OPTION CASEMAP:NONE
INCLUDE common.inc
PUBLIC <name>_table, <name>_count, <name>_vecs, <name>_nvec
.const
ALIGN 8
<name>_table  ALGO <...>, <...>          ; rows, see ALGO in common.inc
<name>_table_end LABEL BYTE
<name>_count  DWORD (<name>_table_end - <name>_table) / SIZEOF ALGO
<name>_vecs   VEC <...>, <...>           ; known-answer tests
<name>_vecs_end LABEL BYTE
<name>_nvec   DWORD (<name>_vecs_end - <name>_vecs) / SIZEOF VEC
```
`ALGO` row: `<OFFSET name_utf8, CAT_*, digest_bytes, ctx_bytes, flags, OFFSET init, OFFSET update, OFFSET final>`
- `init(rcx=ctx)`, `update(rcx=ctx, rdx=data, r8=len)`, `final(rcx=ctx, rdx=out)`.
- `update` must accept any length, including 0, in any split. `final` writes exactly `digest_bytes` bytes. Do not rely on `final` being called (a cancelled job just re-inits the slot).
- ctx is 16-byte aligned, at most `CTXSLOT` (4096) bytes. Digest is at most `OUTSLOT` (128) bytes.
- Output bytes = the canonical representation the official test vectors print. For integer-valued hashes (CRC, FNV, xxHash, Murmur...) write the integer **big-endian**, so the hex string reads like the usual printed value (e.g. CRC-32("123456789") → `cbf43926`). For 128-bit integer results, print high 64 bits first unless the algorithm's reference prints a canonical byte string (e.g. XXH3_128 canonical form).
- Names are UTF-8, unique across the whole program, and short. Use the exact names given in your task.
- `flags`: `AF_REC` only where your task says so.
- Seeds and keys default to the reference "default" (usually 0, or the standard test key where the algorithm requires one). Document any fixed parameter in a comment next to the row.

## Algorithms not defined incrementally
If an algorithm only exists as a one-shot function (CityHash, FarmHash, wyhash, MUM...), buffer the message with the shared helper in `util.asm`. Put an `HFBUF` header (32 bytes) inside your ctx:
- `init` calls `hf_buf_init(rcx=&hdr)`.
- `update` calls `hf_buf_append(&hdr, p, n)`.
- `final` hashes `[hdr+0]` with length `[hdr+8]`, then calls `hf_buf_free(&hdr)`.

Prefer real streaming wherever the algorithm has a streaming form (xxHash, XXH3, Spooky, SipHash, HighwayHash, MetroHash...).

## ABI / coding rules
- Win64 ABI. Nonvolatile registers are RBX RBP RDI RSI R12–R15 and XMM6–XMM15. RSP must be 16-byte aligned at each `call`, with 32 bytes of shadow space.
- Any PROC that touches nonvolatile registers or calls something must be `PROC FRAME` with correct unwind directives (`.pushreg`, `.allocstack`, `.savexmm128`, `.endprolog`). `SAVE_ALL n` / `RESTORE_ALL n` in common.inc save all GPRs (n ≡ 8 mod 16). Use `vzeroupper` before returning from AVX code.
- **Every global symbol (PROC names, PUBLIC data) must start with `<name>_`.** PROCs are public by default and families are linked together, so a duplicate `init` breaks the full build. Labels inside a PROC are local and fine.
- MASM pitfalls: `k0`–`k7` are AVX-512 mask registers, and names like `fsub`, `bl`, `cl`, `dl`, `ah` are reserved. RIP-relative addressing cannot take an index register: `lea r10, tbl` then `[r10+rax*4]`. Wide literals don't exist, and UTF-8 bytes in `BYTE "..."` are passed through unchanged.
- No mutable global state except constant tables built lazily (guard with a flag). Hashing runs on one thread at a time.
- **Speed matters**: this product's selling point is speed. Dispatch on `g_cpu` (`HF_SSE42`, `HF_SHANI`, `HF_AVX2`, `HF_AVX512`, `HF_PCLMUL`, `HF_BMI2`, `HF_AESNI`, `HF_VAES`, `HF_VPCLMUL`; see common.inc), and always keep a correct baseline x64 path. The dev machine is a Ryzen 9 9950X3D (Zen 5: AVX-512 full width, SHA-NI, VAES, VPCLMULQDQ). Optimize the important algorithms properly. Simple, correct code is fine for obscure ones.

## Test vectors
- Use official / reference vectors: the spec, RFC, NIST CAVP, the author's reference implementation test suite, or the reveng CRC catalogue. Cover at least the empty message, a short message, and one input longer than a few blocks (use `vrep` to repeat a short pattern, e.g. one million "a"). Do this for every algorithm, and for every variant that differs by more than truncation.
- Tools available for producing expected values when no published vector exists: PowerShell 7 with .NET (`System.Security.Cryptography`, `System.IO.Hashing` might not be present), and C# via `Add-Type` **in your scratch directory only, for generating reference outputs** (never product code). Python is not installed. Cross-check against at least one independent source when you compute vectors yourself.
- Never weaken a test to make it pass.

## Report back
Include: the algorithms implemented with their names, test count and pass status, `--bench` numbers for the main ones, any parameter choices (seeds, keys, output lengths), and anything left unfinished.
