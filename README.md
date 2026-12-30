# HASHGEN-MASM

A Windows hash generator written entirely in x64 assembly (MASM). No C or C++, no C runtime, no third-party libraries: only Win32, GDI+ and DWM calls.

- **227 algorithms** in six categories: cryptographic, legacy, fast non-cryptographic, CRC / checksum, password / KDF, and content formats.
- **1949 known-answer tests.** Each vector is fed in one piece and again in 1-, 37- and 4099-byte chunks.
- **SIMD paths** for the algorithms that matter (SHA-NI, AVX2, AVX-512, VPCLMULQDQ, AES-NI), chosen at run time, each with a plain x64 fallback.
- **Multi-threaded file hashing.** The file is memory-mapped and the selected algorithms are spread across all cores.
- **GUI** with light and dark themes, Per-Monitor-V2 DPI support, algorithm selection, search, and hash verification.

## Requirements

- Windows 10 or 11, x64
- Visual Studio with the C++ workload (for `ml64`, `link` and `rc`)

## Build

```
build.bat
```

This produces `build\HASHGEN-MASM.exe` (GUI) and `build\hashgen.exe` (command line). `build.bat` looks for Visual Studio 18 Community; edit the `VSDEV` line if yours is installed elsewhere.

## Command line

```
hashgen --test [name]     run the known-answer tests (optionally only names starting with [name])
hashgen --bench [name]    throughput per algorithm over 256 MiB
hashgen --list            list all algorithms
hashgen <file>...         hash files with every algorithm
hashgen -a SHA <file>     only algorithms whose name starts with "SHA"
```

## GUI

- Drop a file on the window, click the card, or press Ctrl+O. A file passed on the command line is hashed at startup.
- The **Metin** tab hashes typed text (as UTF-8) on every keystroke.
- Tick the algorithms you want. The selection is saved in `%APPDATA%\HASHGEN-MASM\settings.txt`.
- Paste a hash into the search box to verify it: the matching row turns green. Any other text filters the list by name.
- Click a row to copy its hash. The buttons on the right recompute, select or clear the visible rows, copy all results, and switch hex case.
- While a file is being hashed, click the card or press Esc to cancel.

## Algorithms

| Category | Count | Examples |
|---|---|---|
| Cryptographic | 68 | SHA-2, SHA-3, SHAKE, KangarooTwelve, BLAKE2, BLAKE3, Skein, Whirlpool, Streebog, SM3, Grøstl, JH, Kupyna, LSH, Ascon |
| Legacy | 35 | MD2 / MD4 / MD5, SHA-0 / SHA-1, RIPEMD, HAVAL, Tiger, Snefru, GOST R 34.11-94, Panama, RadioGatún |
| Fast | 62 | xxHash, XXH3, Murmur, CityHash, FarmHash, SpookyHash, MetroHash, wyhash, t1ha, HighwayHash, SipHash, FNV |
| Checksum | 30 | 17 CRC variants, Adler-32, Fletcher, Internet Checksum |
| Password / KDF | 21 | HMAC, HKDF, PBKDF2, bcrypt, scrypt, Argon2, md5crypt, sha256crypt, sha512crypt, NTLM, LM |
| Content formats | 11 | ED2K, TTH, Git blob, Dropbox, S3 ETag, BitTorrent v2, QuickXorHash, TLSH |

MD5, SHA-1 and the other legacy algorithms are included for compatibility only. For new work use SHA-256, SHA-512, SHA3-256, SHA3-512 or BLAKE3.

Algorithms that need a key, salt or cost (HMAC, KMAC, cSHAKE, PBKDF2, scrypt, Argon2, bcrypt, the crypt family) run with fixed parameters, documented next to each row in the source. The fixed key and salt is the string `HashForge64`, the project's earlier name; it is kept so the test vectors stay valid. These rows are not a substitute for a real password-hashing tool. They are switched off automatically for files larger than 1 MB.

## Throughput

Measured on a Ryzen 9 9950X3D with `hashgen --bench`, single thread:

| Algorithm | Speed |
|---|---|
| XXH3-64 | 49 GB/s |
| CRC-32 | 47 GB/s |
| BLAKE3 | 8.3 GB/s |
| KangarooTwelve | 7.5 GB/s |
| SHA-1 (SHA-NI) | 2.75 GB/s |
| SHA-256 (SHA-NI) | 2.65 GB/s |
| MD5 | 1.17 GB/s |
| SHA-512 | 0.97 GB/s |

## Layout

```
app\    GUI (main.asm), manifest, icon
cli\    command line (cli.asm)
core\   registry, parallel engine, CPU detection, and one fam_<name>.asm per algorithm family
docs\   CONTRACT.md: the rules every algorithm family follows
licenses\  third-party license texts
```

To add an algorithm, add a row and its three procedures (init, update, final) to a family file, plus test vectors. `docs\CONTRACT.md` describes the interface.

## License

MIT, see [LICENSE](LICENSE). Third-party origins and their licenses are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The full license texts are in [licenses/](licenses/).
