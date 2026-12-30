# Third-party notices

HASHGEN-MASM is written in MASM x64. No third-party source file is included in this repository. Many algorithms were implemented with their reference implementation as a guide, and some constant tables were taken from other projects. This file records where each of those came from and under which license.

## Attribution required (compatible with MIT)

The full license texts are in [licenses/](licenses/). Keep that directory and this file with any copy of the source or the binaries. All of these algorithms were rewritten in assembly; none of the files is the original software.

| Algorithm / data | Origin | License | Text |
|---|---|---|---|
| MetroHash64 / 128 | Copyright 2015-2018 J. Andrew Rogers | Apache-2.0 | [Apache-2.0.txt](licenses/Apache-2.0.txt) |
| HighwayHash-64 / 128 / 256 | Google | Apache-2.0 | [Apache-2.0.txt](licenses/Apache-2.0.txt) |
| TLSH | Copyright 2010-2014 Trend Micro | Apache-2.0 or BSD-3-Clause | [TLSH.txt](licenses/TLSH.txt) |
| MeowHash | Molly Rocket, Inc. | zlib | [MeowHash.txt](licenses/MeowHash.txt) |
| t1ha | Positive Technologies, Leonid Yuriev | zlib | [t1ha.txt](licenses/t1ha.txt) |
| xxHash, XXH3 | Yann Collet | BSD-2-Clause | [xxHash.txt](licenses/xxHash.txt) |
| PengyHash v0.2 | Alberto Fajardo | BSD-2-Clause (see note) | [PengyHash.txt](licenses/PengyHash.txt) |
| rapidhash v1 | Nicolas De Carli | BSD-2-Clause | [rapidhash.txt](licenses/rapidhash.txt) |
| CityHash | Google | MIT | [CityHash.txt](licenses/CityHash.txt) |
| FarmHash | Google | MIT | [FarmHash.txt](licenses/FarmHash.txt) |
| komihash | Aleksey Vaneev | MIT | [komihash.txt](licenses/komihash.txt) |
| MUM hash | Vladimir Makarov | MIT | [MUM.txt](licenses/MUM.txt) |
| FastHash | Zilong Tan | MIT | [FastHash.txt](licenses/FastHash.txt) |
| SeaHash | ticki, Tom Almeida | MIT | [SeaHash.txt](licenses/SeaHash.txt) |
| aHash (fallback) | Tom Kaitchuck | MIT or Apache-2.0 | [aHash.txt](licenses/aHash.txt) |
| AP, BKDR, RS, JS, PJW, ELF, DEK, BP hashes | Arash Partow, General Purpose Hash Function Algorithms Library | MIT | [Partow.txt](licenses/Partow.txt) |
| JH round constants and IVs; HAVAL, Panama and RadioGatún test values | sphlib (Projet RNRT SAPHIR) | MIT | [sphlib.txt](licenses/sphlib.txt) |
| Tiger, Snefru and GOST R 34.11-94 S-box tables | RHash (Aleksey Kravchenko) | 0BSD | [RHash.txt](licenses/RHash.txt) |
| LSH step constants | KISA specification, as published in Crypto++ | Boost Software License 1.0 | [CryptoPP.txt](licenses/CryptoPP.txt) |
| scrypt | Colin Percival | BSD-2-Clause | [scrypt.txt](licenses/scrypt.txt) |
| bcrypt | Niels Provos, Ted Unangst (OpenBSD) | ISC / BSD | [bcrypt.txt](licenses/bcrypt.txt) |

PengyHash note: this project implements v0.2, which was published under BSD-2-Clause. Upstream moved to GPLv3 with v0.3 (November 2022). Do not update this row to v0.3 or later.

HAVAL was designed by Yuliang Zheng, Josef Pieprzyk and Jennifer Seberry.

## Public domain / CC0 (no obligation, listed for credit)

MurmurHash (Austin Appleby), SpookyHash and lookup2 / lookup3 (Bob Jenkins), SipHash and HalfSipHash (Jean-Philippe Aumasson, Daniel J. Bernstein), wyhash (Wang Yi), Keccak / SHA-3 / KangarooTwelve (Keccak team), BLAKE2 and BLAKE3, Argon2, Ascon, Skein, Whirlpool, Panama, RadioGatún, sha256crypt / sha512crypt (Ulrich Drepper), FNV (Fowler, Noll, Vo).

## Implemented from standards and format descriptions

SHA-2, SM3, Streebog, Kupyna, Grøstl, RIPEMD, MD2 / MD4 / MD5, SHA-0 / SHA-1, DES (LM hash), CRC parameters (reveng catalogue), HMAC, HKDF, PBKDF2, and the content formats ED2K, TTH, Git blob, Dropbox Content Hash, AWS S3 ETag, BitTorrent v2 and QuickXorHash. Product names are used only to identify the format.

## Test vectors

Known-answer values come from the specifications and reference test suites of the algorithms above. Where no published value existed, the expected value was produced by a separate reference implementation that was first checked against the published ones.
