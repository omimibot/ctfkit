# ctfkit

[![crates.io](https://img.shields.io/crates/v/ctfkit.svg)](https://crates.io/crates/ctfkit)
[![docs.rs](https://docs.rs/ctfkit/badge.svg)](https://docs.rs/ctfkit)
[![CI](https://github.com/omimibot/ctfkit/actions/workflows/ci.yml/badge.svg)](https://github.com/omimibot/ctfkit/actions/workflows/ci.yml)

A small toolbox for CTF forensics, misc, crypto and reversing challenges.
The CLI and library use only the Rust standard library and forbid unsafe code.
A stripped ARM64 Linux release build is about 390 KiB. Size varies by target and compiler.

## Getting started

Install from crates.io with `cargo install ctfkit` (Rust 1.75 or newer), or run `cargo install --path .` from a checkout.
For prebuilt binaries, see [Releases](https://github.com/omimibot/ctfkit/releases)
for Linux x86-64, Linux ARM64 and Windows x86-64 archives and SHA256SUMS.txt.

## Follow a clue on Linux

Start with the file structure. A PNG can display normally even with another file after IEND.

```sh
ctfkit magic picture.png
ctfkit magic picture.png --extract carved
ctfkit strings picture.png --decode-hits | grep -F '[FLAG]'
ctfkit hex picture.png --offset 0x20 --length 64 --width 16
ctfkit entropy picture.png --block 1024
ctfkit hash picture.png --algo sha256
```

Carved names start with the hexadecimal byte offset. For example,
`00000200.trailing.bin` contains everything after a terminator ending at 0x200.
Scan before extracting. False positives and overlapping hits can produce
large outputs because signatures without a known end are copied through EOF.
Use a fresh directory under your control. Extraction rejects parent traversal,
symlinks, Windows reparse points and existing output files. Keep other processes
from modifying the directory tree during extraction.

## Find a flag in PowerShell

```powershell
.\ctfkit.exe strings .\dump.bin --encoding utf16le --min-len 5 --prefix 'TEAM{' --decode-hits
$hits = .\ctfkit.exe strings .\dump.bin --decode-hits --format json | ConvertFrom-Json
$hits | Where-Object { $_.flag }
.\ctfkit.exe decode 'ZmxhZ3thYmN9'
.\ctfkit.exe hash --text 'abc' --format json
```

The default string scan checks ASCII and both UTF-16 byte orders at both alignments.
Wide scans can produce noise in arbitrary binary data. Flag matching ignores ASCII
case and looks for `flag{`, `ctf{` (including picoCTF and DUCTF), `htb{`, `thm{`
and `seccon{`. Use `--prefix` to replace those defaults. With `--decode-hits`,
each run is also checked for Base64, hex, ROT13 or percent-encoded flags.

## Work through layers

```sh
ctfkit decode --file clue.txt --max-depth 8
ctfkit chain 'from_hex|b64d|rot13|xor:0x42' --file clue.hex > result.bin
ctfkit chain 'b32e|to_hex' 'flag{example}'
ctfkit xor --key ICE --file message.bin
ctfkit xor --hex-key 494345 --file message.bin
ctfkit xor --brute --file short.bin
ctfkit xor --crib 'flag{' --file short.bin
```

Omit the input to read stdin. A chain runs left to right and writes raw bytes,
as do explicit XOR keys. Use `--file` for binary input. Use `--` before a
literal input beginning with two dashes.

| Operations | Behavior |
| --- | --- |
| `b64e`, `b64d`, `b32e`, `b32d` | Base64 or Base32. Base64 accepts URL-safe input and omitted padding. |
| `to_hex`, `from_hex` | Hex with optional spaces, `0x` or `\x` markers on input |
| `urle`, `urld` | Percent encoding |
| `rot13`, `rot:N`, `atbash`, `rev` | Rotate or mirror ASCII letters, or reverse bytes |
| `xor:0xHH`, `xor:STR`, `xor_hex:HEX` | Repeating XOR with a byte, text or hex key |

Auto-decoding also tries ASCII85, Base85, binary octets, decimal ASCII,
Morse, Caesar shifts and single-byte XOR. It keeps a small set of candidates at
each depth and favors flag prefixes and English text. Results are guesses.
Crib dragging tests each possible alignment, assumes a printable repeating key
no longer than the crib, and reports up to five candidates. Use short samples
because scoring every alignment can take quadratic time.

## Reading reports

- `magic` recognizes PNG, JPEG, GIF, PDF, ZIP, GZIP, BZIP2, XZ, 7z, TAR, RAR,
  ELF, PE, SQLite3, OpenSSL salted data, PCAP, PCAPNG, WAV, Ogg, FLAC, BMP and
  common zlib headers. It inspects PNG IHDR and text chunks. Compressed text
  is identified without decompression. Signature matches are heuristic.
- `entropy` shows overall bits per byte, a character per block and offsets above
  7.2 bits per byte. The default block size is 256. Short blocks can underestimate entropy.
- `hash` defaults to all four checksums. Choose `md5`, `sha1`, `sha256` or `crc32` with `--algo`.
- Reports accept `--format json`. JSON offsets are decimal byte counts. Text reports
  use hexadecimal offsets. Commands load the input into memory.

## Library

```rust
let clue = ctfkit::decode::chain("b64d", b"ZmxhZ3thYmN9").unwrap();
assert!(ctfkit::strings::flag(&clue, None));
```

Run `cargo test --all-targets` and `cargo test --doc` to check a checkout.

MIT licensed.
