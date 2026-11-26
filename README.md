<p align="center">
  <img src="https://img.shields.io/badge/LANGUAGE-x86_64%20NASM-000000?style=for-the-badge" alt="Language">
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-333333?style=for-the-badge" alt="Deps">
  <img src="https://img.shields.io/badge/BINARY-~4KB-FFFFFF?style=for-the-badge" alt="Size">
</p>

# pure-asm-chacha

**Ultra-compact x86_64 NASM ChaCha20 file encryptor.**  
Pure metal. No libc. No abstractions. Direct syscalls + registers only.

## Why this is hardcore

- No variables, no types, no standard libraries.
- Only registers (`rax`, `rdi`, `rsi`, `rdx`…), stack, and Linux `syscall`.
- ChaCha20 quarter-round + block function written by hand in assembly.
- Binary size typically under 5 KB after `strip`.

## Features

- Encrypt / decrypt any file with a 256-bit key + 96-bit nonce
- Counter mode (IETF ChaCha20 / RFC 8439)
- Streaming (low memory)
- Fully position-independent, pure Linux x86_64

## Build

```bash
nasm -f elf64 chacha.asm -o chacha.o
ld -o chacha chacha.o
strip chacha
```

## Usage

```bash
# Encrypt
./chacha e key.bin nonce.bin input.dat output.enc

# Decrypt (same key + nonce)
./chacha d key.bin nonce.bin output.enc recovered.dat
```

- `key.bin`   — exactly 32 bytes
- `nonce.bin` — exactly 12 bytes

## Guarantees

| Property          | Guarantee                                      |
|-------------------|------------------------------------------------|
| Dependencies      | Zero (no libc, no CRT)                         |
| Correctness       | ChaCha20 IETF RFC 8439                         |
| Binary size       | Few kilobytes after `strip`                    |
| Syscalls only     | `open`, `read`, `write`, `close`, `exit`       |

## License

MIT
