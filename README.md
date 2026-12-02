<p align="center">
  <img src="https://img.shields.io/badge/LANGUAGE-x86_64%20NASM-000000?style=for-the-badge" alt="Language">
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-333333?style=for-the-badge" alt="Dependencies">
  <img src="https://img.shields.io/badge/PLATFORM-Linux%20x86__64-555555?style=for-the-badge" alt="Platform">
</p>

# pure-asm-chacha

A complete x86_64 NASM implementation of the IETF ChaCha20 block function and a small streaming file transform. Linux syscalls only; no libc or external runtime.

## Important security limitation

This is **raw ChaCha20, not ChaCha20-Poly1305**. It does not authenticate ciphertext, detect modification, or protect file metadata. Do not use it to protect sensitive or production data. It is a low-level implementation and interoperability exercise, not a production file-encryption product.

The program does not generate keys or nonces. A 96-bit nonce must never be reused with the same key. The counter starts at 1 and the program refuses to continue if the 32-bit counter would wrap.

## Implementation

- Full 20-round IETF ChaCha20 block function (10 column/diagonal double rounds).
- 256-bit key, 96-bit nonce, 32-bit block counter.
- 4 KiB input buffer; non-final reads are filled so chunk boundaries remain 64-byte aligned.
- Handles short reads, short writes and `EINTR`.
- Requires exact 32-byte key and 12-byte nonce files.
- Creates output files exclusively with mode `0600`; existing output files are never overwritten.
- Calls `fsync` before reporting success and removes partial output on an I/O failure.
- Wipes key, nonce, state, keystream and I/O buffers before exit.

## Build

```bash
nasm -Wall -w-reloc-rel-dword -Werror -f elf64 chacha.asm -o chacha.o
ld -no-pie -z noexecstack -o chacha chacha.o
```

## Usage

```bash
./chacha e key.bin nonce.bin input.dat output.enc
./chacha d key.bin nonce.bin output.enc recovered.dat
```

The output path must not already exist. Use a fresh output path for each run.

Exit codes: `0` success, `1` I/O or input validation failure, `2` invalid command-line usage.

## Verification

The test suite checks the RFC 8439 block-function vector, multi-chunk round trips, empty input, exact key/nonce lengths, invalid modes, and refusal to overwrite an existing output.

```bash
python3 test_chacha.py ./chacha
```

The RFC vector is a correctness check for the ChaCha20 primitive. It does not make this unauthenticated file format suitable for protecting real data.

## License

MIT