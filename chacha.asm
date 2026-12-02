; pure-asm-chacha — complete x86_64 NASM IETF ChaCha20 stream transform
; Linux x86_64, no libc, no external runtime.
;
; Build:
;   nasm -Wall -Werror -f elf64 chacha.asm -o chacha.o
;   ld -z noexecstack -o chacha chacha.o
;
; Usage:
;   ./chacha e key.bin nonce.bin input output
;   ./chacha d key.bin nonce.bin input output
;
; The output path must not already exist. Key and nonce files must be exact
; lengths (32 and 12 bytes). Counter starts at 1 (RFC 8439 test vector).
; This is raw ChaCha20, NOT ChaCha20-Poly1305: it provides no authentication.

BITS 64
DEFAULT ABS

section .bss
    key                 resb 32
    nonce               resb 12
    state               resd 16
    work                resd 16
    block               resb 64
    buf                 resb 4096
    extra               resb 1
    out_path            resq 1
    counter_exhausted   resb 1

section .text
global _start

SYS_READ    equ 0
SYS_WRITE   equ 1
SYS_OPEN    equ 2
SYS_CLOSE   equ 3
SYS_FSYNC   equ 74
SYS_UNLINK  equ 87
SYS_EXIT    equ 60

O_RDONLY    equ 0
O_WRONLY    equ 1
O_CREAT     equ 64
O_EXCL      equ 128

; ChaCha quarter round on words a,b,c,d in the working state.
%macro QR 4
    mov eax, [work + %1*4]
    add eax, [work + %2*4]
    mov [work + %1*4], eax
    mov ebx, [work + %4*4]
    xor ebx, eax
    rol ebx, 16
    mov [work + %4*4], ebx

    mov ecx, [work + %3*4]
    add ecx, ebx
    mov [work + %3*4], ecx
    mov edx, [work + %2*4]
    xor edx, ecx
    rol edx, 12
    mov [work + %2*4], edx

    mov eax, [work + %1*4]
    add eax, edx
    mov [work + %1*4], eax
    mov ebx, [work + %4*4]
    xor ebx, eax
    rol ebx, 8
    mov [work + %4*4], ebx

    mov ecx, [work + %3*4]
    add ecx, ebx
    mov [work + %3*4], ecx
    mov edx, [work + %2*4]
    xor edx, ecx
    rol edx, 7
    mov [work + %2*4], edx
%endmacro

; Input: state[16]. Output: one 64-byte ChaCha20 block.
; Preserves rbx, which the caller uses as its input-buffer offset.
chacha20_block:
    push rbx
    cld
    lea rsi, [state]
    lea rdi, [work]
    mov ecx, 16
    rep movsd

    mov r8d, 10
.rounds:
    ; Column round.
    QR 0, 4, 8, 12
    QR 1, 5, 9, 13
    QR 2, 6, 10, 14
    QR 3, 7, 11, 15
    ; Diagonal round.
    QR 0, 5, 10, 15
    QR 1, 6, 11, 12
    QR 2, 7, 8, 13
    QR 3, 4, 9, 14
    dec r8d
    jnz .rounds

    lea rdi, [work]
    lea rdx, [state]
    lea r9, [block]
    xor esi, esi
    mov ecx, 16
.add_original:
    mov eax, [rdi + rsi*4]
    add eax, [rdx + rsi*4]
    mov [r9 + rsi*4], eax
    inc esi
    loop .add_original

    pop rbx
    ret

; read_exact(fd=rdi, dst=rsi, length=rdx) -> eax=0 success, 1 failure.
; Retries EINTR and treats early EOF as an error.
read_exact:
    push rbx
    mov rbx, rdx
.read_more:
    test rbx, rbx
    jz .read_ok
    mov eax, SYS_READ
    mov rdx, rbx
    syscall
    cmp rax, -4
    je .read_more
    test rax, rax
    jle .read_fail
    add rsi, rax
    sub rbx, rax
    jmp .read_more
.read_ok:
    xor eax, eax
    pop rbx
    ret
.read_fail:
    mov eax, 1
    pop rbx
    ret

; expect_eof(fd=rdi) -> eax=0 only when the file is exactly the expected size.
expect_eof:
.check:
    mov eax, SYS_READ
    lea rsi, [extra]
    mov edx, 1
    syscall
    cmp rax, -4
    je .check
    test rax, rax
    jnz .bad
    xor eax, eax
    ret
.bad:
    mov eax, 1
    ret

; read_fill(fd=rdi, dst=rsi, capacity=rdx) -> rax=bytes read, -1 on error.
; Fills the buffer unless EOF is reached, keeping non-final chunks block-aligned.
read_fill:
    push rbx
    mov rbx, rdx
    xor r8d, r8d
.fill:
    test rbx, rbx
    jz .filled
    mov eax, SYS_READ
    mov rdx, rbx
    syscall
    cmp rax, -4
    je .fill
    test rax, rax
    jz .filled
    js .read_error
    add rsi, rax
    add r8, rax
    sub rbx, rax
    jmp .fill
.filled:
    mov rax, r8
    pop rbx
    ret
.read_error:
    mov rax, -1
    pop rbx
    ret

; write_all(fd=rdi, src=rsi, length=rdx) -> eax=0 success, 1 failure.
write_all:
    push rbx
    mov rbx, rdx
.write_more:
    test rbx, rbx
    jz .write_ok
    mov eax, SYS_WRITE
    mov rdx, rbx
    syscall
    cmp rax, -4
    je .write_more
    test rax, rax
    jle .write_fail
    add rsi, rax
    sub rbx, rax
    jmp .write_more
.write_ok:
    xor eax, eax
    pop rbx
    ret
.write_fail:
    mov eax, 1
    pop rbx
    ret

; Wipe key-derived state and plaintext/ciphertext scratch before exit.
wipe:
    cld
    xor eax, eax
    lea rdi, [key]
    mov ecx, 32
    rep stosb
    lea rdi, [nonce]
    mov ecx, 12
    rep stosb
    lea rdi, [state]
    mov ecx, 16
    rep stosd
    lea rdi, [work]
    mov ecx, 16
    rep stosd
    lea rdi, [block]
    mov ecx, 64
    rep stosb
    lea rdi, [buf]
    mov ecx, 4096
    rep stosb
    ret

_start:
    ; argc = program + mode + key + nonce + input + output
    mov rax, [rsp]
    cmp rax, 6
    jne usage
    mov rsi, [rsp + 16]
    cmp byte [rsi], 'e'
    je .mode_first_ok
    cmp byte [rsi], 'd'
    jne usage
.mode_first_ok:
    cmp byte [rsi + 1], 0
    jne usage

    ; Read exactly 32 key bytes.
    mov rdi, [rsp + 24]
    mov eax, SYS_OPEN
    mov esi, O_RDONLY
    xor edx, edx
    syscall
    test rax, rax
    js fail
    mov r12, rax
    mov rdi, r12
    lea rsi, [key]
    mov edx, 32
    call read_exact
    test eax, eax
    jnz fail_key
    mov rdi, r12
    call expect_eof
    test eax, eax
    jnz fail_key
    mov rdi, r12
    mov eax, SYS_CLOSE
    syscall

    ; Read exactly 12 nonce bytes.
    mov rdi, [rsp + 32]
    mov eax, SYS_OPEN
    mov esi, O_RDONLY
    xor edx, edx
    syscall
    test rax, rax
    js fail
    mov r12, rax
    mov rdi, r12
    lea rsi, [nonce]
    mov edx, 12
    call read_exact
    test eax, eax
    jnz fail_nonce
    mov rdi, r12
    call expect_eof
    test eax, eax
    jnz fail_nonce
    mov rdi, r12
    mov eax, SYS_CLOSE
    syscall

    ; Open input, then create a new private output file without overwriting.
    mov rdi, [rsp + 40]
    mov eax, SYS_OPEN
    mov esi, O_RDONLY
    xor edx, edx
    syscall
    test rax, rax
    js fail
    mov r13, rax

    mov rdi, [rsp + 48]
    mov [out_path], rdi
    mov eax, SYS_OPEN
    mov esi, O_WRONLY | O_CREAT | O_EXCL
    mov edx, 0600o
    syscall
    test rax, rax
    js fail_input
    mov r14, rax

    ; IETF ChaCha20 state: constants, 256-bit key, 32-bit counter, 96-bit nonce.
    mov dword [state + 0],  0x61707865
    mov dword [state + 4],  0x3320646e
    mov dword [state + 8],  0x79622d32
    mov dword [state + 12], 0x6b206574
    lea rsi, [key]
    lea rdi, [state + 16]
    mov ecx, 8
    cld
    rep movsd
    mov dword [state + 48], 1
    lea rsi, [nonce]
    lea rdi, [state + 52]
    mov ecx, 3
    rep movsd
    mov byte [counter_exhausted], 0

.encrypt_loop:
    mov rdi, r13
    lea rsi, [buf]
    mov edx, 4096
    call read_fill
    test rax, rax
    js fail_cleanup
    jz success
    mov r15, rax
    xor ebx, ebx

.block_loop:
    cmp rbx, r15
    jae .write_chunk
    cmp byte [counter_exhausted], 0
    jne fail_cleanup

    call chacha20_block

    mov ecx, 64
    mov rax, r15
    sub rax, rbx
    cmp rcx, rax
    cmova rcx, rax

    lea rsi, [buf]
    add rsi, rbx
    lea rdi, [block]
    xor edx, edx
.xor_bytes:
    cmp rdx, rcx
    jae .next_block
    mov al, [rsi + rdx]
    xor al, [rdi + rdx]
    mov [rsi + rdx], al
    inc rdx
    jmp .xor_bytes

.next_block:
    add rbx, 64
    inc dword [state + 48]
    jnz .block_loop
    mov byte [counter_exhausted], 1
    jmp .block_loop

.write_chunk:
    mov rdi, r14
    lea rsi, [buf]
    mov rdx, r15
    call write_all
    test eax, eax
    jnz fail_cleanup
    jmp .encrypt_loop

success:
    mov rdi, r14
    mov eax, SYS_FSYNC
    syscall
    test rax, rax
    js fail_cleanup
    mov rdi, r13
    mov eax, SYS_CLOSE
    syscall
    mov rdi, r14
    mov eax, SYS_CLOSE
    syscall
    call wipe
    xor edi, edi
    mov eax, SYS_EXIT
    syscall

fail_key:
    mov rdi, r12
    mov eax, SYS_CLOSE
    syscall
    jmp fail

fail_nonce:
    mov rdi, r12
    mov eax, SYS_CLOSE
    syscall
    jmp fail

fail_input:
    mov rdi, r13
    mov eax, SYS_CLOSE
    syscall
    jmp fail

fail_cleanup:
    mov rdi, r13
    mov eax, SYS_CLOSE
    syscall
    mov rdi, r14
    mov eax, SYS_CLOSE
    syscall
    mov rdi, [out_path]
    mov eax, SYS_UNLINK
    syscall
    jmp fail

usage:
    mov edi, 2
    jmp exit_now
fail:
    call wipe
    mov edi, 1
exit_now:
    mov eax, SYS_EXIT
    syscall

section .note.GNU-stack noalloc noexec nowrite progbits
