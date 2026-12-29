# ssdbpf

An eBPF runtime for NVMe computational storage, written in Rust.

**The aim:** an interpreter, a verifier and a JIT compiler small enough to run on an SSD controller, so that a
host can send eBPF programs to the drive and have them run next to the data. This follows the NVMe Computational
Programs command set (TP4091).

**Status: early development.** The project is being built in stages. Stages 0 and 1 are complete: the RISC-V warm-up,
and an eBPF interpreter that passes all 312 tests that the bpf_conformance suite runs by default. The verifier and the
JIT don't exist yet.

## Stage 0: RISC-V warm-up (complete)

`stage0/` builds the two pieces a JIT needs, on 64-bit RISC-V Linux:

- **Instruction encoders** (`src/encode.rs`): pure functions that turn instructions such as `add` into 32-bit
  machine words. Registers, 12-bit immediates and the opcode, funct3 and funct7 fields are range-checked, and errors
  come back as a `Result`. They are tested against the encodings LLVM's assembler produces.
- **Running code from memory** (`src/exec.rs`): map fresh memory as read + write, copy the words in, switch it to
  read + execute (never writable and executable at once), flush the instruction cache, and call the code as a C
  function. The mapping is released automatically when it goes out of scope.

`src/main.rs` uses the encoders to build a five-instruction function, `fn(a, b) -> a + b - 1`, runs it with 40 and 2,
and prints the result, 41.

Failures don't crash the program. If an encoder rejects an operand, or a system call fails, it prints a readable
message (with the operating system's reason, where there is one) and exits with status 1.

### Build and test

You need a Rust toolchain with edition 2024 support (developed on Rust 1.100).

Tests on your own machine:

```sh
cd stage0
cargo test
```

Tests on RISC-V, under QEMU user mode. On Ubuntu 22.04 the packages are `gcc-riscv64-linux-gnu`,
`libc6-dev-riscv64-cross` and `qemu-user`:

```sh
rustup target add riscv64gc-unknown-linux-gnu
cd stage0
cargo test --target riscv64gc-unknown-linux-gnu
```

`stage0/.cargo/config.toml` sets the linker, static linking and the QEMU runner. Builds print linker warnings about
`getpwuid_r` and `getaddrinfo` in static binaries; they are harmless here.

Running it:

```sh
cd stage0
cargo run --target riscv64gc-unknown-linux-gnu
```

This prints the result computed by the generated code, 41. A plain `cargo run` on a non-RISC-V machine stops with a
message asking for the RISC-V target.

## Stage 1: an eBPF interpreter (complete)

`stage1/` holds two parts:

- **The interpreter library** (`src/lib.rs`, crate name `ebpf`): it uses no standard library, so it can also run on a
  microcontroller, contains no `unsafe` code, and is built with strict lints against unchecked arithmetic and
  indexing. It decodes eBPF instructions in the format of RFC 9669 and executes:
  - **arithmetic:** add, subtract, multiply, or, and, xor, shifts, arithmetic shift right, negate and move, in both
    64-bit and 32-bit forms, with an immediate or a register as the operand; plus the sign-extending moves;
  - **divide and remainder,** 64-bit and 32-bit, unsigned and signed, following RFC 9669: division by zero gives 0, a
    remainder by zero leaves the register's value unchanged (the 32-bit form still clears the upper half), and the one
    signed overflow (the most negative number divided by -1) gives the result the conformance suite expects;
  - **byte swaps:** to little-endian, to big-endian, and unconditional, on 16, 32 or 64 bits;
  - **jumps:** the unconditional jump and all eleven conditional jumps, comparing either all 64 bits or the low 32,
    signed or unsigned, against an immediate or a register;
  - **64-bit constants** (`lddw`), the one instruction that takes two slots;
  - **loads and stores** of 1, 2, 4 or 8 bytes, including the sign-extending loads;
  - **function calls** inside the program, up to 8 deep, and one helper function, which the conformance tests need;
  - **atomic operations** on 4 or 8 bytes: add, or, and, xor (each with or without returning the old value), exchange, and
    compare-and-exchange.

  A program can reach two regions of memory: its input and its stack, which starts out as zeros. Every function has a
  512-byte stack of its own. Both regions have fixed addresses of the interpreter's own choosing, so a program never sees
  a real host address. Every access is translated and checked by one function, and all of its bytes must lie inside one
  region.

  Register numbers, jump targets and memory addresses are checked, r10 (the frame pointer) can't be written, and a
  program is stopped after 10,000 instructions, or after a limit that the caller chooses (`run_with_limit`); any of these
  problems ends the run with an error, never a crash. A program with a leftover value in a field that the instruction doesn't
  use is refused before it starts.
- **A conformance plugin** (`src/bin/conformance_plugin.rs`): the small program that the
  [bpf_conformance](https://github.com/Alan-Jowett/bpf_conformance) test suite starts for each test. It reads the
  program as hex text on stdin and the test's memory as its first argument, runs the interpreter, and prints r0 in
  hex.

[`stage1/NOTES.md`](stage1/NOTES.md) explains the design: the memory layout, the stacks, the call depth and the limits.

### Running the conformance tests

Build bpf_conformance by following its README (on Ubuntu it needs CMake and the Boost filesystem and program-options
libraries):

```sh
git clone --recurse-submodules https://github.com/Alan-Jowett/bpf_conformance.git
cd bpf_conformance
cmake -S . -B build
cmake --build build
```

Then point `BPF_CONFORMANCE_DIR` at that folder and run the script:

```sh
export BPF_CONFORMANCE_DIR=/path/to/bpf_conformance
cd stage1
cargo test
./conformance.sh            # all tests: ends with "Passed N out of 312 tests."
./conformance.sh add        # a single test (tests/add.data), with the runner's debug output
```

The interpreter passes all 312 tests. The runner leaves out two groups of instructions by default, and the interpreter doesn't
support them: calls to an address held in a register (`callx`), and the old packet-access instructions.

## Plan

1. Stage 0: RISC-V encoders and running code from memory
2. Stage 1: an eBPF interpreter, checked against the bpf_conformance test suite
3. Stage 2: differential testing against other eBPF implementations
4. Stage 3: a JIT from eBPF to 64-bit RISC-V, under QEMU
5. Stage 4: a JIT for 32-bit RISC-V, on a Raspberry Pi Pico 2 (RP2350)

After that: a verifier, more backends, and an emulated NVMe device.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
