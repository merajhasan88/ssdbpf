//! Task 0: run machine code that we wrote into memory.
//!
//! Part A: hand-copied words from llvm-mc.  Part B: words built by `encode`.
//! Part C: no panics, every `unsafe` explained.

#![warn(
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod encode;
#[cfg(target_arch = "riscv64")]
use encode::*;
// Linux + RISC-V only. Gated so plain `cargo test` on your laptop still builds the encoder tests.
#[cfg(target_arch = "riscv64")]
mod exec;

use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_arch = "riscv64")]
fn run() -> Result<(), String> {
    fn run_all() -> Result<[u32; 5], EncodeError> {
        Ok([
            mv(A5, A0)?,
            add(A5, A5, A1)?,
            addi(A5, A5, -1)?,
            mv(A0, A5)?,
            ret()?,
        ])
    }
    let instructions = run_all().map_err(|e| e.to_string())?;
    let buf = exec::ExecBuf::new(&instructions).map_err(|e| e.to_string())?;

    // # SAFETY: The words are built by encoders tested against llvm-mc, and that they only write a5 and a0, which the psABI marks as not preserved across callscorrect and follow the C convention. The last word is ret and they only change registers they are allowed to.
    // The words also never read or write memory.
    let result = unsafe { buf.call2(40, 2) };

    println!("40 + 2 - 1 = {result}");
    Ok(())
}

#[cfg(not(target_arch = "riscv64"))]
fn run() -> Result<(), String> {
    Err("this runs generated RISC-V code: use --target riscv64gc-unknown-linux-gnu".into())
}
