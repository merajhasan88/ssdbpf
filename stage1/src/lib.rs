//! An eBPF interpreter (RFC 9669). Task 2, stage 1.
//!
//! `no_std`: this library uses only `core`, so it builds for the Pico 2 as well as the laptop.
//! It must never panic and never use `unsafe`, whatever bytes it is given.

#![no_std]
#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects, // use wrapping_* / checked_* instead of + - * / %
    clippy::indexing_slicing,        // use .get() / .get_mut() instead of [i] and [a..b]
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use core::fmt;

/// What can go wrong while running a program. Add variants as you need them;
/// each should carry enough detail (for example the program counter) to find the problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// The program counter left the program (for example: no `exit` at the end).
    PcOutOfRange(usize),
    /// An opcode this interpreter doesn't implement (yet).
    BadOpcode { pc: usize, opcode: u8 },
    // TODO: more variants as the milestones need them.
}

// TODO (milestone 1): implement `core::fmt::Display` for `VmError` (as in Task 1: use `core::fmt`).
/// Display for VmError
impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VmError::PcOutOfRange(n) => write!(f, "the program counter {n} left the program"),
            VmError::BadOpcode { pc, opcode } => {
                write!(f, "invalid opcode 0x{opcode:02X} at PC {pc}")
            }
        }
    }
}

/// One decoded 8-byte instruction (RFC 9669 §3.1, "Basic Instruction Encoding").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Insn {
    opcode: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
}

/// Decodes the instruction at index `pc` (instruction `pc` starts at byte `pc * 8`).
fn decode(program: &[u8], pc: usize) -> Result<Insn, VmError> {
    let start = pc.checked_mul(8).ok_or(VmError::PcOutOfRange(pc))?;
    let instruction_bytes: [u8; 8] = program
        .get(start..start.wrapping_add(8))
        .and_then(|s| s.try_into().ok())
        .ok_or(VmError::PcOutOfRange(pc))?;

    let [opcode, regs, off1, off2, imm1, imm2, imm3, imm4] = instruction_bytes;
    Ok(Insn {
        opcode,
        dst: regs & 0x0f,
        src: regs >> 4,
        off: i16::from_le_bytes([off1, off2]),
        imm: i32::from_le_bytes([imm1, imm2, imm3, imm4]),
    })
}

/// Runs `program` (raw eBPF bytes, little-endian) with `mem` as its input memory, and returns r0.
///
/// Conventions used by the bpf_conformance tests (see the study guide):
/// - r2 holds the length of `mem` in bytes when the program starts
/// - r0 at `exit` is the program's result
pub fn run(program: &[u8], mem: &mut [u8]) -> Result<u64, VmError> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_my_instructions() {
        let p = [0xb7, 0x04, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00];
        assert_eq!(
            decode(&p, 0),
            Ok(Insn {
                opcode: 0xb7,
                dst: 0x4,
                src: 0x0,
                off: 0x0000,
                imm: 0x00000008
            })
        );
        let p = [0x05, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            decode(&p, 0),
            Ok(Insn {
                opcode: 0x05,
                dst: 0x0,
                src: 0x0,
                off: -2,
                imm: 0x00000000
            })
        );
        let p = [0xb7, 0x01, 0x00, 0x00, 0xd6, 0xff, 0xff, 0xff];
        assert_eq!(
            decode(&p, 0),
            Ok(Insn {
                opcode: 0xb7,
                dst: 0x1,
                src: 0x0,
                off: 0x0000,
                imm: -42
            })
        );
        let p = [
            0xb7, 0x04, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0xfe, 0xff, 0x00, 0x00,
            0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0xd6, 0xff, 0xff, 0xff,
        ];
        assert_eq!(
            decode(&p, 1),
            Ok(Insn {
                opcode: 0x05,
                dst: 0x0,
                src: 0x0,
                off: -2,
                imm: 0x00000000
            })
        );
        assert_eq!(
            decode(&p, 2),
            Ok(Insn {
                opcode: 0xb7,
                dst: 0x1,
                src: 0x0,
                off: 0x0000,
                imm: -42
            })
        );
        assert_eq!(decode(&p, 3), Err(VmError::PcOutOfRange(3)));
        let p = [
            0xb7, 0x04, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0xfe, 0xff,
        ];
        assert_eq!(decode(&p, 1), Err(VmError::PcOutOfRange(1)));
    }
    // Expected values come from:
    //   $BPF_CONFORMANCE_DIR/build/bin/bpf_asm
    // which prints the instruction's 8 bytes.
    //
    // This library is `no_std`, so `vec!` and `println!` don't exist here by default ("cannot find macro `vec` in
    // this scope"). Arrays need nothing extra. If you want them in tests, add these two lines at the top of
    // this module (tests run on the laptop, where `std` is available):
    //   extern crate std;
    //   use std::{println, vec};

    // TODO (milestone 1): tests for `decode`, and small programs for `run`.
}
