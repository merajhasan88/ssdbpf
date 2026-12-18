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
const SOURCE_K: u8 = 0x00;

/// What can go wrong while running a program. Add variants as you need them;
/// each should carry enough detail (for example the program counter) to find the problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// The program counter left the program (for example: no `exit` at the end).
    PcOutOfRange(usize),
    /// An opcode this interpreter doesn't implement (yet).
    BadOpcode {
        pc: usize,
        opcode: u8,
    },
    // TODO: more variants as the milestones need them.
    InvalidRegister {
        pc: usize,
        reg: usize,
    },
    ReadOnlyRegister {
        pc: usize,
        reg: usize,
    },
    InvalidProgramLength {
        len: usize,
    },
    BudgetExceeded {
        pc: usize,
    },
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
            VmError::InvalidRegister { pc, reg } => {
                write!(f, "invalid register R{reg} at PC {pc}")
            }
            VmError::ReadOnlyRegister { pc, reg } => {
                write!(f, "cannot write to read-only register R{reg} at PC {pc}")
            }
            VmError::InvalidProgramLength { len } => {
                write!(
                    f,
                    "invalid program length: {len} bytes. Expected a multiple of 8"
                )
            }
            VmError::BudgetExceeded { pc } => {
                write!(f, "Instruction execution budget exceeded at PC {pc}")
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

/// For a conditional jump: does it jump? `code` is the operation (JEQ 0x10 ... JSLE 0xd0),
/// `a` the value of register dst, `b` the second value (imm or register src).
/// `wide`: true = compare all 64 bits (JMP class); false = only the low 32 bits (JMP32 class).
/// Returns None if `code` isn't a comparison.
fn condition(code: u8, a: u64, b: u64, wide: bool) -> Option<bool> {
    // The unsigned views. wide: a and b as they are. Not wide: the low 32 bits
    // (`as u32`), widened back with u64::from so both branches give a u64.
    let unsigned_a: u64 = if wide { a } else { a & 0xFFFF_FFFF };
    let unsigned_b: u64 = if wide { b } else { b & 0xFFFF_FFFF };
    // The signed views. wide: `as i64`. Not wide: the low 32 bits read as signed
    // (`as u32 as i32`), widened with i64::from.
    let signed_a: i64 = if wide { a as i64 } else { a as i32 as i64 };
    let signed_b: i64 = if wide { b as i64 } else { b as i32 as i64 };
    // Each arm's value is the comparison itself: true or false. No `if`, no `return`.
    Some(match code {
        0x10 => unsigned_a == unsigned_b,
        0x20 => unsigned_a > unsigned_b,
        0x30 => unsigned_a >= unsigned_b,
        0x40 => unsigned_a & unsigned_b != 0,
        0x50 => unsigned_a != unsigned_b,
        0x60 => signed_a > signed_b,
        0x70 => signed_a >= signed_b,
        0xa0 => unsigned_a < unsigned_b,
        0xb0 => unsigned_a <= unsigned_b,
        0xc0 => signed_a < signed_b,
        0xd0 => signed_a <= signed_b,
        _ => return None,
    })
}
/// Runs `program` (raw eBPF bytes, little-endian) with `mem` as its input memory, and returns r0.
///
/// Conventions used by the bpf_conformance tests (see the study guide):
/// - r2 holds the length of `mem` in bytes when the program starts
/// - r0 at `exit` is the program's result
pub fn run(program: &[u8], mem: &mut [u8]) -> Result<u64, VmError> {
    // Each run gets fresh registers. Every call to run is a new program starting from a clean state. Nothing left over from a previous program can leak into the next one, which matters when untrusted programs run one after another on an SSD.
    let mut regs = [0u64; 11];
    let budget: usize = 10_000;
    if program.is_empty() || !program.len().is_multiple_of(8) {
        return Err(VmError::InvalidProgramLength { len: program.len() });
    }
    regs[2] = mem.len() as u64;
    let mut pc: usize = 0;
    for _ in 0..budget {
        let insn = decode(program, pc)?;
        let class = insn.opcode & 0x07;
        let source = insn.opcode & 0x08;
        let code = insn.opcode & 0xf0;
        let here = pc;
        pc = pc.wrapping_add(1);
        match class {
            //64-bit and 32-bit JMP
            0x05 | 0x06 => {
                //wide is used to keep track of JMP
                let wide = class == 0x05; // true for JMP, false for JMP32
                // EXIT handling
                if wide && code == 0x90 && source == SOURCE_K {
                    return Ok(regs[0]);
                }
                // how far to jump? 0x00 is JA and delta is imm in case of JMP32 and JA, and off in case of JMP and other conditional jumps of JMP32
                let delta: i64 = if !wide && code == 0x00 {
                    i64::from(insn.imm)
                } else {
                    i64::from(insn.off)
                };

                // 2. Does it jump? (a bool: true = jump)
                let taken: bool = match code {
                    0x00 if source == SOURCE_K => true, // JA: always jumps, Unconditional jump
                    //conditional jumps
                    0x10 | 0x20 | 0x30 | 0x40 | 0x50 | 0x60 | 0x70 | 0xa0 | 0xb0 | 0xc0 | 0xd0 => {
                        let dst_value: u64 =
                            *regs
                                .get(usize::from(insn.dst))
                                .ok_or(VmError::InvalidRegister {
                                    pc: here,
                                    reg: usize::from(insn.dst),
                                })?;
                        let operand: u64 = if source == SOURCE_K {
                            insn.imm as i64 as u64
                        } else {
                            let s = usize::from(insn.src);
                            //.get returns None for any number past the last slot
                            *regs
                                .get(s)
                                .ok_or(VmError::InvalidRegister { pc: here, reg: s })?
                        };

                        match condition(code, dst_value, operand, wide) {
                            Some(t) => t,
                            None => {
                                return Err(VmError::BadOpcode {
                                    pc: here,
                                    opcode: insn.opcode,
                                });
                            }
                        }
                    }

                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                if taken {
                    pc = i64::try_from(pc)
                        .ok() // usize -> i64     (None if too big)
                        .and_then(|p| p.checked_add(delta)) // add              (None on overflow)
                        .and_then(|t| usize::try_from(t).ok())
                        .ok_or(VmError::PcOutOfRange(here))?; // i64 -> usize     (None if below 0)
                }
            }
            //ALU64
            0x07 => {
                //Assign operand value either as imm or src
                let operand: u64 = if source == SOURCE_K {
                    insn.imm as i64 as u64
                } else {
                    let s = usize::from(insn.src);
                    //.get returns None for any number past the last slot
                    *regs
                        .get(s)
                        .ok_or(VmError::InvalidRegister { pc: here, reg: s })?
                };

                //Assign dst value
                let dst_value: u64 =
                    *regs
                        .get(usize::from(insn.dst))
                        .ok_or(VmError::InvalidRegister {
                            pc: here,
                            reg: usize::from(insn.dst),
                        })?;
                // Applying the operations and checking if they work
                let result: u64 = match code {
                    0xb0 if insn.off == 0 => operand,
                    0x00 if insn.off == 0 => dst_value.wrapping_add(operand),
                    0x10 if insn.off == 0 => dst_value.wrapping_sub(operand),
                    0x20 if insn.off == 0 => dst_value.wrapping_mul(operand),
                    0x30 if insn.off == 0 => dst_value.checked_div(operand).unwrap_or(0),
                    0x30 if insn.off == 1 => {
                        if operand != 0 {
                            (dst_value as i64)
                                .checked_div(operand as i64)
                                .unwrap_or(i64::MIN) as u64
                        } else {
                            0
                        }
                    }
                    0x40 if insn.off == 0 => dst_value | operand,
                    0x50 if insn.off == 0 => dst_value & operand,
                    0x60 if insn.off == 0 => dst_value << (operand & 63),
                    0x70 if insn.off == 0 => dst_value >> (operand & 63),
                    0x80 if insn.off == 0 && source == SOURCE_K => dst_value.wrapping_neg(),
                    0x90 if insn.off == 0 => dst_value.checked_rem(operand).unwrap_or(dst_value),
                    0x90 if insn.off == 1 => {
                        if operand != 0 {
                            (dst_value as i64).checked_rem(operand as i64).unwrap_or(0) as u64
                        } else {
                            dst_value
                        }
                    }
                    0xa0 if insn.off == 0 => dst_value ^ operand,
                    0xb0 if source == 0x08 && matches!(insn.off, 8 | 16 | 32) => {
                        if insn.off == 8 {
                            operand as i8 as i64 as u64
                        } else if insn.off == 16 {
                            operand as i16 as i64 as u64
                        } else {
                            operand as i32 as i64 as u64
                        }
                    }
                    0xc0 if insn.off == 0 => ((dst_value as i64) >> (operand & 63)) as u64,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                //Write result into dst
                let r = usize::from(insn.dst);
                match regs.get_mut(r) {
                    Some(slot) if r != 10 => *slot = result,
                    Some(_) => return Err(VmError::ReadOnlyRegister { pc: here, reg: r }),
                    None => return Err(VmError::InvalidRegister { pc: here, reg: r }),
                };
            }
            //ALU 32 bit
            0x04 => {
                //Assign operand value either as imm or src
                let operand: u32 = if source == SOURCE_K {
                    insn.imm as u32
                } else {
                    let s = usize::from(insn.src);
                    //.get returns None for any number past the last slot
                    *regs
                        .get(s)
                        .ok_or(VmError::InvalidRegister { pc: here, reg: s })?
                        as u32
                };

                //Assign dst value
                let dst_value: u32 =
                    *regs
                        .get(usize::from(insn.dst))
                        .ok_or(VmError::InvalidRegister {
                            pc: here,
                            reg: usize::from(insn.dst),
                        })? as u32;
                // Applying the operations and checking if they work
                let result: u32 = match code {
                    0xb0 => operand,
                    0x00 => dst_value.wrapping_add(operand),
                    0x10 => dst_value.wrapping_sub(operand),
                    0x40 => dst_value | operand,
                    0x50 => dst_value & operand,
                    0x60 => dst_value << (operand & 31),
                    0x70 => dst_value >> (operand & 31),
                    0x80 if source == SOURCE_K => dst_value.wrapping_neg(),
                    0xa0 => dst_value ^ operand,
                    0xc0 => ((dst_value as i32) >> (operand & 31)) as u32,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                //Write result into dst
                let r = usize::from(insn.dst);
                match regs.get_mut(r) {
                    Some(slot) if r != 10 => *slot = u64::from(result),
                    Some(_) => return Err(VmError::ReadOnlyRegister { pc: here, reg: r }),
                    None => return Err(VmError::InvalidRegister { pc: here, reg: r }),
                };
            }

            _ => {
                return Err(VmError::BadOpcode {
                    pc: here,
                    opcode: insn.opcode,
                });
            }
        };
    }

    Err(VmError::BudgetExceeded { pc })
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
    #[test]
    fn run_tests() {
        // mov %r4, -201; add32 %r4, 0x2e; mov %r0, %r4; exit
        let p = [
            0xb7, 0x04, 0x00, 0x00, 0x37, 0xff, 0xff, 0xff, 0x04, 0x04, 0x00, 0x00, 0x2e, 0x00,
            0x00, 0x00, 0xbf, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x0000_0000_ffff_ff65));

        // mov %r1, 5 ; then NEG with the source bit set (0x8f, typed by hand) ; exit
        let p = [
            0xb7, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x8f, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::BadOpcode {
                pc: 1,
                opcode: 0x8f
            })
        );

        // mov %r3, %r11 (0xbf, register byte 0xb3: src = 11, dst = 3, typed by hand) ; exit
        let p = [
            0xbf, 0xb3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::InvalidRegister { pc: 0, reg: 11 })
        );

        // mov %r1, -64 ; rsh %r1, 2 ; mov %r0, %r1 ; exit
        let rsh = [
            0xb7, 0x01, 0x00, 0x00, 0xc0, 0xff, 0xff, 0xff, 0x77, 0x01, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0xbf, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        // the same, with arsh (0xc7) instead of rsh (0x77)
        let arsh = [
            0xb7, 0x01, 0x00, 0x00, 0xc0, 0xff, 0xff, 0xff, 0xc7, 0x01, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0xbf, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&rsh, &mut []), Ok(0x3fff_ffff_ffff_fff0)); // zeros came in from the left
        assert_eq!(run(&arsh, &mut []), Ok(0xffff_ffff_ffff_fff0)); // sign bits came in: -16
        // ja + 1
        let ja_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&ja_bytes, &mut []), Ok(1));
        // jgt test: mov %r1, -2\nmov %r0, 3\njgt %r1, 5, +1\n mov %r0, 2,%r4\nexit
        let jgt_bytes = [
            0xb7, 0x01, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff, 0xb7, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x25, 0x01, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&jgt_bytes, &mut []), Ok(3));
        // jsgt test: mov %r1, -2\nmov %r0, 3\njsgt %r1, 5, +1\n mov %r0, 2,%r4\nexit
        let jsgt_bytes = [
            0xb7, 0x01, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff, 0xb7, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x65, 0x01, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&jsgt_bytes, &mut []), Ok(2));
        // mov %r1, 17, lsh %r1, 32, or %r1, 42, mov %r0, 1, jeq32 %r1, 42, +1, mov %r0, 2, exit
        let jeq32_bytes = [
            0xb7, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x67, 0x01, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x01, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x16, 0x01, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0xb7, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&jeq32_bytes, &mut []), Ok(1));
        // mov %r1, 17, lsh %r1, 32, or %r1, 42, mov %r0, 1, jeq %r1, 42, +1, mov %r0, 2, exit
        let jeq_bytes = [
            0xb7, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x67, 0x01, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x01, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x15, 0x01, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0xb7, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&jeq_bytes, &mut []), Ok(2));
        // ja - 1
        let ja_minus1 = [
            0x05, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&ja_minus1, &mut []),
            Err(VmError::BudgetExceeded { pc: 0 })
        );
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
}
