//! An eBPF interpreter (RFC 9669).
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
const SOURCE_X: u8 = 0x08;
/// Address of the first stack byte.
const STACK_BASE: u64 = 0x10_0000_0000;
/// Address of `mem[0]`.
const INPUT_BASE: u64 = 0x4000_0000_0000_0000;
/// Bytes of stack.
const STACK_SIZE: usize = 512;
/// main isn't counted: 8 means main and 8 calls. Linux's number does count main.
const MAX_FRAMES: usize = 8;
/// Bytes for main's stack, plus one more stack for each call in progress.
const ALL_STACKS: usize = STACK_SIZE * (MAX_FRAMES + 1);

/// What can go wrong while running a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// The program counter left the program (for example: no `exit` at the end).
    PcOutOfRange(usize),
    /// An opcode this interpreter doesn't implement.
    BadOpcode {
        pc: usize,
        opcode: u8,
    },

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
    /// A load or store outside the stack and the input memory.
    OutOfBounds {
        pc: usize,
        addr: u64,
    },
    /// More calls in progress than there is room for in `frames`.
    TooManyCalls {
        pc: usize,
    },
    /// The program called a helper that this interpreter doesn't have.
    UnknownHelper {
        pc: usize,
        id: i32,
    },
    /// The instruction has something in a field that it doesn't use.
    UnusedField {
        pc: usize,
        opcode: u8,
    },
}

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
            VmError::OutOfBounds { pc, addr } => {
                write!(
                    f,
                    "Out-of-bounds memory access at PC {pc}: address 0x{addr:016x}"
                )
            }
            VmError::TooManyCalls { pc } => {
                write!(
                    f,
                    "More calls in progress than there is room for in frames. At PC: {pc}"
                )
            }
            VmError::UnknownHelper { pc, id } => {
                write!(f, "Unknown helper function ID {id} at PC {pc}")
            }
            VmError::UnusedField { pc, opcode } => {
                write!(
                    f,
                    "opcode 0x{opcode:02X} at PC {pc}: a field it doesn't use isn't 0"
                )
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

#[derive(Debug, Clone, Copy, Default)]
struct Frame {
    return_pc: usize,
    saved: [u64; 4],
    saved_r10: u64,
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

/// Turns a program's address into the bytes it means.
/// Returns a slice of exactly `len` bytes from `mem` or `stack`,
/// or `OutOfBounds` if any of those bytes doesn't exist.
fn translate<'a>(
    mem: &'a mut [u8],
    stack: &'a mut [u8],
    pc: usize,
    addr: u64,
    len: usize,
) -> Result<&'a mut [u8], VmError> {
    // The one error this function can return.
    let oob = VmError::OutOfBounds { pc, addr };

    // Which region? The input starts above the stack, so one comparison decides.
    let (base, region) = if addr >= INPUT_BASE {
        (INPUT_BASE, mem)
    } else {
        (STACK_BASE, stack)
    };

    //position = addr - base, as a usize
    let position: usize = addr
        .checked_sub(base)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(oob)?;

    // end = position + len
    let end: usize = len.checked_add(position).ok_or(oob)?;

    // the bytes from position up to end (not including end) of `region`

    //Turning Some(x) into Ok(x) and None into an error is exactly what .ok_or(...) does, so the whole match fits on one line:
    region.get_mut(position..end).ok_or(oob)
}

fn read_reg(regs: &[u64; 11], reg: u8, pc: usize) -> Result<u64, VmError> {
    let r: usize = usize::from(reg);
    let value: u64 = *regs.get(r).ok_or(VmError::InvalidRegister { pc, reg: r })?;
    Ok(value)
}

fn write_reg(regs: &mut [u64; 11], reg: u8, pc: usize, value: u64) -> Result<(), VmError> {
    let r = usize::from(reg);
    match regs.get_mut(r) {
        Some(slot) if r != 10 => *slot = value,
        Some(_) => return Err(VmError::ReadOnlyRegister { pc, reg: r }),
        None => return Err(VmError::InvalidRegister { pc, reg: r }),
    }
    Ok(())
}

/// Runs `program` (raw eBPF bytes, little-endian) with `mem` as its input memory, and returns r0.
///
/// Conventions used by the bpf_conformance tests:
/// - r2 holds the length of `mem` in bytes when the program starts
/// - r0 at `exit` is the program's result
pub fn run(program: &[u8], mem: &mut [u8]) -> Result<u64, VmError> {
    run_with_limit(program, mem, 10_000)
}

/// True if every field that this instruction doesn't use is 0.
fn unused_fields_are_zero(insn: &Insn) -> bool {
    let class = insn.opcode & 0x07;
    let source = insn.opcode & 0x08;

    match insn.opcode {
        0x05 => insn.dst == 0 && insn.src == 0 && insn.imm == 0,
        0x06 => insn.dst == 0 && insn.src == 0 && insn.off == 0,
        0x85 => insn.dst == 0 && insn.off == 0,
        0x95 => insn.dst == 0 && insn.src == 0 && insn.off == 0 && insn.imm == 0,
        0x84 | 0x87 => insn.src == 0 && insn.imm == 0,
        0xd4 | 0xd7 | 0xdc => insn.src == 0 && insn.off == 0,

        // atomics use all four fields; lddw has its own check, in its arm
        0xc3 | 0xdb | 0x18 => true,

        // everything else follows from the class
        _ => match class {
            0x04..=0x07 if source == SOURCE_K => insn.src == 0,
            0x04..=0x07 if source == SOURCE_X => insn.imm == 0,
            0x01 | 0x03 => insn.imm == 0,
            0x02 => insn.src == 0,
            _ => true,
        },
    }
}

/// Like `run`, but stops after `limit` instructions instead of 10,000.
pub fn run_with_limit(program: &[u8], mem: &mut [u8], limit: usize) -> Result<u64, VmError> {
    // Each run gets fresh registers. Every call to run is a new program starting from a clean state. Nothing left over from a previous program can leak into the next one, which matters when untrusted programs run one after another on an SSD.
    let mut regs = [0u64; 11];

    if program.is_empty() || !program.len().is_multiple_of(8) {
        return Err(VmError::InvalidProgramLength { len: program.len() });
    }
    let mut slot: usize = 0;
    while slot < program.len() / 8 {
        let insn = decode(program, slot)?;
        if !unused_fields_are_zero(&insn) {
            return Err(VmError::UnusedField {
                pc: slot,
                opcode: insn.opcode,
            });
        }
        // the second slot of lddw isn't an instruction: step over it
        slot = slot.wrapping_add(if insn.opcode == 0x18 { 2 } else { 1 });
    }
    regs[2] = mem.len() as u64;
    regs[1] = INPUT_BASE;
    regs[10] = STACK_BASE.wrapping_add(STACK_SIZE as u64);
    let mut stack = [0u8; ALL_STACKS];

    let mut pc: usize = 0;
    let mut frames = [Frame::default(); MAX_FRAMES];
    let mut depth: usize = 0;
    for _ in 0..limit {
        let insn = decode(program, pc)?;
        let class = insn.opcode & 0x07;
        let source = insn.opcode & 0x08;
        let code = insn.opcode & 0xf0;
        let here = pc;
        pc = pc.wrapping_add(1);
        // bytes of stack in use: main's part, plus one for each call in progress
        let in_use: usize = STACK_SIZE.wrapping_mul(depth.wrapping_add(1));
        match class {
            //64-bit and 32-bit JMP
            0x05 | 0x06 => {
                //wide is used to keep track of JMP
                let wide = class == 0x05; // true for JMP, false for JMP32
                // EXIT handling
                if wide && code == 0x90 && source == SOURCE_K {
                    // no call in progress: the program itself ends
                    if depth == 0 {
                        return Ok(regs[0]);
                    }

                    depth = depth.wrapping_sub(1);

                    // read the newest note: the frame at position `depth`
                    let frame: Frame = *frames
                        .get(depth)
                        .ok_or(VmError::TooManyCalls { pc: here })?;

                    // put r6, r7, r8, r9 and r10 back
                    regs[6] = frame.saved[0];
                    regs[7] = frame.saved[1];
                    regs[8] = frame.saved[2];
                    regs[9] = frame.saved[3];
                    regs[10] = frame.saved_r10;

                    pc = frame.return_pc;

                    continue;
                }

                // CALL handling
                if wide && code == 0x80 && source == SOURCE_K {
                    // a helper: a ready-made function that runs right here
                    if insn.src == 0 {
                        if insn.imm != 5 {
                            return Err(VmError::UnknownHelper {
                                pc: here,
                                id: insn.imm,
                            });
                        }

                        regs[0] = regs[1];

                        if regs[0] == 0 {
                            return Ok(regs[0]);
                        }

                        continue;
                    }
                    // only calls to a function in this program, any other kind of call isn't supported
                    if insn.src != 1 {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }

                    let frame = Frame {
                        return_pc: pc,
                        saved: [regs[6], regs[7], regs[8], regs[9]],
                        saved_r10: regs[10],
                    };

                    match frames.get_mut(depth) {
                        Some(slot) => *slot = frame,
                        None => return Err(VmError::TooManyCalls { pc: here }),
                    };

                    depth = depth.wrapping_add(1);

                    regs[10] = regs[10].wrapping_add(STACK_SIZE as u64);

                    pc = i64::try_from(pc)
                        .ok() // usize -> i64     (None if too big)
                        .and_then(|p| p.checked_add(i64::from(insn.imm))) // add              (None on overflow)
                        .and_then(|t| usize::try_from(t).ok())
                        .ok_or(VmError::PcOutOfRange(here))?; // i64 -> usize     (None if below 0)

                    // the jump is done: go straight to the next instruction
                    continue;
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
                        let dst_value: u64 = read_reg(&regs, insn.dst, here)?;

                        let operand: u64 = if source == SOURCE_K {
                            insn.imm as i64 as u64
                        } else {
                            read_reg(&regs, insn.src, here)?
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
                    read_reg(&regs, insn.src, here)?
                };

                //Assign dst value
                let dst_value: u64 = read_reg(&regs, insn.dst, here)?;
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
                    0xb0 if source == SOURCE_X && matches!(insn.off, 8 | 16 | 32) => {
                        if insn.off == 8 {
                            operand as i8 as i64 as u64
                        } else if insn.off == 16 {
                            operand as i16 as i64 as u64
                        } else {
                            operand as i32 as i64 as u64
                        }
                    }
                    0xc0 if insn.off == 0 => ((dst_value as i64) >> (operand & 63)) as u64,
                    0xd0 if source == SOURCE_K && matches!(insn.imm, 16 | 32 | 64) => {
                        if insn.imm == 16 {
                            (dst_value as u16).swap_bytes() as u64
                        } else if insn.imm == 32 {
                            (dst_value as u32).swap_bytes() as u64
                        } else {
                            dst_value.swap_bytes()
                        }
                    }

                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                //Write result into dst
                write_reg(&mut regs, insn.dst, here, result)?;
            }
            //ALU 32 bit
            0x04 => {
                //Assign operand value either as imm or src
                let operand: u32 = if source == SOURCE_K {
                    insn.imm as u32
                } else {
                    read_reg(&regs, insn.src, here)? as u32
                };

                //Assign 64bit dst value
                let dst_value64: u64 = read_reg(&regs, insn.dst, here)?;

                //Assign 32bit dst value
                let dst_value: u32 = dst_value64 as u32;

                // Applying the operations and checking if they work
                let result64: u64 = if code == 0xd0 {
                    match code {
                        0xd0 if source == SOURCE_K && matches!(insn.imm, 16 | 32 | 64) => {
                            if insn.imm == 16 {
                                dst_value64 & 0xFFFF
                            } else if insn.imm == 32 {
                                dst_value64 & 0xFFFF_FFFF
                            } else {
                                dst_value64
                            }
                        }
                        0xd0 if source == SOURCE_X && matches!(insn.imm, 16 | 32 | 64) => {
                            if insn.imm == 16 {
                                (dst_value64 as u16).swap_bytes() as u64
                            } else if insn.imm == 32 {
                                (dst_value64 as u32).swap_bytes() as u64
                            } else {
                                dst_value64.swap_bytes()
                            }
                        }
                        _ => {
                            return Err(VmError::BadOpcode {
                                pc: here,
                                opcode: insn.opcode,
                            });
                        }
                    }
                } else {
                    let result: u32 = match code {
                        0xb0 if insn.off == 0 => operand,
                        0x00 if insn.off == 0 => dst_value.wrapping_add(operand),
                        0x10 if insn.off == 0 => dst_value.wrapping_sub(operand),
                        0x20 if insn.off == 0 => dst_value.wrapping_mul(operand),
                        0x30 if insn.off == 0 => dst_value.checked_div(operand).unwrap_or(0),
                        0x30 if insn.off == 1 => {
                            if operand != 0 {
                                (dst_value as i32)
                                    .checked_div(operand as i32)
                                    .unwrap_or(i32::MIN) as u32
                            } else {
                                0
                            }
                        }
                        0x40 if insn.off == 0 => dst_value | operand,
                        0x50 if insn.off == 0 => dst_value & operand,
                        0x60 if insn.off == 0 => dst_value << (operand & 31),
                        0x70 if insn.off == 0 => dst_value >> (operand & 31),
                        0x80 if insn.off == 0 && source == SOURCE_K => dst_value.wrapping_neg(),
                        0x90 if insn.off == 0 => {
                            dst_value.checked_rem(operand).unwrap_or(dst_value)
                        }
                        0x90 if insn.off == 1 => {
                            if operand != 0 {
                                (dst_value as i32).checked_rem(operand as i32).unwrap_or(0) as u32
                            } else {
                                dst_value
                            }
                        }
                        0xa0 if insn.off == 0 => dst_value ^ operand,
                        0xb0 if source == SOURCE_X && matches!(insn.off, 8 | 16) => {
                            if insn.off == 8 {
                                operand as i8 as i32 as u32
                            } else {
                                operand as i16 as i32 as u32
                            }
                        }
                        0xc0 if insn.off == 0 => ((dst_value as i32) >> (operand & 31)) as u32,

                        _ => {
                            return Err(VmError::BadOpcode {
                                pc: here,
                                opcode: insn.opcode,
                            });
                        }
                    };
                    u64::from(result) // widen the 32-bit result here
                };

                //Write result into dst
                write_reg(&mut regs, insn.dst, here, result64)?;
            }
            // LD class: only lddw, the one instruction that takes two slots
            0x00 => {
                if insn.opcode != 0x18 || insn.src != 0 || insn.off != 0 {
                    return Err(VmError::BadOpcode {
                        pc: here,
                        opcode: insn.opcode,
                    });
                }
                // pc already points at the second slot. If lddw is the last slot, decode returns PcOutOfRange, and the ? passes that error on.
                let second_slot = decode(program, pc)?;
                if second_slot.opcode != 0
                    || second_slot.dst != 0
                    || second_slot.src != 0
                    || second_slot.off != 0
                {
                    return Err(VmError::BadOpcode {
                        pc: here,
                        opcode: insn.opcode,
                    });
                }

                pc = pc.wrapping_add(1);
                // build the 64-bit value from insn.imm (low half) and second_slot.imm (high half).
                let result: u64 =
                    (u64::from(second_slot.imm as u32) << 32) | u64::from(insn.imm as u32);

                //Write result into dst
                write_reg(&mut regs, insn.dst, here, result)?;
            }
            // LDX class: loads
            0x01 => {
                let size: usize = match insn.opcode & 0x18 {
                    0x00 => 4,
                    0x08 => 2,
                    0x10 => 1,
                    0x18 => 8,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                let signed: bool = match insn.opcode & 0xe0 {
                    0x60 => false,
                    0x80 if matches!(size, 1 | 2 | 4) => true,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                // Extract value of src

                let src_value: u64 = read_reg(&regs, insn.src, here)?;

                let addr: u64 = src_value.wrapping_add_signed(insn.off as i64);
                // the first `in_use` bytes of `stack`
                let used_stack = stack
                    .get_mut(..in_use)
                    .ok_or(VmError::OutOfBounds { pc: here, addr })?;
                let slice = translate(mem, used_stack, here, addr, size)?;
                // slice can be 1, 2, 4 or 8 bytes long, but from_le_bytes needs a fixed size. So copy it into the start of an array of zeros.
                let mut bytes = [0u8; 8];

                bytes
                    .get_mut(..slice.len())
                    .ok_or(VmError::OutOfBounds { pc: here, addr })?
                    .copy_from_slice(slice);

                let value = u64::from_le_bytes(bytes);
                let result: u64 = if signed {
                    match size {
                        1 => value as i8 as i64 as u64,
                        2 => value as i16 as i64 as u64,
                        4 => value as i32 as i64 as u64,
                        _ => value,
                    }
                } else {
                    value
                };
                write_reg(&mut regs, insn.dst, here, result)?;
            }

            // STX class, mode 0xc0: atomics
            0x03 if insn.opcode & 0xe0 == 0xc0 => {
                // atomics come in two sizes only: 4 and 8 bytes
                let size: usize = match insn.opcode & 0x18 {
                    0x00 => 4,
                    0x18 => 8,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };

                // the value in register src

                let value: u64 = read_reg(&regs, insn.src, here)?;
                // the address: the value in register dst (r10), plus insn.off
                let dst_value: u64 = read_reg(&regs, insn.dst, here)?;
                let addr: u64 = dst_value.wrapping_add_signed(insn.off as i64);

                let used_stack = stack
                    .get_mut(..in_use)
                    .ok_or(VmError::OutOfBounds { pc: here, addr })?;
                let slice = translate(mem, used_stack, here, addr, size)?;

                // the number that is in memory now
                let mut bytes = [0u8; 8];

                bytes
                    .get_mut(..slice.len())
                    .ok_or(VmError::OutOfBounds { pc: here, addr })?
                    .copy_from_slice(slice);

                let old: u64 = u64::from_le_bytes(bytes);

                // the new number, from `old` and `value`
                // accepts plain and fetch atomic with | condition
                let new: u64 = match insn.imm {
                    0x00 | 0x01 => old.wrapping_add(value), // add
                    0x40 | 0x41 => old | value,             // or
                    0x50 | 0x51 => old & value,             // and
                    0xa0 | 0xa1 => old ^ value,             // xor
                    0xe1 => value,
                    // cmpxchg: swap only if memory holds the expected number
                    0xf1 => {
                        // the expected number, from r0
                        let r0 = read_reg(&regs, 0, here)?;

                        let expected: u64 = if size == 4 { r0 as u32 as u64 } else { r0 };
                        // what memory holds afterwards: one number if
                        //         `old` equals `expected`, another if it doesn't
                        if old == expected { value } else { old }
                    }
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };

                // fetch: the lowest bit of imm is 1
                if insn.imm == 0xf1 {
                    // put `old` into r0
                    regs[0] = old;
                } else if insn.imm & 0x01 != 0 {
                    // write `old` into register src
                    write_reg(&mut regs, insn.src, here, old)?;
                }

                // put `new` into memory
                let new_memory = new.to_le_bytes();

                slice.copy_from_slice(
                    new_memory
                        .get(..slice.len())
                        .ok_or(VmError::OutOfBounds { pc: here, addr })?,
                );
            }

            // ST and STX classes: stores
            0x02 | 0x03 => {
                let size: usize = match insn.opcode & 0x18 {
                    0x00 => 4,
                    0x08 => 2,
                    0x10 => 1,
                    0x18 => 8,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                if insn.opcode & 0xe0 != 0x60 {
                    return Err(VmError::BadOpcode {
                        pc: here,
                        opcode: insn.opcode,
                    });
                }

                let value: u64 = match class {
                    0x02 => insn.imm as u64,
                    0x03 => read_reg(&regs, insn.src, here)?,
                    _ => {
                        return Err(VmError::BadOpcode {
                            pc: here,
                            opcode: insn.opcode,
                        });
                    }
                };
                let dst_value: u64 = read_reg(&regs, insn.dst, here)?;
                let addr: u64 = dst_value.wrapping_add_signed(insn.off as i64);
                // the first `in_use` bytes of `stack`
                let used_stack = stack
                    .get_mut(..in_use)
                    .ok_or(VmError::OutOfBounds { pc: here, addr })?;
                let slice = translate(mem, used_stack, here, addr, size)?;

                let bytes = value.to_le_bytes();

                slice.copy_from_slice(
                    bytes
                        .get(..slice.len())
                        .ok_or(VmError::OutOfBounds { pc: here, addr })?,
                );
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
    fn refused_atomic_tests() {
        // lock fetch add [%r1+0], %r10, exit: refused, and memory stays as it was
        let p = [
            0xdb, 0xa1, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let mut m = [1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            run(&p, &mut m),
            Err(VmError::ReadOnlyRegister { pc: 0, reg: 10 })
        );
        assert_eq!(m, [1, 0, 0, 0, 0, 0, 0, 0]);
        // mov %r0, 1, lock cmpxchg [%r1+0], %r10, exit: allowed, because it only reads r10
        let p = [
            0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xdb, 0xa1, 0x00, 0x00, 0xf1, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut m), Ok(1));
        assert_eq!(m, [0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00]);
    }
    #[test]
    fn instruction_limit_tests() {
        // the byte-sum program: 6 instructions for each byte, and 3 more
        let p = [
            0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x02, 0x05, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x71, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x30, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x17, 0x02,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0xfa, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut block = [1u8; 4096];
        assert_eq!(run_with_limit(&p, &mut block, 24_579), Ok(4096));
        assert_eq!(
            run_with_limit(&p, &mut block, 24_578),
            Err(VmError::BudgetExceeded { pc: 7 })
        );
        // run itself still stops after 10,000
        assert_eq!(run(&p, &mut block), Err(VmError::BudgetExceeded { pc: 4 }));
    }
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
    fn atomic_xchg_tests() {
        // stdw [%r10-8], 10, mov %r1, 3, lock xchg [%r10-8], %r1
        // ldxdw %r0, [%r10-8], lsh %r0, 8, or %r0, %r1, exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x0a, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff, 0xe1, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff,
            0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x10,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x030a));
    }
    #[test]
    fn atomic_cmpxchg_tests() {
        // each program ends by packing three numbers into r0: r0, memory, r1
        // stdw [%r10-8], 5, mov %r0, 5, mov %r1, 9, lock cmpxchg [%r10-8], %r1
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x05, 0x00,
            0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff,
            0xf1, 0x00, 0x00, 0x00, 0x79, 0xa2, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x10, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x05_09_09));
        // the same, but with mov %r0, 4
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff,
            0xf1, 0x00, 0x00, 0x00, 0x79, 0xa2, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x10, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x05_05_09));
        // the same, but with lddw %r0, 0x100000005 and lock cmpxchg32
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x05, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00,
            0x09, 0x00, 0x00, 0x00, 0xc3, 0x1a, 0xf8, 0xff, 0xf1, 0x00, 0x00, 0x00, 0x79, 0xa2,
            0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x4f, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00,
            0x00, 0x00, 0x4f, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x05_09_09));
        // the same, but with lddw %r0, 0x100000005 and lock cmpxchg
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x05, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00,
            0x09, 0x00, 0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff, 0xf1, 0x00, 0x00, 0x00, 0x79, 0xa2,
            0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x4f, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00,
            0x00, 0x00, 0x4f, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x05_05_09));
    }
    #[test]
    fn atomic_fetch_tests() {
        // stdw [%r10-8], 10, mov %r1, 3, lock fetch add [%r10-8], %r1
        // ldxdw %r0, [%r10-8], lsh %r0, 8, or %r0, %r1, exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x0a, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff, 0x01, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff,
            0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4f, 0x10,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x0d0a));
        // stw [%r10-8], -5, mov %r1, 2, lock fetch add32 [%r10-8], %r1, mov %r0, %r1, exit
        let p = [
            0x62, 0x0a, 0xf8, 0xff, 0xfb, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0xc3, 0x1a, 0xf8, 0xff, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x10, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0xffff_fffb));
        // stdw [%r10-8], 10, lock fetch add [%r10-8], %r10, exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x0a, 0x00, 0x00, 0x00, 0xdb, 0xaa, 0xf8, 0xff, 0x01, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::ReadOnlyRegister { pc: 1, reg: 10 })
        );
    }
    #[test]
    fn atomic_tests() {
        // stdw [%r10-8], 10, mov %r1, 3, lock add [%r10-8], %r1, ldxdw %r0, [%r10-8], exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x0a, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(13));
        // stdw [%r10-8], -1, mov %r1, 1, lock add32 [%r10-8], %r1, ldxdw %r0, [%r10-8], exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0xc3, 0x1a, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0xffff_ffff_0000_0000));
        // stdw [%r10-8], 12, mov %r1, 10, lock or [%r10-8], %r1, ldxdw %r0, [%r10-8], exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x0c, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x00, 0xdb, 0x1a, 0xf8, 0xff, 0x40, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(14));
    }
    #[test]
    fn helper_tests() {
        // mov %r1, 6, call 5, add %r0, 100, exit
        let p = [
            0xb7, 0x01, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x05, 0x00,
            0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(106));
        // call local f, mov %r0, 100, exit
        // f: mov %r1, 0, call 5, exit
        let p = [
            0x85, 0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x64, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x95, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0));
        // call 7, exit
        let p = [
            0x85, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::UnknownHelper { pc: 0, id: 7 })
        );
        // A call with src = 2, exit
        let p = [
            0x85, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];

        assert_eq!(
            run(&p, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x85,
            })
        );
    }
    #[test]
    fn stack_limit_tests() {
        // ldxdw %r0, [%r10+0], exit
        let p = [
            0x79, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x10_0000_0200
            })
        );
        // call local f, ldxdw %r0, [%r10+504], exit
        // f: stdw [%r10-8], 77, exit
        let p = [
            0x85, 0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x79, 0xa0, 0xf8, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7a, 0x0a, 0xf8, 0xff,
            0x4d, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&p, &mut []),
            Err(VmError::OutOfBounds {
                pc: 1,
                addr: 0x10_0000_03f8
            })
        );
    }
    #[test]
    fn function_stack_tests() {
        // stdw [%r10-8], 55, call local f, ldxdw %r0, [%r10-8], exit
        // f: stdw [%r10-8], 1, exit
        let p = [
            0x7a, 0x0a, 0xf8, 0xff, 0x37, 0x00, 0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x79, 0xa0, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x7a, 0x0a, 0xf8, 0xff, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(55));
        // 8 nested calls, and each one stores something in its own stack
        // mov %r1, 8, call local f, mov %r0, 3, exit
        // f: stdw [%r10-8], 7, add %r1, -1, jeq %r1, 0, done, call local f, done: exit
        let p = [
            0xb7, 0x01, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x7a, 0x0a, 0xf8, 0xff, 0x07, 0x00, 0x00, 0x00, 0x07, 0x01,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x15, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x85, 0x10, 0x00, 0x00, 0xfc, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(3));
    }
    #[test]
    fn call_tests() {
        // mov %r6, 100, mov %r1, 7, call local addone, add %r0, %r6, exit
        // addone: mov %r6, 1, add %r1, %r6, mov %r0, %r1, exit
        let p = [
            0xb7, 0x06, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x07, 0x00,
            0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x60, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb7, 0x06,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xbf, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(108));
        // mov %r1, 5, call local addone, exit
        // addone: add %r1, 1, call local double, exit
        // double: mov %r0, %r1, add %r0, %r0, exit
        let p = [
            0xb7, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(12));
        // f: call local f, exit
        let p = [
            0x85, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Err(VmError::TooManyCalls { pc: 0 }));
    }
    #[test]
    fn store_tests() {
        // mov %r3, 0x1234, stxh [%r10-6], %r3, ldxb %r0, [%r10-5], exit
        let p = [
            0xb7, 0x03, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00, 0x6b, 0x3a, 0xfa, 0xff, 0x00, 0x00,
            0x00, 0x00, 0x71, 0xa0, 0xfb, 0xff, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0x12));
        // stdw [%r10-16], -7, ldxdw %r0, [%r10-16], exit
        let p = [
            0x7a, 0x0a, 0xf0, 0xff, 0xf9, 0xff, 0xff, 0xff, 0x79, 0xa0, 0xf0, 0xff, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut []), Ok(0xffff_ffff_ffff_fff9));
        // stx with invalid mode 0x80, exit
        let invalid_store_mode_bytes = [
            0x8b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];

        assert_eq!(
            run(&invalid_store_mode_bytes, &mut [0u8; 8]),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x8b,
            })
        );
    }
    #[test]
    fn memory_error_tests() {
        // 1. ldxdw %r0, [%r1+1], exit
        // Read 8 bytes starting at position 1 of an 8-byte input.
        let ldx_input_oob_bytes = [
            0x79, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&ldx_input_oob_bytes, &mut [0u8; 8]),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x4000_0000_0000_0001,
            })
        );

        // 2. stb [%r10-513], 1, exit
        // Write one byte below the beginning of the 512-byte stack.
        let st_stack_oob_bytes = [
            0x72, 0x0a, 0xff, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&st_stack_oob_bytes, &mut []),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x0f_ffff_ffff,
            })
        );

        // 3. mov %r3, -1, ldxw %r0, [%r3+0], exit
        // Read 4 bytes at u64::MAX: must reject without overflow panic.
        let ldx_address_overflow_bytes = [
            0xb7, 0x03, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x61, 0x30, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&ldx_address_overflow_bytes, &mut []),
            Err(VmError::OutOfBounds {
                pc: 1,
                addr: u64::MAX,
            })
        );

        // 4. Invalid 64-bit sign-extending load (opcode 0x99), exit
        // MEMSX supports only 1, 2 and 4-byte loads.
        let ldx_invalid_signed_size_bytes = [
            0x99, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            run(&ldx_invalid_signed_size_bytes, &mut [0u8; 8]),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x99,
            })
        );
    }
    #[test]
    fn load_tests() {
        let mut m = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        // ldxh %r0, [%r1+3], exit
        let p = [
            0x69, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut m), Ok(0x5544));
        // ldxsh %r0, [%r1+6], exit
        let p = [
            0x89, 0x10, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(run(&p, &mut m), Ok(0xffff_ffff_ffff_8877));
    }
    #[test]
    fn translate_tests() {
        let mut mem = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut stack = [0u8; STACK_SIZE];
        stack[511] = 0xaa; // mark the last stack byte

        // 1. First 8 bytes of the stack: positions 0 to 7
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x10_0000_0000, 8),
            Ok(&mut [0, 0, 0, 0, 0, 0, 0, 0][..])
        );

        // 2. r10 - 8, 8 bytes: stack positions 504 to 511
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x10_0000_01f8, 8),
            Ok(&mut [0, 0, 0, 0, 0, 0, 0, 0xaa][..])
        );

        // 3. r10 - 1, 1 byte: the last stack byte
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x10_0000_01ff, 1),
            Ok(&mut [0xaa][..])
        );

        // 4. r10 - 1, 8 bytes: only the first byte exists
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x10_0000_01ff, 8),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x10_0000_01ff
            })
        );

        // 5. r10, 1 byte: one past the end of the stack
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x10_0000_0200, 1),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x10_0000_0200
            })
        );

        // 6. One byte below the beginning of the stack
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x0f_ffff_ffff, 1),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x0f_ffff_ffff
            })
        );

        // 7. Invalid address: catches usize truncation on 32-bit systems
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x11_0000_0000, 1),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x11_0000_0000
            })
        );

        // 8. r1, 1 byte: first byte of input memory
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x4000_0000_0000_0000, 1),
            Ok(&mut [1][..])
        );

        // 9. r1 + 6, 4 bytes: memory positions 6 to 9
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x4000_0000_0000_0006, 4),
            Ok(&mut [7, 8, 9, 10][..])
        );

        // 10. r1 + 7, 4 bytes: memory position 10 does not exist
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0x4000_0000_0000_0007, 4),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x4000_0000_0000_0007
            })
        );

        // 11. r1, 1 byte: empty input memory
        assert_eq!(
            translate(&mut [], &mut stack, 0, 0x4000_0000_0000_0000, 1),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: 0x4000_0000_0000_0000
            })
        );

        // 12. Null address, 8 bytes
        assert_eq!(
            translate(&mut mem, &mut stack, 0, 0, 8),
            Err(VmError::OutOfBounds { pc: 0, addr: 0 })
        );

        // 13. Maximum address, 8 bytes: must reject without overflow panic
        assert_eq!(
            translate(&mut mem, &mut stack, 0, u64::MAX, 8),
            Err(VmError::OutOfBounds {
                pc: 0,
                addr: u64::MAX
            })
        );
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
        // mov %r0, 25, mov %r1, 0, div32 %r0, %r1, exit
        let div32_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x3c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&div32_zero_bytes, &mut []), Ok(0));

        // mov %r0, 25, mov %r1, 0, div %r0, %r1, exit
        let div64_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x3f, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&div64_zero_bytes, &mut []), Ok(0));
        // mov %r0, -7, mov %r1, 0, sdiv32 %r0, %r1, exit
        let sdiv32_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x3c, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&sdiv32_zero_bytes, &mut []), Ok(0));

        // mov %r0, -7, mov %r1, 0, sdiv %r0, %r1, exit
        let sdiv64_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x3f, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&sdiv64_zero_bytes, &mut []), Ok(0));
        // mov %r0, -7, mov %r1, 0, mod32 %r0, %r1, exit
        let mod32_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x9c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&mod32_zero_bytes, &mut []), Ok(0x0000_0000_ffff_fff9));

        // mov %r0, -7, mov %r1, 0, mod %r0, %r1, exit
        let mod64_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x9f, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&mod64_zero_bytes, &mut []), Ok(0xffff_ffff_ffff_fff9));
        // mov %r0, -7, mov %r1, 0, smod32 %r0, %r1, exit
        let smod32_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x9c, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&smod32_zero_bytes, &mut []), Ok(0x0000_0000_ffff_fff9));

        // mov %r0, -7, mov %r1, 0, smod %r0, %r1, exit
        let smod64_zero_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xf9, 0xff, 0xff, 0xff, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x9f, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&smod64_zero_bytes, &mut []), Ok(0xffff_ffff_ffff_fff9));
        // mov %r0, -2147483648, sdiv32 %r0, -1, exit
        let sdiv32_overflow_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x34, 0x00, 0x01, 0x00, 0xff, 0xff,
            0xff, 0xff, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&sdiv32_overflow_bytes, &mut []),
            Ok(0x0000_0000_8000_0000)
        );

        // mov %r0, 1, lsh %r0, 63, sdiv %r0, -1, exit
        let sdiv64_overflow_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x3f, 0x00,
            0x00, 0x00, 0x37, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&sdiv64_overflow_bytes, &mut []),
            Ok(0x8000_0000_0000_0000)
        );
        // mov %r0, -2147483648, smod32 %r0, -1, exit
        let smod32_overflow_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x94, 0x00, 0x01, 0x00, 0xff, 0xff,
            0xff, 0xff, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&smod32_overflow_bytes, &mut []), Ok(0));

        // mov %r0, 1, lsh %r0, 63, smod %r0, -1, exit
        let smod64_overflow_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x3f, 0x00,
            0x00, 0x00, 0x97, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&smod64_overflow_bytes, &mut []), Ok(0));
        // mov %r0, -17, smod32 %r0, 5, exit
        let smod32_negative_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xef, 0xff, 0xff, 0xff, 0x94, 0x00, 0x01, 0x00, 0x05, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&smod32_negative_bytes, &mut []),
            Ok(0x0000_0000_ffff_fffe)
        );

        // mov %r0, -17, smod %r0, 5, exit
        let smod64_negative_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0xef, 0xff, 0xff, 0xff, 0x97, 0x00, 0x01, 0x00, 0x05, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&smod64_negative_bytes, &mut []),
            Ok(0xffff_ffff_ffff_fffe)
        );
        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, endle %r0, 32, exit
        let le32_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xd4, 0x00, 0x00, 0x00,
            0x20, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&le32_bytes, &mut []), Ok(0x0000_0000_5566_7788));

        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, endle %r0, 64, exit
        let le64_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xd4, 0x00, 0x00, 0x00,
            0x40, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&le64_bytes, &mut []), Ok(0x1122_3344_5566_7788));
        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, endbe %r0, 32, exit
        let be32_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xdc, 0x00, 0x00, 0x00,
            0x20, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&be32_bytes, &mut []), Ok(0x0000_0000_8877_6655));

        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, endbe %r0, 64, exit
        let be64_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xdc, 0x00, 0x00, 0x00,
            0x40, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&be64_bytes, &mut []), Ok(0x8877_6655_4433_2211));
        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, bswap %r0, 32, exit
        let bswap32_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xd7, 0x00, 0x00, 0x00,
            0x20, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&bswap32_bytes, &mut []), Ok(0x0000_0000_8877_6655));

        // mov %r0, 0x11223344, lsh %r0, 32, or %r0, 0x55667788, bswap %r0, 64, exit
        let bswap64_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x67, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x00, 0x00, 0x47, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0xd7, 0x00, 0x00, 0x00,
            0x40, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&bswap64_bytes, &mut []), Ok(0x8877_6655_4433_2211));
        // mov %r0, 0x11223344, bswap %r0, 24, exit
        let bswap_invalid_width_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0xd7, 0x00, 0x00, 0x00, 0x18, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&bswap_invalid_width_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 1,
                opcode: 0xd7
            })
        );
        // mov %r0, 0x11223344, endle %r0, 16, exit
        let le16_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0xd4, 0x00, 0x00, 0x00, 0x10, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&le16_bytes, &mut []), Ok(0x3344));
        // mov %r0, 0x11223344, endbe %r0, 16, exit
        let be16_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0xdc, 0x00, 0x00, 0x00, 0x10, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&be16_bytes, &mut []), Ok(0x4433));
        // mov %r0, 0x11223344, bswap %r0, 16, exit
        let bswap16_bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0xd7, 0x00, 0x00, 0x00, 0x10, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&bswap16_bytes, &mut []), Ok(0x4433));
        // lddw %r3, 0x1f2e3d4cdb6a7988, mov %r0, %r3, exit
        let lddw_sign_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0xdb, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&lddw_sign_bytes, &mut []), Ok(0x1f2e_3d4c_db6a_7988));
        // lddw %r3, 0x1f2e3d4c5b6a7988 (malformed second slot), mov %r0, %r3, exit
        let lddw_invalid_source_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x10, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_source_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );
        // lddw %r3, 0x1f2e3d4c5b6a7988, mov %r0, %r3, exit
        let lddw_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&lddw_bytes, &mut []), Ok(0x1f2e_3d4c_5b6a_7988));
        // lddw %r3, 0x1f2e3d4c5b6a7988 (invalid second opcode), mov %r0, %r3, exit
        let lddw_invalid_opcode_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x01, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_opcode_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );
        // lddw %r3, 0x1f2e3d4c5b6a7988 (invalid second dst), mov %r0, %r3, exit
        let lddw_invalid_dst_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x01, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_dst_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );
        // lddw %r3, 0x1f2e3d4c5b6a7988 (invalid second off), mov %r0, %r3, exit
        let lddw_invalid_off_bytes = [
            0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x01, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_off_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );
        // 1. lddw %r3, 0x1f2e3d4c5b6a7988 (missing second slot)
        let lddw_truncated_bytes = [0x18, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b];
        assert_eq!(
            run(&lddw_truncated_bytes, &mut []),
            Err(VmError::PcOutOfRange(1))
        );

        // 2. lddw %r10, 0x1f2e3d4c5b6a7988, exit
        let lddw_readonly_reg_bytes = [
            0x18, 0x0a, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_readonly_reg_bytes, &mut []),
            Err(VmError::ReadOnlyRegister { pc: 0, reg: 10 })
        );
        // 3. lddw %r11, 0x1f2e3d4c5b6a7988, exit
        let lddw_invalid_reg_bytes = [
            0x18, 0x0b, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_reg_bytes, &mut []),
            Err(VmError::InvalidRegister { pc: 0, reg: 11 })
        );

        // 4. ja +1, lddw %r3, 0x1f2e3d4c5b6a7988, mov %r0, %r3, exit
        // Jump directly into the second slot of LDDW
        let lddw_invalid_jump_bytes = [
            0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x03, 0x00, 0x00, 0x88, 0x79,
            0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d, 0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_jump_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 2,
                opcode: 0x00
            })
        );

        // 5. lddw %r3, 0xffffffffffffffff, mov %r0, %r3, exit
        let lddw_all_bits_bytes = [
            0x18, 0x03, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0xff, 0xff, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&lddw_all_bits_bytes, &mut []), Ok(u64::MAX));

        // 6. mov %r3, 42, lddw %r3, 0, mov %r0, %r3, exit
        let lddw_zero_bytes = [
            0xb7, 0x03, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x18, 0x03, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x30, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(run(&lddw_zero_bytes, &mut []), Ok(0));

        // 7. Malformed LDDW: slot 0 opcode = 0x10 instead of 0x18
        let lddw_invalid_first_opcode_bytes = [
            0x10, 0x03, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_first_opcode_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x10
            })
        );

        // 8. Malformed LDDW: slot 0 src = 1 instead of 0
        let lddw_invalid_first_src_bytes = [
            0x18, 0x13, 0x00, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_first_src_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );

        // 9. Malformed LDDW: slot 0 off = 1 instead of 0
        let lddw_invalid_first_off_bytes = [
            0x18, 0x03, 0x01, 0x00, 0x88, 0x79, 0x6a, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x3d,
            0x2e, 0x1f, 0xbf, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            run(&lddw_invalid_first_off_bytes, &mut []),
            Err(VmError::BadOpcode {
                pc: 0,
                opcode: 0x18
            })
        );
    }
    #[test]
    fn unused_field_tests() {
        let exit = [0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let bad: [[u8; 8]; 36] = [
            // ja: dst, src, imm
            [0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x05, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            // ja with its distance in imm: dst, src, off
            [0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x06, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
            // call: dst, off
            [0x85, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x85, 0x00, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00],
            // exit: dst, src, off, imm
            [0x95, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x95, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x95, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x95, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            // neg, 32 and 64 bits: src, imm
            [0x84, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x84, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x87, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x87, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            // le, bswap, be: src, off
            [0xd4, 0x10, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00],
            [0xd4, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00],
            [0xd7, 0x10, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00],
            [0xd7, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00],
            [0xdc, 0x10, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00],
            [0xdc, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00],
            // add32, add, jeq32, jeq with imm: src
            [0x04, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x07, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x16, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x15, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            // add32, add, jeq32, jeq with a register: imm
            [0x0c, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x0f, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x1e, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            [0x1d, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
            // ldxb, ldxsb, stxb: imm
            [0x71, 0xa0, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
            [0x91, 0xa0, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
            [0x73, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
            // stb: src
            [0x72, 0x1a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
            // ldxdw, stxdw: imm
            [0x79, 0xa0, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
            [0x7b, 0x0a, 0xf8, 0xff, 0x05, 0x00, 0x00, 0x00],
        ];
        for insn in bad {
            assert_eq!(
                run([insn, exit].as_flattened(), &mut []),
                Err(VmError::UnusedField {
                    pc: 0,
                    opcode: insn[0]
                }),
                "{insn:02x?}"
            );
        }
        // checked before anything runs: slot 1 is never reached, and still refused
        assert_eq!(
            run([exit, bad[0]].as_flattened(), &mut []),
            Err(VmError::UnusedField {
                pc: 1,
                opcode: 0x05
            })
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
