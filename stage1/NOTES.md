# Design notes: the eBPF interpreter

Why `src/lib.rs` is built the way it is. The program below appears throughout. It adds up the bytes of its input:

```
slot  bytes                     instruction
 0    b7 00 00 00 00 00 00 00   mov  %r0, 0            the sum
 1    15 02 05 00 00 00 00 00   jeq  %r2, 0, slot 7    no bytes left: go to exit
 2    71 13 00 00 00 00 00 00   ldxb %r3, [%r1+0]      load one byte
 3    0f 30 00 00 00 00 00 00   add  %r0, %r3
 4    07 01 00 00 01 00 00 00   add  %r1, 1            the next byte's address
 5    17 02 00 00 01 00 00 00   sub  %r2, 1            one byte fewer to go
 6    05 00 fa ff 00 00 00 00   ja   slot 1
 7    95 00 00 00 00 00 00 00   exit                   the result is r0
```

With the input `05 06 07` it returns `0x12` (18).

## Memory: the program sees made-up addresses

A program can reach two regions, always at the same addresses:

| Region | First address | Size | Registers at the start |
|---|---|---|---|
| Stack | `0x10_0000_0000` | 512 bytes for each function in progress | r10 = `0x10_0000_0200`, one past main's last byte |
| Input | `0x4000_0000_0000_0000` | the length of `mem` | r1 = the first address, r2 = the length |

`translate` turns such an address into real bytes. When slot 2 loads the second byte, r1 is `0x4000_0000_0000_0001`:

1. The address is at or above `0x4000_0000_0000_0000`, so it's in the input.
2. Its position is the address minus the region's first address: 1.
3. One byte from position 1 is inside the 3 bytes of input, so the load gets `06`.

All the bytes of an access must lie inside one region. An 8-byte load from the same address needs positions 1 to 8, so it
ends with `OutOfBounds`.

**Why not use real addresses?** Then r1 and r10 would tell the program where things are in the host's memory. With made-up
ones there is nothing to leak, and every load and store has to go through the one check in `translate`. It also means that
the library needs no `unsafe` code.

The stack starts as zeros on every run, so nothing from an earlier program is left in it.

## Function calls

**Each function gets its own 512 bytes of stack.** Both main and a function it calls may store at `[%r10-8]`:

| Running | r10 | `[%r10-8]` is |
|---|---|---|
| main | `0x10_0000_0200` | `0x10_0000_01f8` |
| a function called by main | `0x10_0000_0400` | `0x10_0000_03f8` |

**What a call saves** (`Frame`): the slot to come back to, and r6, r7, r8, r9 and r10. r0 to r5 aren't saved: r1 to r5 carry
the arguments, and r0 carries the result.

**Only the stacks in use can be reached:** 512 × (`depth` + 1) bytes. A function can read and write its caller's stack, because
the caller may pass it an address there. A caller can't reach the stack of a function that has ended.

**Leftovers:** a function's stack isn't cleared when it ends. If main calls `f`, which stores 77 at `[%r10-8]`, and then calls
`g`, `g` finds 77 at its own `[%r10-8]`. Both belong to the same program, so nothing leaks to another one.

### How deep calls can go: 8 here, 16 in Linux

| | Functions in progress, counting main | Stack (for Linux: its interpreter) |
|---|---|---|
| This interpreter | 9: main and 8 calls | 512 bytes each, 4,608 in all |
| Linux up to 7.1 | 8: main and 7 calls | 512 bytes shared by all of them |
| Linux from 7.2 | 16: main and 15 calls | 512 bytes shared by all of them |

Linux changed its limit in June 2026, in the commit "bpf: Raise maximum call chain depth to 16 frames". The reason it gives:
"to allow deeper call chains that Rust-BPF requires". In November 2026 its development version went on to 32, but only for
programs compiled by the JIT, because "Progs that use Rust crates nest calls deeply and hit the limit of 16 frames". The
interpreter stays at 16.

Here the limit is 8, which is also the default in uBPF, another eBPF runtime. The reason to stay there is memory. Each level
is reserved in advance, whether or not a program uses it: 512 bytes of stack and a 48-byte `Frame`.

| `MAX_FRAMES` | Stacks | Frames | Together |
|---|---|---|---|
| 8 | 4,608 | 384 | 4,992 bytes |
| 15, the same depth as Linux | 8,192 | 720 | 8,912 bytes |

An SSD controller or a microcontroller has far less memory to spare than a computer running Linux. No program here needs more
than 8 so far. If one does, `MAX_FRAMES` is the only line to change: with 15, all the tests still pass.

## Helpers

`call` with source register 0 asks for a helper by number. There is only one, number 5, because the conformance tests use it:
it returns r1 in r0, and if that is 0 the whole program ends with 0, even inside a function. Any other number is an
`UnknownHelper` error.

It exists for the tests only. A drive would offer helpers of its own, chosen by the code that calls `run`.

## Fields that an instruction doesn't use

`add %r0, %r1` is `0f 10 00 00 00 00 00 00`. It has no use for imm, so imm must be 0. With a leftover 5 there,
`0f 10 00 00 05 00 00 00`, the program is refused with `UnusedField`, as in uBPF: such a value usually means that the program
was damaged or wrongly built.

`unused_fields_are_zero` has the rules. `run_with_limit` applies them to every slot once, before the first instruction runs, so
such a program changes nothing in the input, even if the bad slot would never be reached. Checking each instruction as it
runs would do too, but it made the program at the top 25 to 32% slower. Checking once made no difference that could be
measured.

## The instruction limit

A program may execute a limited number of instructions. Then it stops with `BudgetExceeded`, so an endless loop can't hang the
drive. `run` allows 10,000. `run_with_limit` lets the caller choose.

Real work needs that choice. The program at the top executes 6 instructions for each byte and 3 more, so with `run` it manages
1,666 bytes (9,999 instructions) and stops at 1,667. A 4,096-byte block needs a limit of at least 24,579.

## Atomic instructions

`run` executes one program on one thread, so nothing can come between the load and the store of an atomic add. They are a plain
load, a calculation and a plain store. If several cores ever run programs on the same memory, that stops being enough, and
these instructions will need the processor's own atomic operations.

## When a program fails

Whatever bytes it is given, `run` returns either r0 or an error. It never panics.

An error doesn't undo what the program did before it. This program stores 9 in the first byte of its input and then calls a
helper that doesn't exist:

```
72 01 00 00 09 00 00 00   stb  [%r1+0], 9
85 00 00 00 07 00 00 00   call 7
```

`run` returns `UnknownHelper`, and the 9 is still in the input. After an error, the caller shouldn't trust the contents of
`mem`.

## On a microcontroller

The library uses only `core`, and already builds for both kinds of processor in the Raspberry Pi Pico 2. Nothing in it has to
change. The `conformance_plugin` program stays on the computer, because it needs standard input and command-line arguments. What still has to be
written for the Pico 2 is a small program that receives the bytes, calls `run` and sends back the result. `run` needs about
5 KB of the processor's own stack for the array of stacks and the frames.
