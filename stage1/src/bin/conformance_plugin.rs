//! The program that bpf_conformance_runner starts once per test.
//!
//! The protocol (read from the runner's source, lib/src/bpf_conformance.cc):
//! - stdin: the program's bytes, written as hex pairs separated by spaces (for example `b7  00  00 ...`)
//! - first command-line argument, only if the test has a `-- mem` section: the memory bytes, same format
//! - stdout: r0 in hexadecimal (no `0x`), then a newline; exit status 0
//! - on failure: a message on stderr and a non-zero exit status (the runner reports it as an ERROR)
//!
//! Unlike the library, this program runs on the laptop, so it may use `std`.

use std::io::{self, Read};
use std::process::ExitCode;

/// Turns text like "b7  00  0a" into bytes [0xb7, 0x00, 0x0a], or an error message.
fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    text.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).map_err(|e| format!("bad entry {t:?}: {e}")))
        .collect::<Result<Vec<u8>, String>>()
}

fn main() -> ExitCode {
    let mut input = String::new();

    if let Err(e) = io::stdin().read_to_string(&mut input) {
        eprintln!("Failed to read stdin: {e}");
        return ExitCode::FAILURE;
    }
    let program_bytes = match parse_hex(&input) {
        Ok(program_bytes) => program_bytes,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // mut is the permission to change the memory, because programs can store into it
    let mut memory_bytes = match std::env::args().nth(1) {
        Some(arg) => match parse_hex(&arg) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
        None => Vec::new(),
    };

    match ebpf::run(&program_bytes, &mut memory_bytes) {
        Ok(r0) => {
            println!("{r0:x}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_hex_test() {
        assert_eq!(parse_hex("b7  0a"), Ok(vec![0xb7, 0x0a]));
        assert!(parse_hex("b7,0a").is_err());
        assert!(parse_hex("b7  zz").is_err());
    }
}
