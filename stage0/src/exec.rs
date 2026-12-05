//! Executable memory on Linux, RISC-V 64.
//! Linux-specific: on the Pico 2 (no OS) this module gets rewritten; `encode` does not.

use core::ffi::{c_int, c_long, c_ulong, c_void};
use std::fmt;

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: c_long,
    ) -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn __riscv_flush_icache(start: *mut c_void, end: *mut c_void, flags: c_ulong) -> c_int;
}

//values from /usr/riscv64-linux-gnu/include/bits/mman-linux.h
const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const PROT_EXEC: c_int = 0x4;
const MAP_PRIVATE: c_int = 0x02;
const MAP_ANONYMOUS: c_int = 0x20;

/// What can go wrong.
#[derive(Debug)]
pub enum ExecError {
    Map(std::io::Error),
    Protect(std::io::Error),
    Flush(std::io::Error),
    Empty,
    TooLarge(usize),
}

/// Display for ExecError
impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::Empty => write!(f, "the buffer is empty"),
            ExecError::TooLarge(n) => {
                write!(f, "{n} instructions is too many to compute a size in bytes")
            }
            ExecError::Map(e) => write!(
                f,
                "the fresh mapping that was requested by mmap, failed with this error: {e}"
            ),
            ExecError::Protect(e) => write!(
                f,
                "something went wrong with the mprotect. see this error: {e}"
            ),
            ExecError::Flush(e) => write!(
                f,
                "something went wrong with the instruction-cache flush. see this error: {e}"
            ),
        }
    }
}

/// Generated code in memory: writable while it is filled, then executable only (never both).
pub struct ExecBuf {
    ptr: *mut c_void,
    len: usize,
}

impl ExecBuf {
    /// The task's steps: map writable memory, copy the words in,
    /// make it executable (not writable), sync the instruction cache.
    pub fn new(code: &[u32]) -> Result<Self, ExecError> {
        if code.is_empty() {
            return Err(ExecError::Empty);
        }
        let byte_len = code
            .len()
            .checked_mul(core::mem::size_of::<u32>())
            .ok_or(ExecError::TooLarge(code.len()))?;

        // Safety:
        //a fresh mapping is requested (null address, anonymous, private), so no memory already owned is touched,
        //and every argument is a valid value
        let mmap_ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                byte_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mmap_ptr == core::ptr::without_provenance_mut(usize::MAX) {
            return Err(ExecError::Map(std::io::Error::last_os_error()));
        }
        let buf = ExecBuf {
            ptr: mmap_ptr,
            len: byte_len,
        };
        //Safety: the destination is writable and big enough, it's aligned (mmap returns
        //page-aligned memory), and the two regions can't overlap.
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), mmap_ptr.cast::<u32>(), code.len())
        };
        // Safety: the mprotect changes only our own mapping so no other memory is affected. And the copy above is finished,
        //and nothing writes to that memory afterwards.
        let mprotect_result = unsafe { mprotect(mmap_ptr, byte_len, PROT_READ | PROT_EXEC) };
        if mprotect_result != 0 {
            return Err(ExecError::Protect(std::io::Error::last_os_error()));
        }
        let end = mmap_ptr
            .cast::<u8>()
            .wrapping_add(byte_len)
            .cast::<c_void>();
        // Safety: It only flushes the CPU's instruction cache for a range of our own mapping; nothing in memory is changed.
        let flush_result = unsafe { __riscv_flush_icache(mmap_ptr, end, 0) };
        if flush_result != 0 {
            return Err(ExecError::Flush(std::io::Error::last_os_error()));
        }
        Ok(buf)
    }
    /// # Safety:
    ///The words given to new() form a function following the C calling convention: arguments in a0 and a1, result in a0.
    /// This function returns (ends with a ret back through ra).
    /// It only changes registers the convention allows it to change.
    pub unsafe fn call2(&self, a: u64, b: u64) -> u64 {
        // Safety: the memory is ready (because of new()), and the caller has promised the contents are such a function.
        // new() already guarantees: the memory is mapped, holds the words, is read + execute, and the instruction cache has been flushed. So the CPU can run it.
        let pointer = unsafe {
            core::mem::transmute::<*mut c_void, extern "C" fn(u64, u64) -> u64>(self.ptr)
        };
        pointer(a, b)
    }
}

impl Drop for ExecBuf {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` are private fields, set only in `new()` right after `mmap`
        // succeeded, so they describe exactly the mapping `mmap` returned. A failed `mmap` makes
        // `new()` return early, so no `ExecBuf` (and no `drop`) exists for it. `ptr` is
        // page-aligned, as munmap(2) requires. `drop` runs at most once and `ExecBuf` is not
        // `Clone`/`Copy`, so the mapping is unmapped once; call2 only borrows &self and no copy of
        // ptr leaves this type, so no pointer into this mapping outlives drop
        // drop can't return an error, and there's nothing useful to do if it fails

        let _ = unsafe { munmap(self.ptr, self.len) };
    }
}
