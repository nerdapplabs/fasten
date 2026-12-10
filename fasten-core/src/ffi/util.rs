use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use crate::error::{Error, FastenErrorCode};

/// Read an optional C string argument: `None` for NULL, an error for
/// invalid UTF-8.
///
/// # Safety
/// `ptr` must either be null or point to a valid, NUL-terminated C string
/// that remains valid for the duration of the returned reference.
pub(crate) unsafe fn read_opt<'a>(ptr: *const c_char) -> Result<Option<&'a str>, Error> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: caller guarantees ptr is valid and NUL-terminated.
    CStr::from_ptr(ptr).to_str().map(Some).map_err(|_| Error::InvalidUtf8)
}

/// Read a required C string argument: an error for NULL or invalid UTF-8.
///
/// # Safety
/// As for `read_opt`.
pub(crate) unsafe fn read_req<'a>(ptr: *const c_char) -> Result<&'a str, Error> {
    read_opt(ptr)?.ok_or(Error::NullArg)
}

/// Write an error message into the caller-provided `*out_err` slot.
///
/// The C caller must free the string with `fasten_store_free_str`. If
/// `out_err` is null the message is dropped.
///
/// # Safety
/// `out_err`, if non-null, must point to a writable `*mut c_char` slot.
pub(crate) unsafe fn set_error(out_err: *mut *mut c_char, msg: &str) {
    if out_err.is_null() {
        return;
    }
    // Replace interior NUL bytes so the string stays valid as a C string.
    let safe_msg = msg.replace('\0', "\\0");
    match CString::new(safe_msg) {
        Ok(cs) => *out_err = cs.into_raw(),
        Err(_) => {
            // Fallback: a generic message that is guaranteed NUL-free.
            if let Ok(cs) = CString::new("fasten-core: error (non-UTF-8 detail)") {
                *out_err = cs.into_raw();
            }
        }
    }
}

// Helpers for the `_buf` variants, which write into caller-owned buffers.

/// Write `s` into a caller-provided `[u8; buf_len]` buffer (NUL-terminated).
///
/// Returns bytes written (exclusive of NUL) on success.
/// Returns `-(ErrUnknown as i32)` if `buf` is null, `buf_len` is 0, or the
/// buffer is too small; in that case it holds the longest prefix of `s`
/// that ends on a whole character, NUL-terminated.
///
/// # Safety
/// `buf`, if non-null, must point to at least `buf_len` writable bytes.
// Callers pass a u32 buf_len; only a string over i32::MAX bytes would wrap.
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub(crate) unsafe fn write_to_buf(buf: *mut u8, buf_len: usize, s: &str) -> i32 {
    if buf.is_null() || buf_len == 0 {
        return -(FastenErrorCode::ErrUnknown as i32);
    }
    let bytes = s.as_bytes();
    if bytes.len() + 1 > buf_len {
        // Truncate; the negative return tells the caller.
        let n = char_floor(s, buf_len - 1);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
        *buf.add(n) = 0;
        return -(FastenErrorCode::ErrUnknown as i32);
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
    *buf.add(bytes.len()) = 0;
    bytes.len() as i32
}

/// The largest `n <= max` at which `s` can be cut without splitting a
/// character.
fn char_floor(s: &str, max: usize) -> usize {
    let mut n = max.min(s.len());
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    n
}

/// Write an error message into `buf` (NUL-terminated, cut on a character
/// boundary to fit) and return `-(code as i32)`.
///
/// # Safety
/// `buf`, if non-null, must point to at least `buf_len` writable bytes.
pub(crate) unsafe fn write_err_to_buf(
    buf:     *mut u8,
    buf_len: usize,
    msg:     &str,
    code:    FastenErrorCode,
) -> i32 {
    if !buf.is_null() && buf_len > 0 {
        let bytes = msg.as_bytes();
        let n = char_floor(msg, buf_len - 1);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    -(code as i32)
}
