//! Every exported `lc_*` function. The only module tree in the workspace that may contain
//! `unsafe` (D15).
#![allow(unsafe_code)]

use core::ffi::{CStr, c_char};

use lunecrypto::Error;

/// Success status. Every other status is an `Error::code()`.
pub const LC_OK: i32 = 0;
/// `Error::Rejected`: input from outside was refused.
pub const LC_ERROR_REJECTED: i32 = 1;
/// `Error::Rng`: the randomness source failed.
pub const LC_ERROR_RNG: i32 = 2;
/// `Error::InvalidParameter`: a caller-chosen parameter is out of range.
pub const LC_ERROR_INVALID_PARAMETER: i32 = 3;

/// The static message of an error code, as a NUL-terminated string. Each text equals the
/// `Display` text of the matching `lunecrypto::Error` (asserted by a test).
const fn message(error: Error) -> &'static CStr {
    match error {
        Error::Rejected => c"rejected",
        Error::Rng => c"randomness source failed",
        Error::InvalidParameter => c"invalid parameter",
        // `Error` is non-exhaustive; a code the library does not know yet has no text.
        _ => c"",
    }
}

/// The message of the status `code` as a static NUL-terminated string, or NULL when
/// `code` is 0 or not a known error code.
///
/// # Errors
///
/// Never fails; NULL is the "no such code" answer.
///
/// The returned pointer is valid for the life of the program and must not be written
/// through or freed.
#[unsafe(no_mangle)]
pub extern "C" fn lc_error_message(code: i32) -> *const c_char {
    match Error::from_code(code) {
        Some(error) => message(error).as_ptr(),
        None => core::ptr::null(),
    }
}

#[cfg(test)]
mod tests {
    use core::ffi::CStr;

    use super::*;

    fn text(code: i32) -> Option<String> {
        let ptr = lc_error_message(code);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: a non-NULL result of `lc_error_message` points at a static NUL-terminated
        // string.
        Some(
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    #[test]
    fn messages_equal_display_text() {
        for code in [LC_ERROR_REJECTED, LC_ERROR_RNG, LC_ERROR_INVALID_PARAMETER] {
            let expected = Error::from_code(code).map(|error| error.to_string());
            assert!(expected.is_some(), "code {code} is known");
            assert_eq!(text(code), expected);
        }
    }

    #[test]
    fn unknown_codes_have_no_message() {
        for code in [LC_OK, 4, 255, -1, i32::MIN, i32::MAX] {
            assert_eq!(text(code), None, "code {code}");
        }
    }

    #[test]
    fn constants_match_the_library() {
        assert_eq!(LC_ERROR_REJECTED, Error::Rejected.code());
        assert_eq!(LC_ERROR_RNG, Error::Rng.code());
        assert_eq!(LC_ERROR_INVALID_PARAMETER, Error::InvalidParameter.code());
    }
}
