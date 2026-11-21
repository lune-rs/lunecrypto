//! The one error type of lunecrypto.

use core::fmt;

/// Why a lunecrypto operation failed.
///
/// A fieldless enum with fixed numeric codes (D27). Code 0 is reserved for success in
/// the C ABI, and a code is never reused. Every decrypt, verify and parse failure is
/// [`Error::Rejected`], whatever the cause, so the error never tells a peer which check
/// failed.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
///
/// let error = Error::Rejected;
/// assert_eq!(error.code(), 1);
/// assert_eq!(error.to_string(), "rejected");
/// assert_eq!(Error::from_code(error.code()), Some(Error::Rejected));
/// ```
#[non_exhaustive]
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// Input from outside was refused: a failed decrypt, a failed verify, a malformed
    /// box or malformed key bytes. Deliberately carries no cause.
    Rejected = 1,
    /// The randomness source failed; no output was produced.
    Rng = 2,
    /// A caller-chosen numeric parameter is out of range (for example an HKDF output
    /// length above 8160, or an SPI nonce of the wrong length). Never returned for bytes
    /// received from a peer.
    InvalidParameter = 3,
}

impl Error {
    /// The stable numeric code of this error: 1, 2 or 3. Code 0 means success.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    ///
    /// assert_eq!(Error::Rejected.code(), 1);
    /// assert_eq!(Error::Rng.code(), 2);
    /// assert_eq!(Error::InvalidParameter.code(), 3);
    /// ```
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// The error with numeric code `code`, or `None` if no error has that code
    /// (including 0, which means success).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    ///
    /// assert_eq!(Error::from_code(2), Some(Error::Rng));
    /// assert_eq!(Error::from_code(0), None);
    /// ```
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Rejected),
            2 => Some(Self::Rng),
            3 => Some(Self::InvalidParameter),
            _ => None,
        }
    }

    /// The fixed lowercase message of this error, as printed by `Display`.
    const fn message(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Rng => "randomness source failed",
            Self::InvalidParameter => "invalid parameter",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use alloc::string::ToString;

    #[test]
    fn code_table_is_fixed() {
        let table = [
            (Error::Rejected, 1, "rejected"),
            (Error::Rng, 2, "randomness source failed"),
            (Error::InvalidParameter, 3, "invalid parameter"),
        ];
        for (variant, code, message) in table {
            assert_eq!(variant.code(), code);
            assert_eq!(variant.to_string(), message);
            assert_eq!(Error::from_code(code), Some(variant));
            assert_eq!(Error::from_code(variant.code()), Some(variant));
        }
        assert_eq!(Error::from_code(0), None);
        assert_eq!(Error::from_code(4), None);
        assert_eq!(Error::from_code(-1), None);
        assert_eq!(Error::from_code(i32::MAX), None);
    }
}
