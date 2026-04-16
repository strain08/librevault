//! Path normalization functions for cross-platform path consistency.
//!
//! These are the free-function equivalents of `librevault_core::path::PointerPath`.
//! They produce the same normalized UTF-8 byte sequences but operate without
//! the newtype wrapper, which makes them easier to use in contexts that need
//! raw `Vec<u8>`.

use log::trace;
use path_slash::{PathBufExt, PathExt};
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf, StripPrefixError};
use std::string::FromUtf8Error;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub enum NormalizationError {
    PrefixError,
    UnicodeError,
}

impl From<FromUtf8Error> for NormalizationError {
    fn from(_: FromUtf8Error) -> Self {
        NormalizationError::UnicodeError
    }
}

impl From<StripPrefixError> for NormalizationError {
    fn from(_: StripPrefixError) -> Self {
        NormalizationError::PrefixError
    }
}

impl Display for NormalizationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Convert an absolute path to a portable UTF-8 byte sequence relative to `root`.
///
/// 1. Strip the `root` prefix.
/// 2. Replace OS-specific separators with `/`.
/// 3. If `normalize_unicode` is `true`, apply NFC normalization.
/// 4. Trim leading and trailing `/` characters.
pub fn normalize(
    path: impl AsRef<Path>,
    root: impl AsRef<Path>,
    normalize_unicode: bool,
) -> Result<Vec<u8>, NormalizationError> {
    let mut normalized = path
        .as_ref()
        .strip_prefix(root)?
        .to_slash()
        .ok_or(NormalizationError::PrefixError)?
        .to_string();

    if normalize_unicode {
        normalized = normalized.nfc().collect::<String>();
    }

    normalized = String::from(normalized.trim_matches('/'));

    trace!("path: {:?} normalized: {:?}", path.as_ref(), normalized);

    Ok(normalized.into_bytes())
}

/// Reconstruct a platform-native [`PathBuf`] from a normalized byte sequence.
///
/// If `root` is `Some`, prepend it; otherwise return only the relative path.
pub fn denormalize(
    path: impl Into<Vec<u8>>,
    root: Option<&Path>,
) -> Result<PathBuf, NormalizationError> {
    let normalized_str = String::from_utf8(Into::into(path))?;
    let mut denormalized = PathBuf::from_slash(normalized_str.clone());
    if let Some(root) = root {
        denormalized = root.join(denormalized);
    }

    // macos uses a weird NFD-normalized form. It can be achieved using fileSystemRepresentation function

    trace!("normalized: {normalized_str:?} denormalized: {denormalized:?}");

    Ok(denormalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_simple() {
        assert_eq!(
            normalize(Path::new("/home/123/123.txt"), Path::new("/home/123"), true).unwrap(),
            b"123.txt".to_vec()
        );
    }

    #[test]
    fn test_no_trailing_slash() {
        assert_eq!(
            normalize(
                Path::new("/home/123/123.txt/"),
                Path::new("/home/123"),
                true
            )
            .unwrap(),
            b"123.txt".to_vec()
        );
    }

    #[test]
    fn test_no_normalization() {
        let path_nfd = Path::new("/home/123/é.txt");
        let path_nfc = "é.txt".to_string().into_bytes();
        assert_ne!(
            normalize(path_nfd, Path::new("/home/123"), false).unwrap(),
            path_nfc
        );
        assert_eq!(
            normalize(path_nfd, Path::new("/home/123"), true).unwrap(),
            path_nfc
        );
    }

    #[test]
    fn test_de_simple() {
        assert_eq!(
            denormalize(b"123.txt".to_vec(), Some(Path::new("/home/123"))).unwrap(),
            PathBuf::from("/home/123/123.txt")
        );
    }
}
