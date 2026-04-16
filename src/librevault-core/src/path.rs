//! Cross-platform, unicode-normalized path representation.
//!
//! [`PointerPath`] stores a path as a UTF-8 byte sequence with forward-slash
//! separators and no leading/trailing slashes — the same representation on
//! every OS.  This prevents Windows/macOS/Linux path format differences from
//! producing diverging hashes.
//!
//! Unicode normalization (NFC) is applied on request so that files whose names
//! differ only in normalization form are treated as identical across platforms.
//! macOS NFD output is not yet automatically converted on read.

use path_slash::{PathBufExt, PathExt};
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf, StripPrefixError};
use std::str::Utf8Error;
use unicode_normalization::UnicodeNormalization;

/// Errors produced by [`PointerPath::from_path`] and [`PointerPath::as_path`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub enum NormalizationError {
    /// `path` is not under `root` (strip_prefix failed).
    PrefixError,
    /// The path contains bytes that are not valid UTF-8.
    UnicodeError,
}

impl From<Utf8Error> for NormalizationError {
    fn from(_: Utf8Error) -> Self {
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

/// A portable, normalized relative path stored as UTF-8 bytes with `/` separators.
///
/// `PointerPath` is the canonical on-wire and on-disk path representation used
/// in [`ObjectMetadata`](crate::proto::ObjectMetadata).  It is always:
/// - relative to a bucket root (no leading slash),
/// - forward-slash separated,
/// - NFC-normalized when `normalize_unicode` is requested.
#[derive(Clone)]
pub struct PointerPath(Vec<u8>);

impl PointerPath {
    /// Build a `PointerPath` from an absolute filesystem path and its bucket root.
    ///
    /// Steps applied:
    /// 1. Strip `root` prefix from `path`.
    /// 2. Convert separators to `/`.
    /// 3. If `normalize_unicode` is `true`, apply NFC normalization.
    /// 4. Trim any leading/trailing `/` characters.
    pub fn from_path(
        path: impl AsRef<Path>,
        root: impl AsRef<Path>,
        normalize_unicode: bool,
    ) -> Result<Self, NormalizationError> {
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

        // trace!("path: {:?} normalized: {:?}", path.as_ref(), normalized);

        Ok(Self(normalized.into_bytes()))
    }

    /// Reconstruct a platform-native [`PathBuf`].
    ///
    /// If `root` is provided the result is `root.join(relative_path)`;
    /// otherwise only the relative portion is returned.
    pub fn as_path(&self, root: Option<&Path>) -> Result<PathBuf, NormalizationError> {
        let normalized_str = std::str::from_utf8(&self.0)?;

        let mut denormalized = PathBuf::from_slash(normalized_str);
        if let Some(root) = root {
            denormalized = root.join(denormalized);
        }

        // macos uses a weird NFD-normalized form. It can be achieved using fileSystemRepresentation function

        // trace!("normalized: {normalized_str:?} denormalized: {denormalized:?}");

        Ok(denormalized)
    }

    /// Consume `self` and return the raw UTF-8 byte vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// Return a lowercase hex encoding of the raw bytes (useful for logging).
    pub fn hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl From<Vec<u8>> for PointerPath {
    fn from(value: Vec<u8>) -> Self {
        PointerPath(value)
    }
}
