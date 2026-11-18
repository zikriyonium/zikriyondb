// SPDX-License-Identifier: BUSL-1.1
//! Error type for the storage layer.

use std::io;

use thiserror::Error;

use crate::page::PageId;

/// Convenient result alias used across the crate.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Every way the storage layer can fail.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Underlying operating-system I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// A page's stored CRC does not match its contents (corruption).
    #[error("page {page_id} checksum mismatch (stored {stored:#010x}, computed {computed:#010x})")]
    ChecksumMismatch {
        /// The damaged page.
        page_id: PageId,
        /// CRC found on disk.
        stored: u32,
        /// CRC computed from the page contents.
        computed: u32,
    },

    /// Page number is beyond the end of the database.
    #[error("page {0} is out of range (database has {1} pages)")]
    PageOutOfRange(PageId, u64),

    /// The file is not a ZikriyonDB database.
    #[error("not a ZikriyonDB file (bad magic)")]
    BadMagic,

    /// The file was written by a newer, incompatible version.
    #[error("unsupported format version {found} (this build supports up to {supported})")]
    UnsupportedVersion {
        /// Version found in the file.
        found: u32,
        /// Highest version this build understands.
        supported: u32,
    },

    /// The file was created with a different page size.
    #[error("page size mismatch: file uses {found}, this build uses {expected}")]
    PageSizeMismatch {
        /// Page size recorded in the file.
        found: u32,
        /// Page size compiled into this build.
        expected: u32,
    },

    /// Structural inconsistency in the file.
    #[error("database file is corrupt: {0}")]
    Corrupt(String),

    /// The caller passed an invalid argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
}