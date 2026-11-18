// SPDX-License-Identifier: BUSL-1.1
//! The database file header, stored in page 0.
//!
//! Payload layout (offsets are inside the page payload):
//!
//! ```text
//! 0   8  magic "ZIKRIYDB"
//! 8   4  format version
//! 12  4  page size
//! 16  8  total page count (including page 0)
//! 24  8  free list head (0 = empty)
//! 32  8  free page count
//! 40  8  catalog root page (0 = none yet)
//! 48  8  change counter (incremented on every header flush)
//! ```

use crate::error::{Result, StorageError};
use crate::page::{Page, PAGE_SIZE};

/// File magic identifying a ZikriyonDB database.
pub const MAGIC: [u8; 8] = *b"ZIKRIYDB";
/// Current on-disk format version.
pub const FORMAT_VERSION: u32 = 1;

const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 8;
const OFF_PAGE_SIZE: usize = 12;
const OFF_PAGE_COUNT: usize = 16;
const OFF_FREE_HEAD: usize = 24;
const OFF_FREE_COUNT: usize = 32;
const OFF_CATALOG_ROOT: usize = 40;
const OFF_CHANGE_COUNTER: usize = 48;

/// Decoded form of page 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    /// On-disk format version.
    pub format_version: u32,
    /// Page size the file was created with.
    pub page_size: u32,
    /// Number of pages in the database, including page 0.
    pub page_count: u64,
    /// First page of the free list, or 0 if none.
    pub free_head: u64,
    /// Number of pages in the free list.
    pub free_count: u64,
    /// Root page of the system catalog, or 0 if not yet created.
    pub catalog_root: u64,
    /// Bumped on every header flush; useful for change detection.
    pub change_counter: u64,
}

impl FileHeader {
    /// Header for a brand-new, empty database (only page 0 exists).
    pub fn new() -> Self {
        FileHeader {
            format_version: FORMAT_VERSION,
            page_size: PAGE_SIZE as u32,
            page_count: 1,
            free_head: 0,
            free_count: 0,
            catalog_root: 0,
            change_counter: 0,
        }
    }

    /// Cheap check used before checksum verification so that a foreign
    /// file reports `BadMagic` rather than a confusing checksum error.
    pub fn has_magic(page: &Page) -> bool {
        page.payload()[OFF_MAGIC..OFF_MAGIC + 8] == MAGIC
    }

    /// Write this header into `page` (which should be a fresh header page).
    pub fn encode(&self, page: &mut Page) {
        page.payload_mut()[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(&MAGIC);
        page.write_u32(OFF_VERSION, self.format_version);
        page.write_u32(OFF_PAGE_SIZE, self.page_size);
        page.write_u64(OFF_PAGE_COUNT, self.page_count);
        page.write_u64(OFF_FREE_HEAD, self.free_head);
        page.write_u64(OFF_FREE_COUNT, self.free_count);
        page.write_u64(OFF_CATALOG_ROOT, self.catalog_root);
        page.write_u64(OFF_CHANGE_COUNTER, self.change_counter);
    }

    /// Parse and validate a header page.
    pub fn decode(page: &Page) -> Result<Self> {
        if !Self::has_magic(page) {
            return Err(StorageError::BadMagic);
        }
        let format_version = page.read_u32(OFF_VERSION);
        if format_version == 0 {
            return Err(StorageError::Corrupt("format version is zero".into()));
        }
        if format_version > FORMAT_VERSION {
            return Err(StorageError::UnsupportedVersion {
                found: format_version,
                supported: FORMAT_VERSION,
            });
        }
        let page_size = page.read_u32(OFF_PAGE_SIZE);
        if page_size as usize != PAGE_SIZE {
            return Err(StorageError::PageSizeMismatch {
                found: page_size,
                expected: PAGE_SIZE as u32,
            });
        }
        let header = FileHeader {
            format_version,
            page_size,
            page_count: page.read_u64(OFF_PAGE_COUNT),
            free_head: page.read_u64(OFF_FREE_HEAD),
            free_count: page.read_u64(OFF_FREE_COUNT),
            catalog_root: page.read_u64(OFF_CATALOG_ROOT),
            change_counter: page.read_u64(OFF_CHANGE_COUNTER),
        };
        if header.page_count == 0 {
            return Err(StorageError::Corrupt("page count is zero".into()));
        }
        if header.free_head >= header.page_count || header.catalog_root >= header.page_count {
            return Err(StorageError::Corrupt(
                "header points past the end of the file".into(),
            ));
        }
        if header.free_count >= header.page_count {
            return Err(StorageError::Corrupt("free count exceeds page count".into()));
        }
        Ok(header)
    }
}

impl Default for FileHeader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::{PageId, PageType};

    #[test]
    fn encode_decode_roundtrip() {
        let h = FileHeader {
            format_version: FORMAT_VERSION,
            page_size: PAGE_SIZE as u32,
            page_count: 10,
            free_head: 4,
            free_count: 2,
            catalog_root: 3,
            change_counter: 77,
        };
        let mut p = Page::new(PageId::HEADER, PageType::FileHeader);
        h.encode(&mut p);
        p.seal();
        assert_eq!(FileHeader::decode(&p).unwrap(), h);
    }

    #[test]
    fn rejects_future_version() {
        let mut h = FileHeader::new();
        h.format_version = FORMAT_VERSION + 1;
        let mut p = Page::new(PageId::HEADER, PageType::FileHeader);
        h.encode(&mut p);
        assert!(matches!(
            FileHeader::decode(&p),
            Err(StorageError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn rejects_wrong_page_size() {
        let mut h = FileHeader::new();
        h.page_size = 4096;
        let mut p = Page::new(PageId::HEADER, PageType::FileHeader);
        h.encode(&mut p);
        assert!(matches!(
            FileHeader::decode(&p),
            Err(StorageError::PageSizeMismatch { .. })
        ));
    }

    #[test]
    fn rejects_blank_page() {
        let p = Page::new(PageId::HEADER, PageType::FileHeader);
        assert!(matches!(FileHeader::decode(&p), Err(StorageError::BadMagic)));
    }
}