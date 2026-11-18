// SPDX-License-Identifier: BUSL-1.1
//! On-disk page format.
//!
//! Every page is [`PAGE_SIZE`] bytes. The first [`PAGE_HEADER_SIZE`] bytes are
//! a fixed header; the rest is the payload owned by higher layers.
//!
//! ```text
//! offset  size  field
//! 0       4     crc32 of bytes 4..PAGE_SIZE   (little endian)
//! 4       1     page type
//! 5       1     flags
//! 6       2     reserved (zero)
//! 8       8     LSN of last change            (little endian)
//! 16      ..    payload
//! ```

use std::fmt;

use crate::error::{Result, StorageError};

/// Size of every page in bytes.
pub const PAGE_SIZE: usize = 8192;
/// Size of the fixed page header in bytes.
pub const PAGE_HEADER_SIZE: usize = 16;
/// Usable payload bytes per page.
pub const PAGE_PAYLOAD_SIZE: usize = PAGE_SIZE - PAGE_HEADER_SIZE;

const OFF_CHECKSUM: usize = 0;
const OFF_TYPE: usize = 4;
const OFF_FLAGS: usize = 5;
const OFF_LSN: usize = 8;

/// Page number. Page `n` lives at byte offset `n * PAGE_SIZE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageId(pub u64);

impl PageId {
    /// Page 0 always holds the database file header.
    pub const HEADER: PageId = PageId(0);

    /// Byte offset of this page in the database file.
    #[inline]
    pub fn offset(self) -> u64 {
        self.0 * PAGE_SIZE as u64
    }
}

impl fmt::Display for PageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// What a page is used for.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageType {
    /// Unused page (in the free list or freshly extended).
    Free = 0,
    /// Page 0, the database file header.
    FileHeader = 1,
    /// B+Tree internal node.
    BTreeInternal = 2,
    /// B+Tree leaf node.
    BTreeLeaf = 3,
    /// Overflow page for large values.
    Overflow = 4,
}

impl TryFrom<u8> for PageType {
    type Error = StorageError;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(PageType::Free),
            1 => Ok(PageType::FileHeader),
            2 => Ok(PageType::BTreeInternal),
            3 => Ok(PageType::BTreeLeaf),
            4 => Ok(PageType::Overflow),
            other => Err(StorageError::Corrupt(format!("unknown page type {other}"))),
        }
    }
}

/// An in-memory copy of one page.
#[derive(Clone)]
pub struct Page {
    id: PageId,
    buf: Box<[u8]>,
}

impl fmt::Debug for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("id", &self.id)
            .field("type", &self.page_type())
            .field("lsn", &self.lsn())
            .finish()
    }
}

impl Page {
    /// Create a zero-filled page of the given type.
    pub fn new(id: PageId, ty: PageType) -> Self {
        let mut buf = vec![0u8; PAGE_SIZE].into_boxed_slice();
        buf[OFF_TYPE] = ty as u8;
        Page { id, buf }
    }

    /// Build a page from an owned buffer (no copy). Length must be [`PAGE_SIZE`].
    pub fn from_vec(id: PageId, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != PAGE_SIZE {
            return Err(StorageError::InvalidArgument(
                "page buffer must be exactly PAGE_SIZE bytes",
            ));
        }
        Ok(Page {
            id,
            buf: bytes.into_boxed_slice(),
        })
    }

    /// Build a page by copying `bytes`. Length must be [`PAGE_SIZE`].
    pub fn from_bytes(id: PageId, bytes: &[u8]) -> Result<Self> {
        Self::from_vec(id, bytes.to_vec())
    }

    /// This page's number.
    #[inline]
    pub fn id(&self) -> PageId {
        self.id
    }

    /// Page type stored in the header.
    pub fn page_type(&self) -> Result<PageType> {
        PageType::try_from(self.buf[OFF_TYPE])
    }

    /// Change the page type.
    pub fn set_page_type(&mut self, ty: PageType) {
        self.buf[OFF_TYPE] = ty as u8;
    }

    /// Flag bits (meaning defined by the page's owner).
    pub fn flags(&self) -> u8 {
        self.buf[OFF_FLAGS]
    }

    /// Set flag bits.
    pub fn set_flags(&mut self, flags: u8) {
        self.buf[OFF_FLAGS] = flags;
    }

    /// Log sequence number of the last change to this page.
    pub fn lsn(&self) -> u64 {
        self.read_raw_u64(OFF_LSN)
    }

    /// Record the LSN of the last change.
    pub fn set_lsn(&mut self, lsn: u64) {
        self.buf[OFF_LSN..OFF_LSN + 8].copy_from_slice(&lsn.to_le_bytes());
    }

    /// CRC currently stored in the header.
    pub fn stored_checksum(&self) -> u32 {
        let mut a = [0u8; 4];
        a.copy_from_slice(&self.buf[OFF_CHECKSUM..OFF_CHECKSUM + 4]);
        u32::from_le_bytes(a)
    }

    /// CRC computed over everything after the checksum field.
    pub fn compute_checksum(&self) -> u32 {
        crc32fast::hash(&self.buf[OFF_TYPE..])
    }

    /// Compute and store the checksum. Call right before writing to disk.
    pub fn seal(&mut self) {
        let c = self.compute_checksum();
        self.buf[OFF_CHECKSUM..OFF_CHECKSUM + 4].copy_from_slice(&c.to_le_bytes());
    }

    /// Verify the stored checksum.
    pub fn verify(&self) -> Result<()> {
        let stored = self.stored_checksum();
        let computed = self.compute_checksum();
        if stored != computed {
            return Err(StorageError::ChecksumMismatch {
                page_id: self.id,
                stored,
                computed,
            });
        }
        Ok(())
    }

    /// Payload bytes (everything after the header).
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.buf[PAGE_HEADER_SIZE..]
    }

    /// Mutable payload bytes.
    #[inline]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buf[PAGE_HEADER_SIZE..]
    }

    /// The full raw page, header included.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Read a little-endian `u32` at a payload offset. Panics if out of bounds.
    pub fn read_u32(&self, payload_off: usize) -> u32 {
        let mut a = [0u8; 4];
        a.copy_from_slice(&self.payload()[payload_off..payload_off + 4]);
        u32::from_le_bytes(a)
    }

    /// Write a little-endian `u32` at a payload offset. Panics if out of bounds.
    pub fn write_u32(&mut self, payload_off: usize, v: u32) {
        self.payload_mut()[payload_off..payload_off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Read a little-endian `u64` at a payload offset. Panics if out of bounds.
    pub fn read_u64(&self, payload_off: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.payload()[payload_off..payload_off + 8]);
        u64::from_le_bytes(a)
    }

    /// Write a little-endian `u64` at a payload offset. Panics if out of bounds.
    pub fn write_u64(&mut self, payload_off: usize, v: u64) {
        self.payload_mut()[payload_off..payload_off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn read_raw_u64(&self, off: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.buf[off..off + 8]);
        u64::from_le_bytes(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_verify_ok() {
        let mut p = Page::new(PageId(3), PageType::BTreeLeaf);
        p.write_u64(0, 0xDEAD_BEEF_CAFE_F00D);
        p.set_lsn(42);
        p.seal();
        assert!(p.verify().is_ok());
        assert_eq!(p.read_u64(0), 0xDEAD_BEEF_CAFE_F00D);
        assert_eq!(p.lsn(), 42);
        assert_eq!(p.page_type().unwrap(), PageType::BTreeLeaf);
    }

    #[test]
    fn single_bit_flip_is_detected() {
        let mut p = Page::new(PageId(1), PageType::Overflow);
        p.seal();
        let mut raw = p.as_bytes().to_vec();
        raw[PAGE_SIZE - 1] ^= 0x01;
        let q = Page::from_vec(PageId(1), raw).unwrap();
        assert!(matches!(
            q.verify(),
            Err(StorageError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn unsealed_zero_page_fails_verification() {
        let q = Page::from_vec(PageId(9), vec![0u8; PAGE_SIZE]).unwrap();
        assert!(q.verify().is_err());
    }

    #[test]
    fn wrong_length_rejected() {
        assert!(Page::from_bytes(PageId(1), &[0u8; 10]).is_err());
    }

    #[test]
    fn unknown_page_type_is_corrupt() {
        assert!(matches!(
            PageType::try_from(200u8),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn page_offsets() {
        assert_eq!(PageId(0).offset(), 0);
        assert_eq!(PageId(2).offset(), 2 * PAGE_SIZE as u64);
    }
}