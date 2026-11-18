// SPDX-License-Identifier: BUSL-1.1
//! The pager: page-granular access to a database file.
//!
//! * Every read verifies the page CRC.
//! * Every write seals (re-checksums) the page first.
//! * Free pages form a singly linked list headed in the file header.
//!
//! The pager is deliberately simple and *not* crash-atomic on its own: a power
//! cut mid-write can tear a page, which the CRC will then detect. Making
//! multi-page updates atomic is the job of the write-ahead log layered above.
//!
//! Header changes (page count, free list) live in memory until
//! [`Pager::flush_header`] or [`Pager::sync`] is called. Pages appended after
//! the last flushed header are simply overwritten on the next allocation.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::error::{Result, StorageError};
use crate::file_header::FileHeader;
use crate::fileio;
use crate::page::{Page, PageId, PageType, PAGE_SIZE};

/// Page-level access to one database file.
#[derive(Debug)]
pub struct Pager {
    file: File,
    path: PathBuf,
    header: FileHeader,
    header_dirty: bool,
}

impl Pager {
    /// Create a new database file. Fails if the file already exists.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        let mut pager = Pager {
            file,
            path,
            header: FileHeader::new(),
            header_dirty: true,
        };
        pager.sync()?;
        Ok(pager)
    }

    /// Open an existing database file and validate its header.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let len = file.metadata()?.len();
        if len < PAGE_SIZE as u64 {
            return Err(StorageError::BadMagic);
        }

        let mut raw = vec![0u8; PAGE_SIZE];
        fileio::read_exact_at(&file, &mut raw, 0)?;
        let page = Page::from_vec(PageId::HEADER, raw)?;
        if !FileHeader::has_magic(&page) {
            return Err(StorageError::BadMagic);
        }
        page.verify()?;
        let header = FileHeader::decode(&page)?;

        let required = header
            .page_count
            .checked_mul(PAGE_SIZE as u64)
            .ok_or_else(|| StorageError::Corrupt("page count overflows file size".into()))?;
        if len < required {
            return Err(StorageError::Corrupt(format!(
                "file is truncated: {len} bytes on disk, header expects {required}"
            )));
        }

        Ok(Pager {
            file,
            path,
            header,
            header_dirty: false,
        })
    }

    /// Open the file if it exists, otherwise create it.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        if path.as_ref().exists() {
            Self::open(path)
        } else {
            Self::create(path)
        }
    }

    /// Raw handle to the database file (used by WAL checkpointing).
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// The header as last loaded from / flushed to disk.
    pub(crate) fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Re-read and validate page 0 after the WAL has rewritten it.
    pub(crate) fn reload_header(&mut self) -> Result<()> {
        let mut raw = vec![0u8; PAGE_SIZE];
        fileio::read_exact_at(&self.file, &mut raw, 0)?;
        let page = Page::from_vec(PageId::HEADER, raw)?;
        if !FileHeader::has_magic(&page) {
            return Err(StorageError::BadMagic);
        }
        page.verify()?;
        self.header = FileHeader::decode(&page)?;
        self.header_dirty = false;
        Ok(())
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Total pages in the database, including the header page.
    pub fn page_count(&self) -> u64 {
        self.header.page_count
    }

    /// Pages currently on the free list.
    pub fn free_count(&self) -> u64 {
        self.header.free_count
    }

    /// Root page of the system catalog, if one has been set.
    pub fn catalog_root(&self) -> Option<PageId> {
        match self.header.catalog_root {
            0 => None,
            n => Some(PageId(n)),
        }
    }

    /// Record the catalog root page (persisted on the next header flush).
    pub fn set_catalog_root(&mut self, root: PageId) -> Result<()> {
        self.check_data_page(root)?;
        self.header.catalog_root = root.0;
        self.header_dirty = true;
        Ok(())
    }

    /// Read and checksum-verify a page.
    pub fn read_page(&self, id: PageId) -> Result<Page> {
        if id.0 >= self.header.page_count {
            return Err(StorageError::PageOutOfRange(id, self.header.page_count));
        }
        let mut raw = vec![0u8; PAGE_SIZE];
        fileio::read_exact_at(&self.file, &mut raw, id.offset())?;
        let page = Page::from_vec(id, raw)?;
        page.verify()?;
        Ok(page)
    }

    /// Seal and write a page. Page 0 is managed by the pager itself.
    pub fn write_page(&mut self, page: &mut Page) -> Result<()> {
        let id = page.id();
        self.check_data_page(id)?;
        page.seal();
        fileio::write_all_at(&self.file, page.as_bytes(), id.offset())?;
        Ok(())
    }

    /// Allocate a page, reusing the free list first, otherwise extending the
    /// file. The returned page is typed `Free`; the caller must write it with
    /// its real type, or [`Pager::free`] it again, to avoid leaking it.
    pub fn allocate(&mut self) -> Result<PageId> {
        if self.header.free_head != 0 {
            let id = PageId(self.header.free_head);
            let page = self.read_page(id)?;
            if page.page_type()? != PageType::Free {
                return Err(StorageError::Corrupt(format!(
                    "free list points at non-free page {id}"
                )));
            }
            let next = page.read_u64(0);
            let remaining = self.header.free_count.checked_sub(1).ok_or_else(|| {
                StorageError::Corrupt("free list is longer than its recorded count".into())
            })?;
            self.header.free_head = next;
            self.header.free_count = remaining;
            self.header_dirty = true;
            return Ok(id);
        }

        let id = PageId(self.header.page_count);
        let mut page = Page::new(id, PageType::Free);
        self.header.page_count += 1;
        if let Err(e) = self.write_page(&mut page) {
            self.header.page_count -= 1;
            return Err(e);
        }
        self.header_dirty = true;
        Ok(id)
    }

    /// Return a page to the free list. Double frees are detected.
    pub fn free(&mut self, id: PageId) -> Result<()> {
        self.check_data_page(id)?;
        let existing = self.read_page(id)?;
        if existing.page_type()? == PageType::Free {
            return Err(StorageError::Corrupt(format!("double free of page {id}")));
        }
        let mut page = Page::new(id, PageType::Free);
        page.write_u64(0, self.header.free_head);
        self.write_page(&mut page)?;
        self.header.free_head = id.0;
        self.header.free_count += 1;
        self.header_dirty = true;
        Ok(())
    }

    /// Persist the in-memory header (page 0) if it changed.
    pub fn flush_header(&mut self) -> Result<()> {
        if !self.header_dirty {
            return Ok(());
        }
        let mut next = self.header.clone();
        next.change_counter += 1;
        let mut page = Page::new(PageId::HEADER, PageType::FileHeader);
        next.encode(&mut page);
        page.seal();
        fileio::write_all_at(&self.file, page.as_bytes(), 0)?;
        self.header = next;
        self.header_dirty = false;
        Ok(())
    }

    /// Flush the header and force all data to stable storage.
    pub fn sync(&mut self) -> Result<()> {
        self.flush_header()?;
        self.file.sync_all()?;
        Ok(())
    }

    fn check_data_page(&self, id: PageId) -> Result<()> {
        if id == PageId::HEADER {
            return Err(StorageError::InvalidArgument(
                "page 0 is reserved for the file header",
            ));
        }
        if id.0 >= self.header.page_count {
            return Err(StorageError::PageOutOfRange(id, self.header.page_count));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    fn tmp_db() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.zdb");
        (dir, path)
    }

    fn fill(pager: &mut Pager, id: PageId, byte: u8) -> Result<()> {
        let mut p = Page::new(id, PageType::Overflow);
        p.payload_mut().fill(byte);
        pager.write_page(&mut p)
    }

    #[test]
    fn create_then_reopen() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut pager = Pager::create(&path)?;
            assert_eq!(pager.page_count(), 1);
            let id = pager.allocate()?;
            fill(&mut pager, id, 0xAB)?;
            pager.set_catalog_root(id)?;
            pager.sync()?;
        }
        let pager = Pager::open(&path)?;
        assert_eq!(pager.page_count(), 2);
        assert_eq!(pager.catalog_root(), Some(PageId(1)));
        let p = pager.read_page(PageId(1))?;
        assert!(p.payload().iter().all(|&b| b == 0xAB));
        Ok(())
    }

    #[test]
    fn create_fails_if_file_exists() -> Result<()> {
        let (_d, path) = tmp_db();
        Pager::create(&path)?;
        assert!(Pager::create(&path).is_err());
        Ok(())
    }

    #[test]
    fn freed_pages_are_reused_lifo() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut pager = Pager::create(&path)?;
        let a = pager.allocate()?;
        let b = pager.allocate()?;
        let c = pager.allocate()?;
        for id in [a, b, c] {
            fill(&mut pager, id, 1)?;
        }
        assert_eq!(pager.page_count(), 4);

        pager.free(a)?;
        pager.free(c)?;
        assert_eq!(pager.free_count(), 2);

        assert_eq!(pager.allocate()?, c);
        assert_eq!(pager.allocate()?, a);
        assert_eq!(pager.free_count(), 0);
        assert_eq!(pager.page_count(), 4);
        Ok(())
    }

    #[test]
    fn free_list_survives_reopen() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut pager = Pager::create(&path)?;
            let a = pager.allocate()?;
            fill(&mut pager, a, 7)?;
            pager.free(a)?;
            pager.sync()?;
        }
        let mut pager = Pager::open(&path)?;
        assert_eq!(pager.free_count(), 1);
        assert_eq!(pager.allocate()?, PageId(1));
        Ok(())
    }

    #[test]
    fn double_free_is_rejected() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut pager = Pager::create(&path)?;
        let a = pager.allocate()?;
        fill(&mut pager, a, 1)?;
        pager.free(a)?;
        assert!(matches!(pager.free(a), Err(StorageError::Corrupt(_))));
        Ok(())
    }

    #[test]
    fn header_page_is_protected() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut pager = Pager::create(&path)?;
        let mut p = Page::new(PageId::HEADER, PageType::Overflow);
        assert!(pager.write_page(&mut p).is_err());
        assert!(pager.free(PageId::HEADER).is_err());
        Ok(())
    }

    #[test]
    fn out_of_range_read_fails() -> Result<()> {
        let (_d, path) = tmp_db();
        let pager = Pager::create(&path)?;
        assert!(matches!(
            pager.read_page(PageId(5)),
            Err(StorageError::PageOutOfRange(_, _))
        ));
        Ok(())
    }

    #[test]
    fn bit_flip_on_disk_is_detected() -> Result<()> {
        let (_d, path) = tmp_db();
        let id;
        {
            let mut pager = Pager::create(&path)?;
            id = pager.allocate()?;
            fill(&mut pager, id, 0x11)?;
            pager.sync()?;
        }
        {
            let mut f = OpenOptions::new().write(true).open(&path)?;
            f.seek(SeekFrom::Start(id.offset() + 100))?;
            f.write_all(&[0xFF])?;
            f.sync_all()?;
        }
        let pager = Pager::open(&path)?;
        assert!(matches!(
            pager.read_page(id),
            Err(StorageError::ChecksumMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn corrupt_header_is_detected_on_open() -> Result<()> {
        let (_d, path) = tmp_db();
        Pager::create(&path)?;
        {
            let mut f = OpenOptions::new().write(true).open(&path)?;
            f.seek(SeekFrom::Start(40))?;
            f.write_all(&[0xEE])?;
            f.sync_all()?;
        }
        assert!(matches!(
            Pager::open(&path),
            Err(StorageError::ChecksumMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn foreign_file_is_rejected() -> Result<()> {
        let (_d, path) = tmp_db();
        std::fs::write(&path, vec![0x42u8; PAGE_SIZE * 2])?;
        assert!(matches!(Pager::open(&path), Err(StorageError::BadMagic)));

        std::fs::write(&path, b"tiny")?;
        assert!(matches!(Pager::open(&path), Err(StorageError::BadMagic)));
        Ok(())
    }

    #[test]
    fn truncated_file_is_rejected() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut pager = Pager::create(&path)?;
            for _ in 0..3 {
                let id = pager.allocate()?;
                fill(&mut pager, id, 5)?;
            }
            pager.sync()?;
        }
        let f = OpenOptions::new().write(true).open(&path)?;
        f.set_len(PAGE_SIZE as u64 * 2)?;
        drop(f);
        assert!(matches!(Pager::open(&path), Err(StorageError::Corrupt(_))));
        Ok(())
    }

    #[test]
    fn unflushed_header_means_pages_are_reclaimed_after_crash() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut pager = Pager::create(&path)?;
            let id = pager.allocate()?;
            fill(&mut pager, id, 9)?;
            // No sync(): the header on disk still says page_count == 1.
        }
        let mut pager = Pager::open(&path)?;
        assert_eq!(pager.page_count(), 1);
        assert_eq!(pager.allocate()?, PageId(1));
        Ok(())
    }
}