// SPDX-License-Identifier: BUSL-1.1
//! Transactional page store: [`Pager`] + [`Wal`].
//!
//! This is the API the upper layers (B+Tree, catalog) use.
//!
//! * One writer at a time: `begin` → `allocate`/`write_page`/`free` → `commit`.
//! * Reads see the transaction's own writes, then committed WAL frames, then
//!   the main file.
//! * `commit` is atomic and durable: after it returns `Ok`, the transaction
//!   survives power loss. If it returns `Err`, the transaction is aborted.
//! * The WAL is replayed into the main file on every `open`, so after
//!   opening, the WAL is always empty.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{Result, StorageError};
use crate::file_header::FileHeader;
use crate::page::{Page, PageId, PageType};
use crate::pager::Pager;
use crate::wal::{wal_path_for, Wal};

/// Default: checkpoint automatically once the WAL holds this many frames
/// (about 16 MiB).
pub const DEFAULT_CHECKPOINT_FRAMES: u64 = 2048;

#[derive(Debug)]
struct Txn {
    dirty: BTreeMap<PageId, Page>,
    header: FileHeader,
}

/// A crash-safe, transactional page store.
#[derive(Debug)]
pub struct Store {
    pager: Pager,
    wal: Wal,
    /// Header as of the last commit.
    header: FileHeader,
    txn: Option<Txn>,
    checkpoint_frames: u64,
    /// Held for the life of the store: keeps other processes out.
    _lock: Option<File>,
}

impl Store {
    /// Create a new database (and its WAL). Fails if either file exists.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let wal_path = wal_path_for(&path);
        let lock = acquire_lock(&path)?;
        if wal_path.exists() {
            return Err(StorageError::Corrupt(format!(
                "refusing to create database: stale WAL file {} exists",
                wal_path.display()
            )));
        }
        let pager = Pager::create(&path)?;
        let wal = Wal::open(&wal_path)?;
        let header = pager.header().clone();
        Ok(Store {
            pager,
            wal,
            header,
            txn: None,
            checkpoint_frames: DEFAULT_CHECKPOINT_FRAMES,
            _lock: lock,
        })
    }

    /// Open an existing database, recovering from any crash first.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let wal_path = wal_path_for(&path);

        // Fails first, with no side effects, if the database does not exist.
        let main = OpenOptions::new().read(true).write(true).open(&path)?;
        // Nobody else may touch the files from here on (recovery writes to them).
        let lock = acquire_lock(&path)?;

        // Recovery: replay committed WAL frames into the main file *before*
        // the pager validates the header (a crash may have left page 0 old
        // or torn; the WAL holds the authoritative copy).
        let wal = {
            let mut wal = Wal::open(&wal_path)?;
            wal.checkpoint(&main)?;
            wal
        };
        drop(main);

        let pager = Pager::open(&path)?;
        let header = pager.header().clone();
        Ok(Store {
            pager,
            wal,
            header,
            txn: None,
            checkpoint_frames: DEFAULT_CHECKPOINT_FRAMES,
            _lock: lock,
        })
    }

    /// Open the database if it exists, otherwise create it.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        if path.as_ref().exists() {
            Self::open(path)
        } else {
            Self::create(path)
        }
    }

    /// Path of the main database file.
    pub fn path(&self) -> PathBuf {
        self.pager.path().to_path_buf()
    }

    /// Change the automatic checkpoint threshold (in WAL frames).
    pub fn set_checkpoint_frames(&mut self, frames: u64) {
        self.checkpoint_frames = frames.max(1);
    }

    /// Committed frames currently in the WAL (for monitoring).
    pub fn wal_frames(&self) -> u64 {
        self.wal.frames()
    }

    /// `true` while a transaction is open.
    pub fn in_transaction(&self) -> bool {
        self.txn.is_some()
    }

    /// Total pages, as seen by the current transaction (or last commit).
    pub fn page_count(&self) -> u64 {
        self.visible_header().page_count
    }

    /// Free pages, as seen by the current transaction (or last commit).
    pub fn free_count(&self) -> u64 {
        self.visible_header().free_count
    }

    /// Catalog root page, if set.
    pub fn catalog_root(&self) -> Option<PageId> {
        match self.visible_header().catalog_root {
            0 => None,
            n => Some(PageId(n)),
        }
    }

    // ---- transactions ----------------------------------------------------

    /// Start a transaction.
    pub fn begin(&mut self) -> Result<()> {
        if self.txn.is_some() {
            return Err(StorageError::InvalidArgument(
                "a transaction is already active",
            ));
        }
        self.txn = Some(Txn {
            dirty: BTreeMap::new(),
            header: self.header.clone(),
        });
        Ok(())
    }

    /// Discard the active transaction.
    pub fn rollback(&mut self) {
        self.txn = None;
    }

    /// Make the active transaction durable and visible.
    ///
    /// On error the transaction is aborted and nothing of it is visible.
    /// A failed *automatic* checkpoint afterwards is not reported here (the
    /// commit itself is already durable; the next commit or an explicit
    /// [`Store::checkpoint`] retries it).
    pub fn commit(&mut self) -> Result<()> {
        let txn = self
            .txn
            .take()
            .ok_or(StorageError::InvalidArgument("no active transaction"))?;
        if txn.dirty.is_empty() && txn.header == self.header {
            return Ok(());
        }

        let mut next = txn.header;
        next.change_counter += 1;

        let mut pages: Vec<Page> = txn.dirty.into_values().collect();
        let mut header_page = Page::new(PageId::HEADER, PageType::FileHeader);
        next.encode(&mut header_page);
        // Header goes last: with a torn commit the whole transaction,
        // header included, is dropped together.
        pages.push(header_page);

        self.wal.commit(&mut pages, next.page_count)?;
        self.header = next;

        if self.wal.frames() >= self.checkpoint_frames {
            let _ = self.checkpoint();
        }
        Ok(())
    }

    /// Copy everything in the WAL into the main file and empty the WAL.
    pub fn checkpoint(&mut self) -> Result<()> {
        if self.txn.is_some() {
            return Err(StorageError::InvalidArgument(
                "cannot checkpoint during a transaction",
            ));
        }
        self.wal.checkpoint(self.pager.file())?;
        self.pager.reload_header()?;
        self.header = self.pager.header().clone();
        Ok(())
    }

    /// Roll back any open transaction, checkpoint, and close.
    pub fn close(mut self) -> Result<()> {
        self.txn = None;
        self.checkpoint()
    }

    // ---- page access ------------------------------------------------------

    /// Read a page: own writes → committed WAL → main file.
    pub fn read_page(&self, id: PageId) -> Result<Page> {
        self.check_data_page(id)?;
        if let Some(txn) = &self.txn {
            if let Some(p) = txn.dirty.get(&id) {
                return Ok(p.clone());
            }
        }
        if let Some(p) = self.wal.read_page(id)? {
            return Ok(p);
        }
        self.pager.read_page(id)
    }

    /// Stage a page write in the active transaction.
    pub fn write_page(&mut self, page: Page) -> Result<()> {
        let _ = self.txn_ref()?;
        self.check_data_page(page.id())?;
        self.txn_mut()?.dirty.insert(page.id(), page);
        Ok(())
    }

    /// Allocate a page (free list first, otherwise extend the database).
    /// The caller must write it with its real type or free it again.
    pub fn allocate(&mut self) -> Result<PageId> {
        let mut hdr = self.txn_ref()?.header.clone();

        if hdr.free_head != 0 {
            let id = PageId(hdr.free_head);
            let page = self.read_page(id)?;
            if page.page_type()? != PageType::Free {
                return Err(StorageError::Corrupt(format!(
                    "free list points at non-free page {id}"
                )));
            }
            hdr.free_head = page.read_u64(0);
            hdr.free_count = hdr.free_count.checked_sub(1).ok_or_else(|| {
                StorageError::Corrupt("free list is longer than its recorded count".into())
            })?;
            self.txn_mut()?.header = hdr;
            Ok(id)
        } else {
            let id = PageId(hdr.page_count);
            hdr.page_count += 1;
            let txn = self.txn_mut()?;
            txn.header = hdr;
            txn.dirty.insert(id, Page::new(id, PageType::Free));
            Ok(id)
        }
    }

    /// Return a page to the free list. Double frees are detected.
    pub fn free(&mut self, id: PageId) -> Result<()> {
        let _ = self.txn_ref()?;
        self.check_data_page(id)?;
        let existing = self.read_page(id)?;
        if existing.page_type()? == PageType::Free {
            return Err(StorageError::Corrupt(format!("double free of page {id}")));
        }
        let mut hdr = self.txn_ref()?.header.clone();
        let mut page = Page::new(id, PageType::Free);
        page.write_u64(0, hdr.free_head);
        hdr.free_head = id.0;
        hdr.free_count += 1;
        let txn = self.txn_mut()?;
        txn.dirty.insert(id, page);
        txn.header = hdr;
        Ok(())
    }

    /// Record the catalog root page in the active transaction.
    pub fn set_catalog_root(&mut self, root: PageId) -> Result<()> {
        let _ = self.txn_ref()?;
        self.check_data_page(root)?;
        self.txn_mut()?.header.catalog_root = root.0;
        Ok(())
    }

    // ---- helpers ------------------------------------------------------------

    fn visible_header(&self) -> &FileHeader {
        match &self.txn {
            Some(t) => &t.header,
            None => &self.header,
        }
    }

    fn txn_ref(&self) -> Result<&Txn> {
        self.txn
            .as_ref()
            .ok_or(StorageError::InvalidArgument("no active transaction"))
    }

    fn txn_mut(&mut self) -> Result<&mut Txn> {
        self.txn
            .as_mut()
            .ok_or(StorageError::InvalidArgument("no active transaction"))
    }

    fn check_data_page(&self, id: PageId) -> Result<()> {
        if id == PageId::HEADER {
            return Err(StorageError::InvalidArgument(
                "page 0 is reserved for the file header",
            ));
        }
        let count = self.visible_header().page_count;
        if id.0 >= count {
            return Err(StorageError::PageOutOfRange(id, count));
        }
        Ok(())
    }
}

/// Take an exclusive lock on `<db>.lock` so that two processes can never
/// modify the same database. Returns `None` on file systems without locks.
fn acquire_lock(db_path: &Path) -> Result<Option<File>> {
    let mut name = db_path.as_os_str().to_owned();
    name.push(".lock");
    let lock_path = PathBuf::from(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Err(StorageError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            "the database is already open in another process",
        ))),
        Err(std::fs::TryLockError::Error(e)) if e.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(StorageError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    fn tmp_db() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s.zdb");
        (d, p)
    }

    fn filled(id: PageId, byte: u8) -> Page {
        let mut p = Page::new(id, PageType::Overflow);
        p.payload_mut().fill(byte);
        p
    }

    fn is_all(p: &Page, byte: u8) -> bool {
        p.payload().iter().all(|&b| b == byte)
    }

    fn put(s: &mut Store, byte: u8) -> Result<PageId> {
        let id = s.allocate()?;
        s.write_page(filled(id, byte))?;
        Ok(id)
    }

    #[test]
    fn committed_data_survives_crash_without_close() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut s = Store::create(&path)?;
            s.begin()?;
            let id = put(&mut s, 0x5A)?;
            s.set_catalog_root(id)?;
            s.commit()?;
            assert_eq!(s.page_count(), 2);
            // dropped without close() or checkpoint(): simulates a crash
        }
        let s = Store::open(&path)?;
        assert_eq!(s.page_count(), 2);
        assert_eq!(s.catalog_root(), Some(PageId(1)));
        assert!(is_all(&s.read_page(PageId(1))?, 0x5A));
        assert_eq!(s.wal_frames(), 0);
        Ok(())
    }

    #[test]
    fn uncommitted_transaction_is_lost_on_crash() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut s = Store::create(&path)?;
            s.begin()?;
            put(&mut s, 1)?;
            // no commit
        }
        let s = Store::open(&path)?;
        assert_eq!(s.page_count(), 1);
        Ok(())
    }

    #[test]
    fn rollback_discards_everything() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        s.begin()?;
        let id = put(&mut s, 7)?;
        assert_eq!(s.page_count(), 2);
        s.rollback();
        assert_eq!(s.page_count(), 1);
        assert!(s.read_page(id).is_err());
        assert!(!s.in_transaction());
        Ok(())
    }

    #[test]
    fn transaction_reads_its_own_writes() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        s.begin()?;
        let id = put(&mut s, 0x33)?;
        assert!(is_all(&s.read_page(id)?, 0x33));
        s.write_page(filled(id, 0x44))?;
        assert!(is_all(&s.read_page(id)?, 0x44));
        s.commit()?;
        assert!(is_all(&s.read_page(id)?, 0x44));
        Ok(())
    }

    #[test]
    fn writes_require_a_transaction() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        assert!(s.allocate().is_err());
        assert!(s.write_page(filled(PageId(1), 1)).is_err());
        assert!(s.commit().is_err());
        s.begin()?;
        assert!(s.begin().is_err());
        Ok(())
    }

    #[test]
    fn freed_pages_are_reused_across_transactions() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        s.begin()?;
        let a = put(&mut s, 1)?;
        let _b = put(&mut s, 2)?;
        s.commit()?;

        s.begin()?;
        s.free(a)?;
        assert!(s.free(a).is_err());
        s.commit()?;
        assert_eq!(s.free_count(), 1);

        s.begin()?;
        assert_eq!(s.allocate()?, a);
        assert_eq!(s.free_count(), 0);
        s.rollback();
        assert_eq!(s.free_count(), 1);
        Ok(())
    }

    #[test]
    fn explicit_checkpoint_empties_wal() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        s.begin()?;
        let id = put(&mut s, 0xEE)?;
        s.commit()?;
        assert!(s.wal_frames() > 0);
        s.checkpoint()?;
        assert_eq!(s.wal_frames(), 0);
        assert!(is_all(&s.read_page(id)?, 0xEE));
        s.close()?;

        let s = Store::open(&path)?;
        assert!(is_all(&s.read_page(PageId(1))?, 0xEE));
        Ok(())
    }

    #[test]
    fn auto_checkpoint_triggers_at_threshold() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        s.set_checkpoint_frames(4);
        for i in 0..3u8 {
            s.begin()?;
            put(&mut s, i)?;
            s.commit()?;
        }
        // commit 1 -> 2 frames, commit 2 -> 4 frames -> checkpoint -> 0,
        // commit 3 -> 2 frames.
        assert_eq!(s.wal_frames(), 2);
        for (i, id) in [1u64, 2, 3].into_iter().enumerate() {
            assert!(is_all(&s.read_page(PageId(id))?, i as u8));
        }
        Ok(())
    }

    #[test]
    fn torn_second_commit_leaves_first_intact() -> Result<()> {
        let (_d, path) = tmp_db();
        {
            let mut s = Store::create(&path)?;
            s.begin()?;
            put(&mut s, 0x11)?;
            s.commit()?;
            s.begin()?;
            put(&mut s, 0x22)?;
            s.commit()?;
        }
        let wal_path = wal_path_for(&path);
        let len = std::fs::metadata(&wal_path)?.len();
        let f = OpenOptions::new().write(true).open(&wal_path)?;
        f.set_len(len - 100)?; // power cut while writing commit #2
        drop(f);

        let s = Store::open(&path)?;
        assert_eq!(s.page_count(), 2);
        assert!(is_all(&s.read_page(PageId(1))?, 0x11));
        assert!(s.read_page(PageId(2)).is_err());
        Ok(())
    }

    #[test]
    fn create_refuses_stale_wal() -> Result<()> {
        let (_d, path) = tmp_db();
        std::fs::write(wal_path_for(&path), b"leftover")?;
        assert!(Store::create(&path).is_err());
        Ok(())
    }

    #[test]
    fn open_missing_database_fails_without_creating_wal() {
        let (_d, path) = tmp_db();
        assert!(Store::open(&path).is_err());
        assert!(!wal_path_for(&path).exists());
    }

    #[test]
    fn header_page_is_not_accessible() -> Result<()> {
        let (_d, path) = tmp_db();
        let mut s = Store::create(&path)?;
        assert!(s.read_page(PageId::HEADER).is_err());
        s.begin()?;
        assert!(s.write_page(Page::new(PageId::HEADER, PageType::Overflow)).is_err());
        Ok(())
    }
}