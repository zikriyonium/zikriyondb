// SPDX-License-Identifier: BUSL-1.1
//! Write-ahead log.
//!
//! A transaction is made durable by appending the *full images* of every page
//! it changed to the WAL, the last frame carrying a commit marker, then
//! fsync-ing. The main database file is only touched later, by a checkpoint.
//!
//! ```text
//! WAL header (32 bytes)
//!   0  8  magic "ZIKRWAL1"
//!   8  4  version
//!   12 4  page size
//!   16 8  salt (changes every time the log is reset)
//!   24 4  reserved
//!   28 4  crc32 of bytes 0..28
//!
//! Frame (24-byte header + PAGE_SIZE bytes)
//!   0  8  page id
//!   8  8  database page count after commit (non-zero only on the commit frame)
//!   16 4  chained crc32
//!   20 4  reserved
//! ```
//!
//! The frame checksum is *chained*: it starts from the previous frame's
//! checksum (the first frame starts from the header's crc, which contains the
//! salt). So a torn tail, a flipped bit, or stale frames left over from an
//! older generation of the log all fail validation and replay simply stops
//! there. Frames after the last valid commit marker are discarded.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crc32fast::Hasher;

use crate::error::{Result, StorageError};
use crate::fileio;
use crate::page::{Page, PageId, PAGE_SIZE};

/// WAL file magic.
pub const WAL_MAGIC: [u8; 8] = *b"ZIKRWAL1";
/// WAL format version.
pub const WAL_VERSION: u32 = 1;
/// Size of the WAL header in bytes.
pub const WAL_HEADER_SIZE: usize = 32;
/// Size of a frame header in bytes.
pub const FRAME_HEADER_SIZE: usize = 24;
/// Size of one frame (header + page) in bytes.
pub const FRAME_SIZE: usize = FRAME_HEADER_SIZE + PAGE_SIZE;

/// Path of the WAL belonging to the database at `db`: `<db>.wal`.
pub fn wal_path_for(db: &Path) -> PathBuf {
    let mut s: OsString = db.as_os_str().to_owned();
    s.push(".wal");
    PathBuf::from(s)
}

fn le_u32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[..4]);
    u32::from_le_bytes(a)
}

fn le_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

fn encode_header(salt: u64) -> ([u8; WAL_HEADER_SIZE], u32) {
    let mut b = [0u8; WAL_HEADER_SIZE];
    b[0..8].copy_from_slice(&WAL_MAGIC);
    b[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
    b[12..16].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    b[16..24].copy_from_slice(&salt.to_le_bytes());
    let crc = crc32fast::hash(&b[0..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    (b, crc)
}

/// Returns `Some((salt, header_crc))` for a valid header, `None` for a
/// missing/torn one (treated as an empty log).
fn decode_header(b: &[u8; WAL_HEADER_SIZE]) -> Result<Option<(u64, u32)>> {
    if b[0..8] != WAL_MAGIC {
        return Ok(None);
    }
    let stored = le_u32(&b[28..32]);
    let computed = crc32fast::hash(&b[0..28]);
    if stored != computed {
        return Ok(None);
    }
    let version = le_u32(&b[8..12]);
    if version > WAL_VERSION {
        return Err(StorageError::UnsupportedVersion {
            found: version,
            supported: WAL_VERSION,
        });
    }
    let page_size = le_u32(&b[12..16]);
    if page_size as usize != PAGE_SIZE {
        return Err(StorageError::PageSizeMismatch {
            found: page_size,
            expected: PAGE_SIZE as u32,
        });
    }
    Ok(Some((le_u64(&b[16..24]), computed)))
}

fn next_salt(prev: u64) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    prev.wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(nanos ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15)
}

/// A write-ahead log file.
#[derive(Debug)]
pub struct Wal {
    file: File,
    path: PathBuf,
    salt: u64,
    /// Latest committed frame offset for each page.
    index: HashMap<PageId, u64>,
    /// Where the next frame will be written (end of the last commit).
    write_offset: u64,
    /// Chained checksum after the last committed frame.
    last_checksum: u32,
    /// Committed frames currently in the file.
    frames: u64,
    committed_pages: Option<u64>,
}

impl Wal {
    /// Open (creating if needed) the WAL at `path` and recover it: every
    /// fully committed transaction is indexed, any uncommitted or damaged
    /// tail is cut off.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let len = file.metadata()?.len();

        let mut wal = Wal {
            file,
            path,
            salt: 0,
            index: HashMap::new(),
            write_offset: WAL_HEADER_SIZE as u64,
            last_checksum: 0,
            frames: 0,
            committed_pages: None,
        };

        let header = if len >= WAL_HEADER_SIZE as u64 {
            let mut b = [0u8; WAL_HEADER_SIZE];
            fileio::read_exact_at(&wal.file, &mut b, 0)?;
            decode_header(&b)?
        } else {
            None
        };

        match header {
            Some((salt, crc)) => {
                wal.salt = salt;
                wal.recover(crc, len)?;
            }
            None => wal.reset()?,
        }
        Ok(wal)
    }

    fn recover(&mut self, header_crc: u32, len: u64) -> Result<()> {
        let mut buf = vec![0u8; FRAME_SIZE];
        let mut offset = WAL_HEADER_SIZE as u64;
        let mut chain = header_crc;
        let mut pending: Vec<(PageId, u64)> = Vec::new();
        let mut index: HashMap<PageId, u64> = HashMap::new();
        let mut committed_end = offset;
        let mut committed_chain = header_crc;
        let mut committed_pages = None;
        let mut frames = 0u64;

        while offset + FRAME_SIZE as u64 <= len {
            fileio::read_exact_at(&self.file, &mut buf, offset)?;
            let page_id = le_u64(&buf[0..8]);
            let commit_pages = le_u64(&buf[8..16]);
            let stored = le_u32(&buf[16..20]);

            let mut h = Hasher::new_with_initial(chain);
            h.update(&buf[0..16]);
            h.update(&buf[FRAME_HEADER_SIZE..]);
            let computed = h.finalize();
            if computed != stored {
                break;
            }
            chain = computed;
            pending.push((PageId(page_id), offset));
            offset += FRAME_SIZE as u64;

            if commit_pages != 0 {
                if pending.iter().any(|(id, _)| id.0 >= commit_pages) {
                    break;
                }
                frames += pending.len() as u64;
                for (id, off) in pending.drain(..) {
                    index.insert(id, off);
                }
                committed_end = offset;
                committed_chain = chain;
                committed_pages = Some(commit_pages);
            }
        }

        if len > committed_end {
            self.file.set_len(committed_end)?;
            self.file.sync_all()?;
        }
        self.index = index;
        self.write_offset = committed_end;
        self.last_checksum = committed_chain;
        self.frames = frames;
        self.committed_pages = committed_pages;
        Ok(())
    }

    /// Path of the WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `true` if no committed page images are waiting for a checkpoint.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Number of committed frames in the file.
    pub fn frames(&self) -> u64 {
        self.frames
    }

    /// Database page count recorded by the most recent commit, if any.
    pub fn committed_pages(&self) -> Option<u64> {
        self.committed_pages
    }

    /// Latest committed image of `id`, if the WAL holds one.
    pub fn read_page(&self, id: PageId) -> Result<Option<Page>> {
        let Some(&offset) = self.index.get(&id) else {
            return Ok(None);
        };
        let mut raw = vec![0u8; PAGE_SIZE];
        fileio::read_exact_at(&self.file, &mut raw, offset + FRAME_HEADER_SIZE as u64)?;
        let page = Page::from_vec(id, raw)?;
        page.verify()?;
        Ok(Some(page))
    }

    /// Atomically append `pages` as one committed transaction.
    ///
    /// `db_page_count` is the total number of pages in the database after
    /// this transaction. When this returns `Ok`, the data is on stable
    /// storage. On `Err`, nothing of this transaction will ever be visible.
    pub fn commit(&mut self, pages: &mut [Page], db_page_count: u64) -> Result<()> {
        if pages.is_empty() {
            return Err(StorageError::InvalidArgument("cannot commit zero pages"));
        }
        if db_page_count == 0 {
            return Err(StorageError::InvalidArgument("database page count is zero"));
        }

        let mut buf = Vec::with_capacity(pages.len() * FRAME_SIZE);
        let mut offsets = Vec::with_capacity(pages.len());
        let mut chain = self.last_checksum;
        let last = pages.len() - 1;

        for (i, page) in pages.iter_mut().enumerate() {
            if page.id().0 >= db_page_count {
                return Err(StorageError::InvalidArgument(
                    "page id beyond database size at commit",
                ));
            }
            page.seal();
            let commit_pages = if i == last { db_page_count } else { 0 };

            let mut head = [0u8; FRAME_HEADER_SIZE];
            head[0..8].copy_from_slice(&page.id().0.to_le_bytes());
            head[8..16].copy_from_slice(&commit_pages.to_le_bytes());

            let mut h = Hasher::new_with_initial(chain);
            h.update(&head[0..16]);
            h.update(page.as_bytes());
            chain = h.finalize();
            head[16..20].copy_from_slice(&chain.to_le_bytes());

            offsets.push((page.id(), self.write_offset + (i * FRAME_SIZE) as u64));
            buf.extend_from_slice(&head);
            buf.extend_from_slice(page.as_bytes());
        }

        let written = fileio::write_all_at(&self.file, &buf, self.write_offset)
            .and_then(|_| self.file.sync_all());
        if let Err(e) = written {
            // Best effort: remove the partial tail so it can never validate.
            let _ = self.file.set_len(self.write_offset);
            return Err(e.into());
        }

        for (id, off) in offsets {
            self.index.insert(id, off);
        }
        self.write_offset += buf.len() as u64;
        self.last_checksum = chain;
        self.frames += pages.len() as u64;
        self.committed_pages = Some(db_page_count);
        Ok(())
    }

    /// Copy every committed page into the main database file `main`, make it
    /// durable, then reset the log.
    ///
    /// Ordering matters for crash safety: all data pages first, fsync, the
    /// header page (page 0) last, fsync, and only then is the WAL discarded.
    /// A crash at any point leaves the WAL intact, and replaying it again is
    /// harmless (idempotent).
    pub fn checkpoint(&mut self, main: &File) -> Result<()> {
        if self.index.is_empty() {
            return Ok(());
        }
        let mut ids: Vec<PageId> = self.index.keys().copied().collect();
        ids.sort_unstable();

        let mut header_page = None;
        for id in ids {
            let Some(page) = self.read_page(id)? else {
                return Err(StorageError::Corrupt(format!(
                    "WAL index references a missing frame for page {id}"
                )));
            };
            if id == PageId::HEADER {
                header_page = Some(page);
                continue;
            }
            fileio::write_all_at(main, page.as_bytes(), id.offset())?;
        }
        main.sync_all()?;

        if let Some(h) = header_page {
            fileio::write_all_at(main, h.as_bytes(), 0)?;
            main.sync_all()?;
        }
        self.reset()
    }

    /// Start a new, empty generation of the log.
    fn reset(&mut self) -> Result<()> {
        self.salt = next_salt(self.salt);
        let (hdr, crc) = encode_header(self.salt);
        fileio::write_all_at(&self.file, &hdr, 0)?;
        self.file.set_len(WAL_HEADER_SIZE as u64)?;
        self.file.sync_all()?;
        self.index.clear();
        self.write_offset = WAL_HEADER_SIZE as u64;
        self.last_checksum = crc;
        self.frames = 0;
        self.committed_pages = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::{PageType, PAGE_HEADER_SIZE};
    use std::io::{Seek, SeekFrom, Write};

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("t.zdb.wal");
        (d, p)
    }

    fn page(id: u64, byte: u8) -> Page {
        let mut p = Page::new(PageId(id), PageType::Overflow);
        p.payload_mut().fill(byte);
        p
    }

    fn all(p: &Page, byte: u8) -> bool {
        p.payload().iter().all(|&b| b == byte)
    }

    #[test]
    fn commit_and_read_back() -> Result<()> {
        let (_d, path) = setup();
        let mut wal = Wal::open(&path)?;
        assert!(wal.is_empty());
        wal.commit(&mut [page(1, 0xA1), page(2, 0xA2)], 3)?;
        assert_eq!(wal.frames(), 2);
        assert_eq!(wal.committed_pages(), Some(3));
        assert!(all(&wal.read_page(PageId(2))?.unwrap(), 0xA2));
        assert!(wal.read_page(PageId(9))?.is_none());
        Ok(())
    }

    #[test]
    fn empty_commit_is_rejected() -> Result<()> {
        let (_d, path) = setup();
        let mut wal = Wal::open(&path)?;
        assert!(wal.commit(&mut [], 1).is_err());
        assert!(wal.commit(&mut [page(5, 1)], 3).is_err());
        Ok(())
    }

    #[test]
    fn reopen_recovers_committed_frames_latest_wins() -> Result<()> {
        let (_d, path) = setup();
        {
            let mut wal = Wal::open(&path)?;
            wal.commit(&mut [page(1, 0x01), page(2, 0x02)], 3)?;
            wal.commit(&mut [page(1, 0x99)], 3)?;
        }
        let wal = Wal::open(&path)?;
        assert_eq!(wal.frames(), 3);
        assert_eq!(wal.committed_pages(), Some(3));
        assert!(all(&wal.read_page(PageId(1))?.unwrap(), 0x99));
        assert!(all(&wal.read_page(PageId(2))?.unwrap(), 0x02));
        Ok(())
    }

    #[test]
    fn torn_tail_is_discarded_and_log_stays_usable() -> Result<()> {
        let (_d, path) = setup();
        {
            let mut wal = Wal::open(&path)?;
            wal.commit(&mut [page(1, 0xAA)], 2)?;
            wal.commit(&mut [page(2, 0xBB), page(3, 0xCC)], 4)?;
        }
        let len = std::fs::metadata(&path)?.len();
        let f = OpenOptions::new().write(true).open(&path)?;
        f.set_len(len - 100)?; // power cut mid-write of the 2nd commit
        drop(f);

        let mut wal = Wal::open(&path)?;
        assert!(all(&wal.read_page(PageId(1))?.unwrap(), 0xAA));
        assert!(wal.read_page(PageId(2))?.is_none());
        assert!(wal.read_page(PageId(3))?.is_none());
        assert_eq!(
            std::fs::metadata(&path)?.len(),
            (WAL_HEADER_SIZE + FRAME_SIZE) as u64
        );

        // The chain must continue correctly after truncation.
        wal.commit(&mut [page(1, 0xDD)], 4)?;
        drop(wal);
        let wal = Wal::open(&path)?;
        assert!(all(&wal.read_page(PageId(1))?.unwrap(), 0xDD));
        Ok(())
    }

    #[test]
    fn corrupted_frame_stops_replay() -> Result<()> {
        let (_d, path) = setup();
        {
            let mut wal = Wal::open(&path)?;
            wal.commit(&mut [page(1, 0x11)], 2)?;
            wal.commit(&mut [page(2, 0x22)], 3)?;
        }
        {
            let mut f = OpenOptions::new().write(true).open(&path)?;
            let off = WAL_HEADER_SIZE + FRAME_SIZE + FRAME_HEADER_SIZE + 50;
            f.seek(SeekFrom::Start(off as u64))?;
            f.write_all(&[0xFF])?;
            f.sync_all()?;
        }
        let wal = Wal::open(&path)?;
        assert!(all(&wal.read_page(PageId(1))?.unwrap(), 0x11));
        assert!(wal.read_page(PageId(2))?.is_none());
        Ok(())
    }

    #[test]
    fn checkpoint_copies_pages_and_resets_log() -> Result<()> {
        let (d, path) = setup();
        let main_path = d.path().join("main.zdb");
        let main = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&main_path)?;

        let mut wal = Wal::open(&path)?;
        wal.commit(&mut [page(1, 0xB1), page(2, 0xB2)], 3)?;
        wal.checkpoint(&main)?;

        assert!(wal.is_empty());
        assert_eq!(wal.frames(), 0);
        assert_eq!(std::fs::metadata(&path)?.len(), WAL_HEADER_SIZE as u64);

        let mut raw = vec![0u8; PAGE_SIZE];
        fileio::read_exact_at(&main, &mut raw, PageId(2).offset())?;
        assert!(raw[PAGE_HEADER_SIZE..].iter().all(|&b| b == 0xB2));
        Ok(())
    }

    #[test]
    fn stale_frames_from_old_generation_are_ignored() -> Result<()> {
        let (d, path) = setup();
        let main = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(d.path().join("main.zdb"))?;

        let mut wal = Wal::open(&path)?;
        wal.commit(&mut [page(1, 0x77)], 2)?;
        let old = std::fs::read(&path)?;
        wal.checkpoint(&main)?;
        drop(wal);

        // Simulate a crash that left old frames behind the new header.
        let mut cur = std::fs::read(&path)?;
        cur.truncate(WAL_HEADER_SIZE);
        cur.extend_from_slice(&old[WAL_HEADER_SIZE..]);
        std::fs::write(&path, cur)?;

        let wal = Wal::open(&path)?;
        assert!(wal.is_empty());
        assert!(wal.read_page(PageId(1))?.is_none());
        Ok(())
    }

    #[test]
    fn torn_header_means_empty_log() -> Result<()> {
        let (_d, path) = setup();
        std::fs::write(&path, b"garbage")?;
        let wal = Wal::open(&path)?;
        assert!(wal.is_empty());
        Ok(())
    }
}