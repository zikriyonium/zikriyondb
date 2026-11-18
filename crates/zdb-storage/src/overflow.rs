// SPDX-License-Identifier: BUSL-1.1
//! Overflow chains: storage for values too large to live inside a B+Tree leaf.
//!
//! Page payload layout:
//! ```text
//! 0   8  next page in the chain (0 = last page)
//! 8   4  number of data bytes in this page
//! 12  .. data
//! ```
//!
//! The caller (see [`crate::kv`]) records the head page and the total length;
//! reads validate page types, the chain length and the byte count, so a
//! damaged or cyclic chain is reported as corruption, never followed blindly.

use crate::error::{Result, StorageError};
use crate::page::{Page, PageId, PageType, PAGE_PAYLOAD_SIZE};
use crate::store::Store;

const OFF_NEXT: usize = 0;
const OFF_LEN: usize = 8;
const HEADER: usize = 12;

/// Data bytes stored in each overflow page.
pub const OVERFLOW_DATA_PER_PAGE: usize = PAGE_PAYLOAD_SIZE - HEADER;
/// Largest value that can be stored in an overflow chain (16 MiB).
pub const MAX_CHAIN_BYTES: usize = 16 * 1024 * 1024;

fn corrupt(msg: impl Into<String>) -> StorageError {
    StorageError::Corrupt(msg.into())
}

fn pages_needed(len: usize) -> usize {
    len.div_ceil(OVERFLOW_DATA_PER_PAGE)
}

/// Write `data` into a freshly allocated chain and return its head page.
/// Requires an active transaction.
pub fn write_chain(store: &mut Store, data: &[u8]) -> Result<PageId> {
    if data.is_empty() {
        return Err(StorageError::InvalidArgument(
            "overflow data must not be empty",
        ));
    }
    if data.len() > MAX_CHAIN_BYTES {
        return Err(StorageError::InvalidArgument(
            "overflow data exceeds MAX_CHAIN_BYTES",
        ));
    }
    let n = pages_needed(data.len());
    let mut ids = Vec::with_capacity(n);
    for _ in 0..n {
        ids.push(store.allocate()?);
    }
    for (i, chunk) in data.chunks(OVERFLOW_DATA_PER_PAGE).enumerate() {
        let mut page = Page::new(ids[i], PageType::Overflow);
        let next = ids.get(i + 1).map_or(0, |p| p.0);
        page.write_u64(OFF_NEXT, next);
        page.write_u32(OFF_LEN, chunk.len() as u32);
        page.payload_mut()[HEADER..HEADER + chunk.len()].copy_from_slice(chunk);
        store.write_page(page)?;
    }
    Ok(ids[0])
}

/// Walk a chain, validating every link, calling `visit` on each page.
fn follow(
    store: &Store,
    head: PageId,
    total_len: usize,
    mut visit: impl FnMut(&Page) -> Result<()>,
) -> Result<Vec<PageId>> {
    if total_len == 0 || total_len > MAX_CHAIN_BYTES {
        return Err(corrupt("overflow chain length is out of range"));
    }
    let n = pages_needed(total_len);
    let mut ids = Vec::with_capacity(n);
    let mut id = head;
    for i in 0..n {
        let page = store.read_page(id)?;
        if page.page_type()? != PageType::Overflow {
            return Err(corrupt(format!("page {id} is not an overflow page")));
        }
        let next = page.read_u64(OFF_NEXT);
        visit(&page)?;
        ids.push(id);
        if i + 1 == n {
            if next != 0 {
                return Err(corrupt("overflow chain is longer than its recorded length"));
            }
        } else {
            if next == 0 {
                return Err(corrupt("overflow chain ends before its recorded length"));
            }
            id = PageId(next);
        }
    }
    Ok(ids)
}

/// Read the full value stored in the chain starting at `head`.
pub fn read_chain(store: &Store, head: PageId, total_len: usize) -> Result<Vec<u8>> {
    if total_len > MAX_CHAIN_BYTES {
        return Err(corrupt("overflow chain length is out of range"));
    }
    let mut out = Vec::with_capacity(total_len);
    follow(store, head, total_len, |page| {
        let len = page.read_u32(OFF_LEN) as usize;
        if len > OVERFLOW_DATA_PER_PAGE {
            return Err(corrupt("overflow page claims too many bytes"));
        }
        out.extend_from_slice(&page.payload()[HEADER..HEADER + len]);
        Ok(())
    })?;
    if out.len() != total_len {
        return Err(corrupt("overflow chain byte count does not match"));
    }
    Ok(out)
}

/// Return every page of the chain to the free list.
/// The whole chain is validated before anything is freed.
pub fn free_chain(store: &mut Store, head: PageId, total_len: usize) -> Result<()> {
    let ids = follow(store, head, total_len, |_| Ok(()))?;
    for id in ids {
        store.free(id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::create(d.path().join("o.zdb")).unwrap();
        (d, s)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn roundtrip_various_sizes() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let sizes = [
            1,
            100,
            OVERFLOW_DATA_PER_PAGE - 1,
            OVERFLOW_DATA_PER_PAGE,
            OVERFLOW_DATA_PER_PAGE + 1,
            3 * OVERFLOW_DATA_PER_PAGE,
            100_000,
        ];
        for len in sizes {
            let data = pattern(len);
            let head = write_chain(&mut s, &data)?;
            assert_eq!(read_chain(&s, head, len)?, data, "size {len}");
        }
        Ok(())
    }

    #[test]
    fn free_chain_returns_every_page() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let len = 50_000;
        let head = write_chain(&mut s, &pattern(len))?;
        let before = s.free_count();
        free_chain(&mut s, head, len)?;
        assert_eq!(s.free_count(), before + pages_needed(len) as u64);
        Ok(())
    }

    #[test]
    fn freed_chain_cannot_be_read() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let len = 20_000;
        let head = write_chain(&mut s, &pattern(len))?;
        free_chain(&mut s, head, len)?;
        assert!(matches!(
            read_chain(&s, head, len),
            Err(StorageError::Corrupt(_))
        ));
        Ok(())
    }

    #[test]
    fn wrong_recorded_length_is_detected() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let head = write_chain(&mut s, &pattern(20_000))?; // 3 pages
        assert!(matches!(
            read_chain(&s, head, 5_000),
            Err(StorageError::Corrupt(_))
        ));
        assert!(matches!(
            read_chain(&s, head, 40_000),
            Err(StorageError::Corrupt(_))
        ));
        Ok(())
    }

    #[test]
    fn empty_and_oversized_data_are_rejected() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        assert!(write_chain(&mut s, &[]).is_err());
        assert!(write_chain(&mut s, &vec![0u8; MAX_CHAIN_BYTES + 1]).is_err());
        assert!(read_chain(&s, PageId(1), MAX_CHAIN_BYTES + 1).is_err());
        Ok(())
    }
}