// SPDX-License-Identifier: BUSL-1.1
//! [`KvTree`]: an ordered key/value tree whose values may be up to
//! [`MAX_LARGE_VALUE_SIZE`] bytes.
//!
//! It wraps a [`BTree`]. Each stored value starts with a tag byte:
//!
//! * `0` + data: value stored inline (up to 1023 bytes)
//! * `1` + head page (u64) + length (u64): value lives in an overflow chain
//!
//! Replacing or deleting a key frees its old overflow chain, so no pages
//! leak. As with [`BTree`], mutations need an active transaction, and after
//! any `Err` the transaction should be rolled back.

use std::ops::Bound;

use crate::btree::{BTree, RangeIter, TreeStats, MAX_KEY_SIZE, MAX_VALUE_SIZE};
use crate::error::{Result, StorageError};
use crate::overflow::{self, MAX_CHAIN_BYTES};
use crate::page::PageId;
use crate::store::Store;
mod destroy;

/// Largest value a [`KvTree`] accepts (16 MiB).
pub const MAX_LARGE_VALUE_SIZE: usize = MAX_CHAIN_BYTES;

const TAG_INLINE: u8 = 0;
const TAG_OVERFLOW: u8 = 1;
const INLINE_LIMIT: usize = MAX_VALUE_SIZE - 1;
const OVERFLOW_REF_LEN: usize = 17;

fn corrupt(msg: &str) -> StorageError {
    StorageError::Corrupt(msg.to_string())
}

enum Stored<'a> {
    Inline(&'a [u8]),
    Overflow { head: PageId, len: usize },
}

fn parse(stored: &[u8]) -> Result<Stored<'_>> {
    match stored.first() {
        Some(&TAG_INLINE) => Ok(Stored::Inline(&stored[1..])),
        Some(&TAG_OVERFLOW) if stored.len() == OVERFLOW_REF_LEN => {
            let mut h = [0u8; 8];
            let mut l = [0u8; 8];
            h.copy_from_slice(&stored[1..9]);
            l.copy_from_slice(&stored[9..17]);
            let len = usize::try_from(u64::from_le_bytes(l))
                .map_err(|_| corrupt("overflow length does not fit in memory"))?;
            Ok(Stored::Overflow {
                head: PageId(u64::from_le_bytes(h)),
                len,
            })
        }
        _ => Err(corrupt("unrecognized stored value tag")),
    }
}

fn resolve(store: &Store, stored: Vec<u8>) -> Result<Vec<u8>> {
    match parse(&stored)? {
        Stored::Inline(d) => Ok(d.to_vec()),
        Stored::Overflow { head, len } => overflow::read_chain(store, head, len),
    }
}

fn release(store: &mut Store, stored: &[u8]) -> Result<()> {
    match parse(stored)? {
        Stored::Inline(_) => Ok(()),
        Stored::Overflow { head, len } => overflow::free_chain(store, head, len),
    }
}

/// Ordered key/value tree with large-value support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvTree {
    tree: BTree,
}

impl KvTree {
    /// Create an empty tree. Requires an active transaction.
    pub fn create(store: &mut Store) -> Result<KvTree> {
        Ok(KvTree {
            tree: BTree::create(store)?,
        })
    }

    /// Attach to an existing tree by its root page.
    pub fn open(root: PageId) -> KvTree {
        KvTree {
            tree: BTree::open(root),
        }
    }

    /// The tree's root page (stable for the tree's whole life).
    pub fn root(&self) -> PageId {
        self.tree.root()
    }

    /// The underlying B+Tree (for stats and verification).
    pub fn btree(&self) -> BTree {
        self.tree
    }

    /// Look up a key.
    pub fn get(&self, store: &Store, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.tree.get(store, key)? {
            Some(stored) => Ok(Some(resolve(store, stored)?)),
            None => Ok(None),
        }
    }

    /// Insert or replace. Returns `true` if an existing value was replaced.
    pub fn insert(&self, store: &mut Store, key: &[u8], value: &[u8]) -> Result<bool> {
        if key.is_empty() {
            return Err(StorageError::InvalidArgument("key must not be empty"));
        }
        if key.len() > MAX_KEY_SIZE {
            return Err(StorageError::InvalidArgument("key exceeds MAX_KEY_SIZE"));
        }
        if value.len() > MAX_LARGE_VALUE_SIZE {
            return Err(StorageError::InvalidArgument(
                "value exceeds MAX_LARGE_VALUE_SIZE",
            ));
        }

        let stored = if value.len() <= INLINE_LIMIT {
            let mut s = Vec::with_capacity(1 + value.len());
            s.push(TAG_INLINE);
            s.extend_from_slice(value);
            s
        } else {
            let head = overflow::write_chain(store, value)?;
            let mut s = Vec::with_capacity(OVERFLOW_REF_LEN);
            s.push(TAG_OVERFLOW);
            s.extend_from_slice(&head.0.to_le_bytes());
            s.extend_from_slice(&(value.len() as u64).to_le_bytes());
            s
        };

        match self.tree.insert(store, key, &stored)? {
            Some(old) => {
                release(store, &old)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Remove a key. Returns `true` if it existed.
    pub fn delete(&self, store: &mut Store, key: &[u8]) -> Result<bool> {
        match self.tree.delete(store, key)? {
            Some(old) => {
                release(store, &old)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Iterate `(key, value)` pairs between the bounds, in key order.
    pub fn range<'a>(
        &self,
        store: &'a Store,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<KvRangeIter<'a>> {
        Ok(KvRangeIter {
            store,
            inner: self.tree.range(store, start, end)?,
        })
    }

    /// Verify the tree's structure (see [`BTree::verify`]).
    pub fn verify(&self, store: &Store) -> Result<TreeStats> {
        self.tree.verify(store)
    }
}

/// Iterator returned by [`KvTree::range`]; resolves overflow values lazily.
pub struct KvRangeIter<'a> {
    store: &'a Store,
    inner: RangeIter<'a>,
}

impl Iterator for KvRangeIter<'_> {
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.inner.next()? {
            Ok((k, stored)) => Some(resolve(self.store, stored).map(|v| (k, v))),
            Err(e) => Some(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overflow::OVERFLOW_DATA_PER_PAGE;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    fn new_store() -> (tempfile::TempDir, PathBuf, Store) {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("kv.zdb");
        let s = Store::create(&path).unwrap();
        (d, path, s)
    }

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u64 ^ seed).wrapping_mul(2_654_435_761) as u8)
            .collect()
    }

    #[test]
    fn values_of_every_size_roundtrip() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        let sizes = [
            0,
            1,
            1022,
            1023,
            1024,
            1025,
            OVERFLOW_DATA_PER_PAGE - 1,
            OVERFLOW_DATA_PER_PAGE,
            OVERFLOW_DATA_PER_PAGE + 1,
            100_000,
            1_000_000,
        ];
        for (i, &len) in sizes.iter().enumerate() {
            let k = format!("size{i:02}").into_bytes();
            assert!(!t.insert(&mut s, &k, &pattern(len, i as u64))?);
        }
        for (i, &len) in sizes.iter().enumerate() {
            let k = format!("size{i:02}").into_bytes();
            assert_eq!(t.get(&s, &k)?, Some(pattern(len, i as u64)), "size {len}");
        }
        t.verify(&s)?;
        Ok(())
    }

    #[test]
    fn replace_and_delete_free_overflow_pages() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        let big = pattern(100_000, 1);

        t.insert(&mut s, b"big", &big)?;
        let used = s.page_count();

        assert!(t.insert(&mut s, b"big", b"tiny")?);
        assert!(s.free_count() >= 12);
        let freed = s.free_count();

        // Re-inserting reuses the freed pages instead of growing the file.
        assert!(t.insert(&mut s, b"big", &big)?);
        assert_eq!(s.page_count(), used);
        assert!(s.free_count() < freed);

        assert!(t.delete(&mut s, b"big")?);
        assert!(!t.delete(&mut s, b"big")?);
        assert!(s.free_count() >= 12);
        assert_eq!(t.get(&s, b"big")?, None);
        Ok(())
    }

    #[test]
    fn range_returns_full_values_in_order() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        let mut model = BTreeMap::new();
        for i in 0..60u64 {
            let k = format!("k{i:03}").into_bytes();
            let v = pattern((i * 700) as usize, i);
            t.insert(&mut s, &k, &v)?;
            model.insert(k, v);
        }
        let got: Vec<_> = t
            .range(&s, Bound::Unbounded, Bound::Unbounded)?
            .collect::<Result<_>>()?;
        assert_eq!(got, model.into_iter().collect::<Vec<_>>());

        let lo = b"k010".to_vec();
        let hi = b"k013".to_vec();
        let part: Vec<_> = t
            .range(&s, Bound::Included(&lo), Bound::Excluded(&hi))?
            .collect::<Result<_>>()?;
        assert_eq!(part.len(), 3);
        assert_eq!(part[0].1, pattern(10 * 700, 10));
        Ok(())
    }

    #[test]
    fn large_values_survive_a_crash() -> Result<()> {
        let (_d, path, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        let root = t.root();
        t.insert(&mut s, b"doc", &pattern(300_000, 9))?;
        s.commit()?;
        drop(s); // no checkpoint: recovery must rebuild from the WAL

        let s = Store::open(&path)?;
        let t = KvTree::open(root);
        assert_eq!(t.get(&s, b"doc")?, Some(pattern(300_000, 9)));
        Ok(())
    }

    #[test]
    fn limits_are_enforced() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        assert!(t.insert(&mut s, b"", b"v").is_err());
        assert!(t.insert(&mut s, &vec![b'k'; MAX_KEY_SIZE + 1], b"v").is_err());
        assert!(t
            .insert(&mut s, b"k", &vec![0u8; MAX_LARGE_VALUE_SIZE + 1])
            .is_err());
        assert!(t.insert(&mut s, b"k", &pattern(2_000_000, 3)).is_ok());
        Ok(())
    }

    #[test]
    fn model_based_mixed_sizes_and_no_page_leaks() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut rng = Rng(0x5EED_1234_ABCD_9876);

        for step in 0..2500u64 {
            let k = format!("k{:03}", rng.next() % 150).into_bytes();
            match rng.next() % 10 {
                0..=5 => {
                    let len = match rng.next() % 20 {
                        0..=9 => (rng.next() % 500) as usize,
                        10..=16 => 1000 + (rng.next() % 8000) as usize,
                        _ => 20_000 + (rng.next() % 40_000) as usize,
                    };
                    let v = pattern(len, step);
                    let replaced = t.insert(&mut s, &k, &v)?;
                    assert_eq!(replaced, model.insert(k, v).is_some());
                }
                6..=7 => {
                    let deleted = t.delete(&mut s, &k)?;
                    assert_eq!(deleted, model.remove(&k).is_some());
                }
                _ => {
                    assert_eq!(t.get(&s, &k)?, model.get(&k).cloned());
                }
            }
            if step % 250 == 249 {
                s.commit()?;
                s.begin()?;
                let st = t.verify(&s)?;
                assert_eq!(st.entries as usize, model.len());
            }
        }

        let got: Vec<_> = t
            .range(&s, Bound::Unbounded, Bound::Unbounded)?
            .collect::<Result<_>>()?;
        assert_eq!(got, model.clone().into_iter().collect::<Vec<_>>());

        // Delete everything: every overflow page must come back.
        for k in model.keys() {
            assert!(t.delete(&mut s, k)?);
        }
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 0);
        assert_eq!(
            s.page_count() - 1 - s.free_count(),
            st.leaf_pages + st.internal_pages,
            "pages leaked outside the tree"
        );
        s.commit()?;
        Ok(())
    }
}