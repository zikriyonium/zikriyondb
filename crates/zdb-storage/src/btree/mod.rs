// SPDX-License-Identifier: BUSL-1.1
//! B+Tree on top of [`Store`].
//!
//! * Keys and values are byte strings (key 1..=[`MAX_KEY_SIZE`] bytes, value
//!   up to [`MAX_VALUE_SIZE`] bytes).
//! * The **root page id never changes**, so it can be stored once in the
//!   catalog. Root splits and collapses move content instead.
//! * Leaves form a doubly linked chain for fast range scans.
//! * Every mutating call must run inside a [`Store`] transaction. If a call
//!   returns `Err`, roll the transaction back: the tree may be half-updated
//!   in the transaction's private view.

use std::ops::Bound;

use crate::error::{Result, StorageError};
use crate::page::PageId;
use crate::store::Store;

mod iter;
mod destroy;
mod node;

pub use iter::RangeIter;
pub use node::{MAX_KEY_SIZE, MAX_VALUE_SIZE};

use node::{
    Internal, Leaf, Node, INTERNAL_HEADER, INTERNAL_KEY_OVERHEAD, LEAF_ENTRY_OVERHEAD,
    LEAF_HEADER, MIN_FILL, NODE_CAPACITY,
};

const MAX_DEPTH: usize = 64;

type Split = Option<(Vec<u8>, PageId)>;

fn corrupt(msg: &str) -> StorageError {
    StorageError::Corrupt(msg.to_string())
}

pub(crate) fn load(store: &Store, id: PageId) -> Result<Node> {
    Node::decode(&store.read_page(id)?)
}

fn save(store: &mut Store, id: PageId, node: &Node) -> Result<()> {
    store.write_page(node.encode(id)?)
}

fn set_leaf_prev(store: &mut Store, id: PageId, prev: u64) -> Result<()> {
    match load(store, id)? {
        Node::Leaf(mut l) => {
            l.prev = prev;
            save(store, id, &Node::Leaf(l))
        }
        Node::Internal(_) => Err(corrupt("leaf sibling link points at an internal node")),
    }
}

fn check_limits(key: &[u8], value: &[u8]) -> Result<()> {
    if key.is_empty() {
        return Err(StorageError::InvalidArgument("key must not be empty"));
    }
    if key.len() > MAX_KEY_SIZE {
        return Err(StorageError::InvalidArgument("key exceeds MAX_KEY_SIZE"));
    }
    if value.len() > MAX_VALUE_SIZE {
        return Err(StorageError::InvalidArgument(
            "value exceeds MAX_VALUE_SIZE",
        ));
    }
    Ok(())
}

/// Shape and size information produced by [`BTree::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeStats {
    /// Number of levels (1 = a single leaf).
    pub depth: usize,
    /// Number of leaf pages.
    pub leaf_pages: u64,
    /// Number of internal pages.
    pub internal_pages: u64,
    /// Total key/value entries.
    pub entries: u64,
}

/// Handle to one B+Tree, identified by its (permanent) root page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTree {
    root: PageId,
}

impl BTree {
    /// Create an empty tree. Requires an active transaction.
    pub fn create(store: &mut Store) -> Result<BTree> {
        let root = store.allocate()?;
        save(store, root, &Node::Leaf(Leaf::default()))?;
        Ok(BTree { root })
    }

    /// Attach to an existing tree by its root page.
    pub fn open(root: PageId) -> BTree {
        BTree { root }
    }

    /// The tree's root page (stable for the tree's whole life).
    pub fn root(&self) -> PageId {
        self.root
    }

    /// Look up a key.
    pub fn get(&self, store: &Store, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut id = self.root;
        for _ in 0..MAX_DEPTH {
            match load(store, id)? {
                Node::Internal(n) => id = PageId(n.children[n.child_index(key)]),
                Node::Leaf(l) => {
                    return Ok(match l.search(key) {
                        Ok(i) => Some(l.entries[i].1.clone()),
                        Err(_) => None,
                    });
                }
            }
        }
        Err(corrupt("tree is too deep (cycle?)"))
    }

    /// Insert or replace. Returns the previous value, if any.
    pub fn insert(&self, store: &mut Store, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>> {
        check_limits(key, value)?;
        let (old, split) = self.insert_rec(store, self.root, key, value, 0)?;
        if let Some((sep, right)) = split {
            self.grow_root(store, sep, right)?;
        }
        Ok(old)
    }

    /// Remove a key. Returns the removed value, if it existed.
    pub fn delete(&self, store: &mut Store, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let (old, _) = self.delete_rec(store, self.root, key, 0)?;
        self.collapse_root(store)?;
        Ok(old)
    }

    /// Iterate entries with keys between `start` and `end` in ascending order.
    pub fn range<'a>(
        &self,
        store: &'a Store,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<RangeIter<'a>> {
        let seek = match start {
            Bound::Included(k) | Bound::Excluded(k) => Some(k),
            Bound::Unbounded => None,
        };

        let mut id = self.root;
        let mut found = None;
        for _ in 0..MAX_DEPTH {
            match load(store, id)? {
                Node::Internal(n) => {
                    let idx = match seek {
                        Some(k) => n.child_index(k),
                        None => 0,
                    };
                    id = PageId(n.children[idx]);
                }
                Node::Leaf(l) => {
                    found = Some(l);
                    break;
                }
            }
        }
        let leaf = found.ok_or_else(|| corrupt("tree is too deep (cycle?)"))?;

        let skip = match start {
            Bound::Included(k) => leaf.entries.partition_point(|(e, _)| e.as_slice() < k),
            Bound::Excluded(k) => leaf.entries.partition_point(|(e, _)| e.as_slice() <= k),
            Bound::Unbounded => 0,
        };
        let end = match end {
            Bound::Included(e) => Bound::Included(e.to_vec()),
            Bound::Excluded(e) => Bound::Excluded(e.to_vec()),
            Bound::Unbounded => Bound::Unbounded,
        };
        Ok(RangeIter::new(store, leaf.entries, skip, leaf.next, end))
    }

    /// Check every structural invariant of the tree: key ordering and
    /// separator bounds, uniform leaf depth, and leaf-chain consistency.
    pub fn verify(&self, store: &Store) -> Result<TreeStats> {
        let mut stats = TreeStats::default();
        let mut leaves: Vec<(PageId, u64, u64)> = Vec::new();
        stats.depth = verify_node(store, self.root, None, None, 1, &mut stats, &mut leaves)?;

        for (j, &(id, prev, next)) in leaves.iter().enumerate() {
            let want_prev = if j == 0 { 0 } else { leaves[j - 1].0 .0 };
            let want_next = leaves.get(j + 1).map_or(0, |l| l.0 .0);
            if prev != want_prev || next != want_next {
                return Err(StorageError::Corrupt(format!(
                    "leaf chain is broken at page {id}"
                )));
            }
        }
        Ok(stats)
    }

    // ---- insert -------------------------------------------------------------

    fn insert_rec(
        &self,
        store: &mut Store,
        id: PageId,
        key: &[u8],
        value: &[u8],
        depth: usize,
    ) -> Result<(Option<Vec<u8>>, Split)> {
        if depth >= MAX_DEPTH {
            return Err(corrupt("tree is too deep (cycle?)"));
        }
        match load(store, id)? {
            Node::Leaf(mut leaf) => {
                let old = match leaf.search(key) {
                    Ok(i) => Some(std::mem::replace(&mut leaf.entries[i].1, value.to_vec())),
                    Err(i) => {
                        leaf.entries.insert(i, (key.to_vec(), value.to_vec()));
                        None
                    }
                };
                if leaf.size() <= NODE_CAPACITY {
                    save(store, id, &Node::Leaf(leaf))?;
                    return Ok((old, None));
                }
                let split = split_leaf(store, id, leaf)?;
                Ok((old, Some(split)))
            }
            Node::Internal(mut node) => {
                let idx = node.child_index(key);
                let child = PageId(node.children[idx]);
                let (old, child_split) = self.insert_rec(store, child, key, value, depth + 1)?;
                let Some((sep, right)) = child_split else {
                    return Ok((old, None));
                };
                node.keys.insert(idx, sep);
                node.children.insert(idx + 1, right.0);
                if node.size() <= NODE_CAPACITY {
                    save(store, id, &Node::Internal(node))?;
                    return Ok((old, None));
                }
                let split = split_internal(store, id, node)?;
                Ok((old, Some(split)))
            }
        }
    }

    /// The root split: keep the root page id by moving the (left) content to
    /// a fresh page and turning the root into a two-child internal node.
    fn grow_root(&self, store: &mut Store, sep: Vec<u8>, right: PageId) -> Result<()> {
        let left_node = load(store, self.root)?;
        let left_id = store.allocate()?;
        if matches!(left_node, Node::Leaf(_)) {
            set_leaf_prev(store, right, left_id.0)?;
        }
        save(store, left_id, &left_node)?;
        let new_root = Internal {
            keys: vec![sep],
            children: vec![left_id.0, right.0],
        };
        save(store, self.root, &Node::Internal(new_root))
    }

    // ---- delete -------------------------------------------------------------

    fn delete_rec(
        &self,
        store: &mut Store,
        id: PageId,
        key: &[u8],
        depth: usize,
    ) -> Result<(Option<Vec<u8>>, bool)> {
        if depth >= MAX_DEPTH {
            return Err(corrupt("tree is too deep (cycle?)"));
        }
        match load(store, id)? {
            Node::Leaf(mut leaf) => match leaf.search(key) {
                Ok(i) => {
                    let (_, v) = leaf.entries.remove(i);
                    let under = leaf.size() < MIN_FILL;
                    save(store, id, &Node::Leaf(leaf))?;
                    Ok((Some(v), under))
                }
                Err(_) => Ok((None, false)),
            },
            Node::Internal(mut node) => {
                let idx = node.child_index(key);
                let child = PageId(node.children[idx]);
                let (old, child_under) = self.delete_rec(store, child, key, depth + 1)?;
                if old.is_none() {
                    return Ok((None, false));
                }
                let changed = if child_under {
                    merge_children(store, &mut node, idx)?
                } else {
                    false
                };
                let under = node.size() < MIN_FILL;
                if changed {
                    save(store, id, &Node::Internal(node))?;
                }
                Ok((old, under))
            }
        }
    }

    /// While the root is an internal node with a single child, pull the
    /// child's content up into the root page and free the child.
    fn collapse_root(&self, store: &mut Store) -> Result<()> {
        loop {
            match load(store, self.root)? {
                Node::Internal(n) if n.keys.is_empty() => {
                    let child = PageId(
                        *n.children
                            .first()
                            .ok_or_else(|| corrupt("internal node without children"))?,
                    );
                    let child_node = load(store, child)?;
                    save(store, self.root, &child_node)?;
                    store.free(child)?;
                }
                _ => return Ok(()),
            }
        }
    }
}

fn split_leaf(store: &mut Store, id: PageId, mut leaf: Leaf) -> Result<(Vec<u8>, PageId)> {
    let total = leaf.size() - LEAF_HEADER;
    let half = total / 2;
    let mut acc = 0usize;
    let mut at = 0usize;
    for (k, v) in &leaf.entries {
        let s = LEAF_ENTRY_OVERHEAD + k.len() + v.len();
        if acc + s > half && at >= 1 {
            break;
        }
        acc += s;
        at += 1;
    }
    let at = at.min(leaf.entries.len().saturating_sub(1)).max(1);

    let right_entries = leaf.entries.split_off(at);
    let sep = right_entries
        .first()
        .ok_or_else(|| corrupt("leaf split produced an empty right half"))?
        .0
        .clone();
    let old_next = leaf.next;
    let right_id = store.allocate()?;
    let right = Leaf {
        entries: right_entries,
        prev: id.0,
        next: old_next,
    };
    leaf.next = right_id.0;

    save(store, right_id, &Node::Leaf(right))?;
    save(store, id, &Node::Leaf(leaf))?;
    if old_next != 0 {
        set_leaf_prev(store, PageId(old_next), right_id.0)?;
    }
    Ok((sep, right_id))
}

fn split_internal(store: &mut Store, id: PageId, mut node: Internal) -> Result<(Vec<u8>, PageId)> {
    let n = node.keys.len();
    if n < 3 {
        return Err(corrupt("internal node too small to split"));
    }
    let total: usize = node
        .keys
        .iter()
        .map(|k| INTERNAL_KEY_OVERHEAD + k.len())
        .sum();
    let half = total / 2;
    let mut acc = 0usize;
    let mut m = 0usize;
    for (i, k) in node.keys.iter().enumerate() {
        acc += INTERNAL_KEY_OVERHEAD + k.len();
        m = i;
        if acc >= half {
            break;
        }
    }
    let m = m.min(n - 2).max(1);

    let right_keys = node.keys.split_off(m + 1);
    let promoted = node
        .keys
        .pop()
        .ok_or_else(|| corrupt("internal split lost its separator"))?;
    let right_children = node.children.split_off(m + 1);
    let right = Internal {
        keys: right_keys,
        children: right_children,
    };

    let right_id = store.allocate()?;
    save(store, right_id, &Node::Internal(right))?;
    save(store, id, &Node::Internal(node))?;
    Ok((promoted, right_id))
}

/// After a delete left child `idx` underfull, try to merge it with a sibling.
/// Returns `true` if `parent` was modified (caller must save it).
fn merge_children(store: &mut Store, parent: &mut Internal, idx: usize) -> Result<bool> {
    if idx > 0 && merge_pair(store, parent, idx - 1)? {
        return Ok(true);
    }
    if idx + 1 < parent.children.len() && merge_pair(store, parent, idx)? {
        return Ok(true);
    }
    Ok(false)
}

/// Merge children `i` and `i + 1` of `parent` if they fit in one page.
fn merge_pair(store: &mut Store, parent: &mut Internal, i: usize) -> Result<bool> {
    let a_id = PageId(parent.children[i]);
    let b_id = PageId(parent.children[i + 1]);
    let a = load(store, a_id)?;
    let b = load(store, b_id)?;

    match (a, b) {
        (Node::Leaf(mut a), Node::Leaf(b)) => {
            if a.size() + b.size() - LEAF_HEADER > NODE_CAPACITY {
                return Ok(false);
            }
            let b_next = b.next;
            a.entries.extend(b.entries);
            a.next = b_next;
            save(store, a_id, &Node::Leaf(a))?;
            if b_next != 0 {
                set_leaf_prev(store, PageId(b_next), a_id.0)?;
            }
            store.free(b_id)?;
            parent.keys.remove(i);
            parent.children.remove(i + 1);
            Ok(true)
        }
        (Node::Internal(mut a), Node::Internal(b)) => {
            let sep = parent.keys[i].clone();
            let combined = a.size() + b.size() - INTERNAL_HEADER + INTERNAL_KEY_OVERHEAD + sep.len();
            if combined > NODE_CAPACITY {
                return Ok(false);
            }
            a.keys.push(sep);
            a.keys.extend(b.keys);
            a.children.extend(b.children);
            save(store, a_id, &Node::Internal(a))?;
            store.free(b_id)?;
            parent.keys.remove(i);
            parent.children.remove(i + 1);
            Ok(true)
        }
        _ => Err(corrupt("sibling nodes are of different kinds")),
    }
}

fn check_bounds(k: &[u8], lo: Option<&[u8]>, hi: Option<&[u8]>) -> Result<()> {
    if let Some(lo) = lo {
        if k < lo {
            return Err(corrupt("key is below its subtree's lower bound"));
        }
    }
    if let Some(hi) = hi {
        if k >= hi {
            return Err(corrupt("key is not below its subtree's upper bound"));
        }
    }
    Ok(())
}

fn verify_node(
    store: &Store,
    id: PageId,
    lo: Option<&[u8]>,
    hi: Option<&[u8]>,
    depth: usize,
    stats: &mut TreeStats,
    leaves: &mut Vec<(PageId, u64, u64)>,
) -> Result<usize> {
    if depth > MAX_DEPTH {
        return Err(corrupt("tree is too deep (cycle?)"));
    }
    match load(store, id)? {
        Node::Leaf(l) => {
            for (k, _) in &l.entries {
                check_bounds(k, lo, hi)?;
            }
            stats.leaf_pages += 1;
            stats.entries += l.entries.len() as u64;
            leaves.push((id, l.prev, l.next));
            Ok(depth)
        }
        Node::Internal(n) => {
            stats.internal_pages += 1;
            for k in &n.keys {
                check_bounds(k, lo, hi)?;
            }
            let mut leaf_depth: Option<usize> = None;
            for (i, &child) in n.children.iter().enumerate() {
                let clo = if i == 0 {
                    lo
                } else {
                    Some(n.keys[i - 1].as_slice())
                };
                let chi = if i == n.keys.len() {
                    hi
                } else {
                    Some(n.keys[i].as_slice())
                };
                let d = verify_node(store, PageId(child), clo, chi, depth + 1, stats, leaves)?;
                match leaf_depth {
                    None => leaf_depth = Some(d),
                    Some(prev) if prev != d => {
                        return Err(corrupt("leaves are at different depths"));
                    }
                    Some(_) => {}
                }
            }
            leaf_depth.ok_or_else(|| corrupt("internal node without children"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

        fn shuffle<T>(&mut self, v: &mut [T]) {
            for i in (1..v.len()).rev() {
                let j = (self.next() % (i as u64 + 1)) as usize;
                v.swap(i, j);
            }
        }
    }

    fn new_store() -> (tempfile::TempDir, PathBuf, Store) {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("t.zdb");
        let s = Store::create(&path).unwrap();
        (d, path, s)
    }

    fn key(i: u64) -> Vec<u8> {
        format!("key{i:08}").into_bytes()
    }

    fn all(t: &BTree, s: &Store) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        t.range(s, Bound::Unbounded, Bound::Unbounded)?.collect()
    }

    #[test]
    fn empty_tree() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        assert_eq!(t.get(&s, b"x")?, None);
        assert_eq!(t.delete(&mut s, b"x")?, None);
        assert!(all(&t, &s)?.is_empty());
        let st = t.verify(&s)?;
        assert_eq!((st.entries, st.depth), (0, 1));
        Ok(())
    }

    #[test]
    fn insert_update_get_delete() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        assert_eq!(t.insert(&mut s, b"a", b"1")?, None);
        assert_eq!(t.insert(&mut s, b"a", b"2")?, Some(b"1".to_vec()));
        assert_eq!(t.get(&s, b"a")?, Some(b"2".to_vec()));
        assert_eq!(t.insert(&mut s, b"b", b"")?, None);
        assert_eq!(t.get(&s, b"b")?, Some(vec![]));
        assert_eq!(t.delete(&mut s, b"a")?, Some(b"2".to_vec()));
        assert_eq!(t.get(&s, b"a")?, None);
        t.verify(&s)?;
        Ok(())
    }

    #[test]
    fn limits_are_enforced() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        assert!(t.insert(&mut s, b"", b"v").is_err());
        assert!(t.insert(&mut s, &vec![b'k'; MAX_KEY_SIZE + 1], b"v").is_err());
        assert!(t.insert(&mut s, b"k", &vec![0u8; MAX_VALUE_SIZE + 1]).is_err());
        assert!(t.insert(&mut s, &vec![b'k'; MAX_KEY_SIZE], &vec![0u8; MAX_VALUE_SIZE]).is_ok());
        Ok(())
    }

    #[test]
    fn mutations_require_a_transaction() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        s.commit()?;
        assert!(t.insert(&mut s, b"a", b"1").is_err());
        Ok(())
    }

    #[test]
    fn sequential_inserts_split_and_persist() -> Result<()> {
        let (_d, path, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        let root = t.root();
        s.commit()?;

        for chunk in 0..6u64 {
            s.begin()?;
            for i in chunk * 500..(chunk + 1) * 500 {
                t.insert(&mut s, &key(i), &[(i % 251) as u8; 100])?;
            }
            s.commit()?;
        }
        assert_eq!(t.root(), root, "root id must never change");

        s.begin()?;
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 3000);
        assert!(st.depth >= 2);
        s.rollback();

        drop(s); // crash without checkpoint
        let s = Store::open(&path)?;
        let t = BTree::open(root);
        for i in (0..3000).step_by(37) {
            assert_eq!(t.get(&s, &key(i))?, Some(vec![(i % 251) as u8; 100]));
        }
        assert_eq!(all(&t, &s)?.len(), 3000);
        Ok(())
    }

    #[test]
    fn random_order_inserts_scan_sorted() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        let mut rng = Rng(0xDEAD_BEEF_1234_5678);
        let mut ids: Vec<u64> = (0..3000).collect();
        rng.shuffle(&mut ids);
        for &i in &ids {
            t.insert(&mut s, &key(i), &key(i))?;
        }
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 3000);
        let got = all(&t, &s)?;
        assert_eq!(got.len(), 3000);
        for (n, (k, v)) in got.iter().enumerate() {
            assert_eq!(k, &key(n as u64));
            assert_eq!(v, k);
        }
        Ok(())
    }

    #[test]
    fn range_bounds() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        for i in 0..1000u64 {
            t.insert(&mut s, &key(i), &[7u8; 64])?;
        }
        let k = |i: u64| key(i);
        let run = |a: Bound<&[u8]>, b: Bound<&[u8]>| -> Result<Vec<Vec<u8>>> {
            Ok(t.range(&s, a, b)?
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .map(|(k, _)| k)
                .collect())
        };

        let (k100, k200, k5, k995) = (k(100), k(200), k(5), k(995));
        let r = run(Bound::Included(&k100), Bound::Excluded(&k200))?;
        assert_eq!((r.len(), r[0].clone(), r[99].clone()), (100, k(100), k(199)));

        let r = run(Bound::Excluded(&k100), Bound::Included(&k200))?;
        assert_eq!((r.len(), r[0].clone(), r[99].clone()), (100, k(101), k(200)));

        assert_eq!(run(Bound::Unbounded, Bound::Excluded(&k5))?.len(), 5);
        assert_eq!(run(Bound::Included(&k995), Bound::Unbounded)?.len(), 5);

        let beyond = b"zzz".to_vec();
        assert!(run(Bound::Included(&beyond), Bound::Unbounded)?.is_empty());

        let between = b"key00000500x".to_vec();
        let r = run(Bound::Included(&between), Bound::Unbounded)?;
        assert_eq!((r.len(), r[0].clone()), (499, k(501)));

        let (hi, lo) = (k(10), k(20));
        assert!(run(Bound::Included(&lo), Bound::Excluded(&hi))?.is_empty());
        Ok(())
    }

    #[test]
    fn delete_everything_in_random_order() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        let mut rng = Rng(0x0BAD_CAFE_F00D_1234);
        let mut ids: Vec<u64> = (0..4000).collect();
        for &i in &ids {
            t.insert(&mut s, &key(i), &[i as u8; 80])?;
        }
        rng.shuffle(&mut ids);
        for (n, &i) in ids.iter().enumerate() {
            assert_eq!(t.delete(&mut s, &key(i))?, Some(vec![i as u8; 80]));
            assert_eq!(t.get(&s, &key(i))?, None);
            if n % 400 == 399 {
                let st = t.verify(&s)?;
                assert_eq!(st.entries, 4000 - (n as u64 + 1));
            }
        }
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 0);
        assert!(all(&t, &s)?.is_empty());
        assert!(s.free_count() > 0, "merged pages must be freed");
        Ok(())
    }

    #[test]
    fn model_based_random_operations() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);

        for step in 0..20_000u64 {
            let k = format!("k{:05}", rng.next() % 1500).into_bytes();
            match rng.next() % 10 {
                0..=4 => {
                    let len = (rng.next() % 300) as usize;
                    let v = vec![(step & 0xFF) as u8; len];
                    let old = t.insert(&mut s, &k, &v)?;
                    assert_eq!(old, model.insert(k, v));
                }
                5..=7 => {
                    let old = t.delete(&mut s, &k)?;
                    assert_eq!(old, model.remove(&k));
                }
                _ => {
                    assert_eq!(t.get(&s, &k)?, model.get(&k).cloned());
                }
            }
            if step % 500 == 499 {
                s.commit()?;
                s.begin()?;
                let st = t.verify(&s)?;
                assert_eq!(st.entries as usize, model.len());
            }
        }
        let got = all(&t, &s)?;
        let want: Vec<_> = model.into_iter().collect();
        assert_eq!(got, want);
        s.commit()?;
        Ok(())
    }

    #[test]
    fn deep_tree_with_large_keys_and_values() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        let mk = |i: u64| {
            let mut k = format!("{i:08}").into_bytes();
            k.resize(400, b'x');
            k
        };
        let mut rng = Rng(0xFACE_FEED_0BAD_5EED);
        let mut ids: Vec<u64> = (0..3000).collect();
        rng.shuffle(&mut ids);

        for (n, &i) in ids.iter().enumerate() {
            t.insert(&mut s, &mk(i), &vec![(i & 0xFF) as u8; 1000])?;
            if n % 300 == 299 {
                s.commit()?;
                s.begin()?;
            }
        }
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 3000);
        assert!(st.depth >= 3, "expected a deep tree, got depth {}", st.depth);
        assert!(st.internal_pages > 1);

        rng.shuffle(&mut ids);
        for (n, &i) in ids.iter().enumerate() {
            assert!(t.delete(&mut s, &mk(i))?.is_some());
            if n % 500 == 499 {
                t.verify(&s)?;
            }
        }
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 0);
        s.commit()?;
        Ok(())
    }

    #[test]
    fn rollback_discards_tree_changes() -> Result<()> {
        let (_d, _p, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        t.insert(&mut s, b"keep", b"1")?;
        s.commit()?;

        s.begin()?;
        for i in 0..2000u64 {
            t.insert(&mut s, &key(i), &[1u8; 100])?;
        }
        s.rollback();

        s.begin()?;
        let st = t.verify(&s)?;
        assert_eq!(st.entries, 1);
        assert_eq!(t.get(&s, b"keep")?, Some(b"1".to_vec()));
        assert_eq!(t.get(&s, &key(5))?, None);
        Ok(())
    }
}