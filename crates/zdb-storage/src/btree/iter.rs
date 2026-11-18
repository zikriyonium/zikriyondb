// SPDX-License-Identifier: BUSL-1.1
//! Forward range iterator over a B+Tree.

use std::ops::Bound;

use crate::error::{Result, StorageError};
use crate::page::PageId;
use crate::store::Store;

use super::load;
use super::node::{Entry, Node};

/// Iterator over `(key, value)` pairs in ascending key order.
///
/// Created by [`super::BTree::range`]. It reads one leaf at a time and
/// borrows the store immutably, so the tree cannot be modified while an
/// iterator is alive.
pub struct RangeIter<'a> {
    store: &'a Store,
    entries: std::vec::IntoIter<Entry>,
    next_leaf: u64,
    end: Bound<Vec<u8>>,
    hops: u64,
    max_hops: u64,
    done: bool,
}

impl<'a> RangeIter<'a> {
    pub(super) fn new(
        store: &'a Store,
        mut entries: Vec<Entry>,
        skip: usize,
        next_leaf: u64,
        end: Bound<Vec<u8>>,
    ) -> Self {
        entries.drain(..skip);
        RangeIter {
            store,
            entries: entries.into_iter(),
            next_leaf,
            end,
            hops: 0,
            max_hops: store.page_count() + 1,
            done: false,
        }
    }

    fn in_range(&self, key: &[u8]) -> bool {
        match &self.end {
            Bound::Unbounded => true,
            Bound::Included(e) => key <= e.as_slice(),
            Bound::Excluded(e) => key < e.as_slice(),
        }
    }

    fn fail(&mut self, msg: &str) -> Option<Result<(Vec<u8>, Vec<u8>)>> {
        self.done = true;
        Some(Err(StorageError::Corrupt(msg.to_string())))
    }
}

impl Iterator for RangeIter<'_> {
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            if let Some((k, v)) = self.entries.next() {
                if !self.in_range(&k) {
                    self.done = true;
                    return None;
                }
                return Some(Ok((k, v)));
            }
            if self.next_leaf == 0 {
                self.done = true;
                return None;
            }
            self.hops += 1;
            if self.hops > self.max_hops {
                return self.fail("leaf chain contains a cycle");
            }
            match load(self.store, PageId(self.next_leaf)) {
                Ok(Node::Leaf(l)) => {
                    self.next_leaf = l.next;
                    self.entries = l.entries.into_iter();
                }
                Ok(Node::Internal(_)) => {
                    return self.fail("leaf chain points at an internal node");
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
    }
}