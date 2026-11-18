// SPDX-License-Identifier: BUSL-1.1
//! Freeing whole trees.

use std::collections::HashSet;

use crate::error::{Result, StorageError};
use crate::page::PageId;
use crate::store::Store;

use super::node::Node;
use super::{load, BTree};

impl BTree {
    /// Free every page of the tree, root included. The handle must not be
    /// used afterwards. Requires an active transaction.
    ///
    /// The whole page set is collected (and checked for cycles) before
    /// anything is freed.
    pub fn destroy(self, store: &mut Store) -> Result<()> {
        let mut seen: HashSet<PageId> = HashSet::new();
        let mut stack = vec![self.root];
        let mut order = Vec::new();

        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                return Err(StorageError::Corrupt(format!(
                    "page {id} is reachable twice in the tree"
                )));
            }
            if let Node::Internal(n) = load(store, id)? {
                stack.extend(n.children.iter().map(|&c| PageId(c)));
            }
            order.push(id);
        }
        for id in order {
            store.free(id)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::create(d.path().join("d.zdb")).unwrap();
        (d, s)
    }

    #[test]
    fn destroy_frees_every_page() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let t = BTree::create(&mut s)?;
        for i in 0..3000u32 {
            t.insert(&mut s, format!("key{i:06}").as_bytes(), &[1u8; 100])?;
        }
        t.destroy(&mut s)?;
        assert_eq!(s.page_count() - 1, s.free_count());
        s.commit()?;
        Ok(())
    }

    #[test]
    fn destroying_one_tree_leaves_the_other_intact() -> Result<()> {
        let (_d, mut s) = new_store();
        s.begin()?;
        let a = BTree::create(&mut s)?;
        let b = BTree::create(&mut s)?;
        for i in 0..1500u32 {
            let k = format!("key{i:06}");
            a.insert(&mut s, k.as_bytes(), &[1u8; 100])?;
            b.insert(&mut s, k.as_bytes(), &[2u8; 100])?;
        }
        a.destroy(&mut s)?;
        let st = b.verify(&s)?;
        assert_eq!(st.entries, 1500);
        assert_eq!(
            s.page_count() - 1 - s.free_count(),
            st.leaf_pages + st.internal_pages
        );
        assert_eq!(b.get(&s, b"key000007")?, Some(vec![2u8; 100]));
        Ok(())
    }
}