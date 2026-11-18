// SPDX-License-Identifier: BUSL-1.1
//! Freeing whole key/value trees, overflow chains included.

use std::ops::Bound;

use crate::error::Result;
use crate::overflow;
use crate::store::Store;

use super::{parse, KvTree, Stored};

impl KvTree {
    /// Free every page of the tree: nodes and all overflow chains.
    /// The handle must not be used afterwards. Requires an active transaction.
    pub fn destroy(self, store: &mut Store) -> Result<()> {
        let mut chains = Vec::new();
        for item in self.tree.range(store, Bound::Unbounded, Bound::Unbounded)? {
            let (_, stored) = item?;
            if let Stored::Overflow { head, len } = parse(&stored)? {
                chains.push((head, len));
            }
        }
        for (head, len) in chains {
            overflow::free_chain(store, head, len)?;
        }
        self.tree.destroy(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destroy_frees_nodes_and_overflow_chains() -> Result<()> {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::create(d.path().join("k.zdb"))?;
        s.begin()?;
        let t = KvTree::create(&mut s)?;
        for i in 0..200u32 {
            let len = (i as usize % 7) * 20_000 + 10;
            t.insert(&mut s, format!("k{i:04}").as_bytes(), &vec![i as u8; len])?;
        }
        t.destroy(&mut s)?;
        assert_eq!(s.page_count() - 1, s.free_count(), "pages leaked");
        s.commit()?;
        Ok(())
    }
}