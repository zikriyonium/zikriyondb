// SPDX-License-Identifier: BUSL-1.1
//! B+Tree node model and page encoding.
//!
//! Leaf page payload:
//! ```text
//! 0   2  entry count
//! 2   8  previous leaf page (0 = none)
//! 10  8  next leaf page     (0 = none)
//! 18  .. entries: u16 key len, u16 value len, key bytes, value bytes
//! ```
//!
//! Internal page payload (`n` keys, `n + 1` children):
//! ```text
//! 0   2  key count
//! 2   8  child 0
//! 10  .. per key: u16 key len, key bytes, u64 child
//! ```
//!
//! Child `i + 1` holds keys `>= keys[i]`; child `i` holds keys `< keys[i]`.

use crate::error::{Result, StorageError};
use crate::page::{Page, PageId, PageType, PAGE_PAYLOAD_SIZE};

/// Largest key accepted, in bytes.
pub const MAX_KEY_SIZE: usize = 512;
/// Largest value accepted inline, in bytes.
pub const MAX_VALUE_SIZE: usize = 1024;

pub(crate) const NODE_CAPACITY: usize = PAGE_PAYLOAD_SIZE;
/// Nodes smaller than this after a delete are candidates for merging.
pub(crate) const MIN_FILL: usize = NODE_CAPACITY / 4;
pub(crate) const LEAF_HEADER: usize = 18;
pub(crate) const INTERNAL_HEADER: usize = 10;
pub(crate) const LEAF_ENTRY_OVERHEAD: usize = 4;
pub(crate) const INTERNAL_KEY_OVERHEAD: usize = 10;

pub(crate) type Entry = (Vec<u8>, Vec<u8>);

fn corrupt(msg: &str) -> StorageError {
    StorageError::Corrupt(msg.to_string())
}

/// Bounds-checked sequential reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| corrupt("node data runs past the end of the page"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

/// A leaf node: sorted key/value entries plus sibling links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub entries: Vec<Entry>,
    pub prev: u64,
    pub next: u64,
}

impl Leaf {
    pub(crate) fn size(&self) -> usize {
        LEAF_HEADER
            + self
                .entries
                .iter()
                .map(|(k, v)| LEAF_ENTRY_OVERHEAD + k.len() + v.len())
                .sum::<usize>()
    }

    /// `Ok(i)` if the key is at `i`, `Err(i)` with its insertion point.
    pub(crate) fn search(&self, key: &[u8]) -> std::result::Result<usize, usize> {
        self.entries
            .binary_search_by(|(k, _)| k.as_slice().cmp(key))
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let count = u16::try_from(self.entries.len()).map_err(|_| corrupt("too many entries"))?;
        let mut buf = Vec::with_capacity(self.size());
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&self.prev.to_le_bytes());
        buf.extend_from_slice(&self.next.to_le_bytes());
        for (k, v) in &self.entries {
            let kl = u16::try_from(k.len()).map_err(|_| corrupt("key too long"))?;
            let vl = u16::try_from(v.len()).map_err(|_| corrupt("value too long"))?;
            buf.extend_from_slice(&kl.to_le_bytes());
            buf.extend_from_slice(&vl.to_le_bytes());
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        }
        Ok(buf)
    }

    fn decode(payload: &[u8]) -> Result<Leaf> {
        let mut r = Reader::new(payload);
        let count = r.u16()? as usize;
        let prev = r.u64()?;
        let next = r.u64()?;
        let mut entries: Vec<Entry> = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let kl = r.u16()? as usize;
            let vl = r.u16()? as usize;
            if kl == 0 {
                return Err(corrupt("leaf entry with empty key"));
            }
            let k = r.take(kl)?.to_vec();
            let v = r.take(vl)?.to_vec();
            if let Some((last, _)) = entries.last() {
                if last.as_slice() >= k.as_slice() {
                    return Err(corrupt("leaf keys are not strictly ascending"));
                }
            }
            entries.push((k, v));
        }
        Ok(Leaf {
            entries,
            prev,
            next,
        })
    }
}

/// An internal node: separator keys and child page numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Internal {
    pub keys: Vec<Vec<u8>>,
    pub children: Vec<u64>,
}

impl Internal {
    pub(crate) fn size(&self) -> usize {
        INTERNAL_HEADER
            + self
                .keys
                .iter()
                .map(|k| INTERNAL_KEY_OVERHEAD + k.len())
                .sum::<usize>()
    }

    /// Index of the child that may contain `key`.
    pub(crate) fn child_index(&self, key: &[u8]) -> usize {
        self.keys.partition_point(|k| k.as_slice() <= key)
    }

    fn encode(&self) -> Result<Vec<u8>> {
        if self.children.len() != self.keys.len() + 1 {
            return Err(corrupt("internal node: children != keys + 1"));
        }
        let count = u16::try_from(self.keys.len()).map_err(|_| corrupt("too many keys"))?;
        let mut buf = Vec::with_capacity(self.size());
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&self.children[0].to_le_bytes());
        for (i, k) in self.keys.iter().enumerate() {
            let kl = u16::try_from(k.len()).map_err(|_| corrupt("key too long"))?;
            buf.extend_from_slice(&kl.to_le_bytes());
            buf.extend_from_slice(k);
            buf.extend_from_slice(&self.children[i + 1].to_le_bytes());
        }
        Ok(buf)
    }

    fn decode(payload: &[u8]) -> Result<Internal> {
        let mut r = Reader::new(payload);
        let count = r.u16()? as usize;
        let child0 = r.u64()?;
        if child0 == 0 {
            return Err(corrupt("internal node with null child"));
        }
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(count.min(1024));
        let mut children = Vec::with_capacity(count.min(1024) + 1);
        children.push(child0);
        for _ in 0..count {
            let kl = r.u16()? as usize;
            if kl == 0 {
                return Err(corrupt("internal node with empty key"));
            }
            let k = r.take(kl)?.to_vec();
            let c = r.u64()?;
            if c == 0 {
                return Err(corrupt("internal node with null child"));
            }
            if let Some(last) = keys.last() {
                if last.as_slice() >= k.as_slice() {
                    return Err(corrupt("internal keys are not strictly ascending"));
                }
            }
            keys.push(k);
            children.push(c);
        }
        Ok(Internal { keys, children })
    }
}

/// Either kind of node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Leaf(Leaf),
    Internal(Internal),
}

impl Node {
    /// Encode into a page with the given id.
    pub(crate) fn encode(&self, id: PageId) -> Result<Page> {
        let (ty, buf) = match self {
            Node::Leaf(l) => (PageType::BTreeLeaf, l.encode()?),
            Node::Internal(i) => (PageType::BTreeInternal, i.encode()?),
        };
        if buf.len() > NODE_CAPACITY {
            return Err(corrupt("node exceeds page capacity (internal bug)"));
        }
        let mut page = Page::new(id, ty);
        page.payload_mut()[..buf.len()].copy_from_slice(&buf);
        Ok(page)
    }

    /// Decode and validate a node page.
    pub(crate) fn decode(page: &Page) -> Result<Node> {
        match page.page_type()? {
            PageType::BTreeLeaf => Ok(Node::Leaf(Leaf::decode(page.payload())?)),
            PageType::BTreeInternal => Ok(Node::Internal(Internal::decode(page.payload())?)),
            _ => Err(StorageError::Corrupt(format!(
                "page {} is not a B+Tree node",
                page.id()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_leaf() -> Leaf {
        Leaf {
            entries: vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"b".to_vec(), vec![]),
                (b"cc".to_vec(), b"333".to_vec()),
            ],
            prev: 4,
            next: 9,
        }
    }

    #[test]
    fn leaf_roundtrip() -> Result<()> {
        let n = Node::Leaf(sample_leaf());
        let p = n.encode(PageId(2))?;
        assert_eq!(p.page_type()?, PageType::BTreeLeaf);
        assert_eq!(Node::decode(&p)?, n);
        Ok(())
    }

    #[test]
    fn internal_roundtrip() -> Result<()> {
        let n = Node::Internal(Internal {
            keys: vec![b"m".to_vec(), b"t".to_vec()],
            children: vec![5, 6, 7],
        });
        let p = n.encode(PageId(3))?;
        assert_eq!(p.page_type()?, PageType::BTreeInternal);
        assert_eq!(Node::decode(&p)?, n);
        Ok(())
    }

    #[test]
    fn unsorted_leaf_is_rejected() {
        let l = Leaf {
            entries: vec![(b"b".to_vec(), vec![]), (b"a".to_vec(), vec![])],
            prev: 0,
            next: 0,
        };
        let p = Node::Leaf(l).encode(PageId(2)).unwrap();
        assert!(matches!(Node::decode(&p), Err(StorageError::Corrupt(_))));
    }

    #[test]
    fn non_node_page_is_rejected() {
        let p = Page::new(PageId(2), PageType::Overflow);
        assert!(matches!(Node::decode(&p), Err(StorageError::Corrupt(_))));
    }

    #[test]
    fn oversized_node_refuses_to_encode() {
        let entries = (0..10u8)
            .map(|i| (vec![b'k', i], vec![0u8; MAX_VALUE_SIZE]))
            .collect();
        let l = Leaf {
            entries,
            prev: 0,
            next: 0,
        };
        assert!(l.size() > NODE_CAPACITY);
        assert!(Node::Leaf(l).encode(PageId(2)).is_err());
    }

    #[test]
    fn truncated_payload_is_rejected() {
        // Claims 5 entries but contains none.
        let mut payload = vec![0u8; 18];
        payload[0] = 5;
        assert!(matches!(
            Leaf::decode(&payload),
            Err(StorageError::Corrupt(_))
        ));
    }
}