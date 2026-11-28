use crate::canon::{Canon, canonicalize};
use crate::key::{KeyPair, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fmt;

pub type Hash = [u8; 32];

const HEAD_VERSION: &str = "egr/1-head";
const HEAD_SIGN_DOMAIN: &str = "egr/1-head-v1";
const ALG: &str = "Ed25519";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    InvalidHead,
    InvalidHex,
    Signing,
    Verification,
    Encoding,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidHead => "invalid tree head",
            Self::InvalidHex => "invalid hex in tree head",
            Self::Signing => "tree head signing failed",
            Self::Verification => "tree head signature verification failed",
            Self::Encoding => "tree head encoding failed",
        };
        f.write_str(message)
    }
}

impl Error for MerkleError {}

pub fn leaf_hash(body: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0u8]);
    hasher.update(body);
    hasher.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([1u8]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

pub fn root_from_leaves(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return empty_root();
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let split = 1usize << ((leaves.len() - 1).ilog2());
    node_hash(
        &root_from_leaves(&leaves[..split]),
        &root_from_leaves(&leaves[split..]),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub siblings: Vec<(Hash, Side)>,
}

pub fn verify_proof(root: &Hash, leaf: &Hash, proof: &Proof) -> bool {
    let mut current = *leaf;
    for (sibling, side) in &proof.siblings {
        current = match side {
            Side::Left => node_hash(sibling, &current),
            Side::Right => node_hash(&current, sibling),
        };
    }
    current == *root
}

#[derive(Clone)]
struct Node {
    level: u32,
    hash: Hash,
}

#[derive(Clone)]
pub struct Tree {
    leaves: Vec<Hash>,
    stack: Vec<Node>,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            stack: Vec::new(),
        }
    }

    pub fn append(&mut self, leaf: Hash) -> Hash {
        self.leaves.push(leaf);
        self.stack = merge_leaf(&self.stack, leaf);
        self.root()
    }

    pub fn root_after(&self, leaf: Hash) -> Hash {
        root_from_stack(&merge_leaf(&self.stack, leaf))
    }

    pub fn root(&self) -> Hash {
        root_from_stack(&self.stack)
    }

    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn inclusion_proof(&self, index: u64) -> Option<Proof> {
        if index >= self.count() {
            return None;
        }
        Some(Proof {
            siblings: proof_from_leaves(&self.leaves, index as usize, 0, self.leaves.len()),
        })
    }
}

fn merge_leaf(stack: &[Node], leaf: Hash) -> Vec<Node> {
    let mut stack = stack.to_vec();
    let mut node = Node {
        level: 0,
        hash: leaf,
    };
    while stack.last().is_some_and(|top| top.level == node.level) {
        let top = stack.pop().unwrap();
        node = Node {
            level: node.level + 1,
            hash: node_hash(&top.hash, &node.hash),
        };
    }
    stack.push(node);
    stack
}

fn root_from_stack(stack: &[Node]) -> Hash {
    let mut nodes = stack.iter().rev();
    let mut current = match nodes.next() {
        Some(node) => node.hash,
        None => return empty_root(),
    };
    for node in nodes {
        current = node_hash(&node.hash, &current);
    }
    current
}

fn proof_from_leaves(leaves: &[Hash], index: usize, start: usize, len: usize) -> Vec<(Hash, Side)> {
    if len <= 1 {
        return Vec::new();
    }
    let split = 1usize << ((len - 1).ilog2());
    if index < start + split {
        let mut proof = proof_from_leaves(leaves, index, start, split);
        proof.push((
            root_from_leaves(&leaves[start + split..start + len]),
            Side::Right,
        ));
        proof
    } else {
        let mut proof = proof_from_leaves(leaves, index, start + split, len - split);
        proof.push((root_from_leaves(&leaves[start..start + split]), Side::Left));
        proof
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeHead {
    pub v: String,
    pub size: u64,
    pub root: String,
    pub key_id: String,
    pub alg: String,
    pub sig: String,
}

impl TreeHead {
    pub fn sign(
        size: u64,
        root: Hash,
        key_id: &str,
        key: &KeyPair,
        mode: Canon,
    ) -> Result<Self, MerkleError> {
        let root = hex::encode(root);
        let payload = Self::payload(size, &root, mode)?;
        let signature = key
            .sign(key_id, &payload)
            .map_err(|_| MerkleError::Signing)?;
        Ok(Self {
            v: HEAD_VERSION.into(),
            size,
            root,
            key_id: key_id.into(),
            alg: ALG.into(),
            sig: hex::encode(signature),
        })
    }

    pub fn canonical_bytes(&self, mode: Canon) -> Result<Vec<u8>, MerkleError> {
        let bytes = serde_json::to_vec(self).map_err(|_| MerkleError::Encoding)?;
        canonicalize(&bytes, mode).map_err(|_| MerkleError::Encoding)
    }

    pub fn verify(&self, public: &PublicKey, mode: Canon) -> Result<(), MerkleError> {
        if self.v != HEAD_VERSION
            || self.alg != ALG
            || self.key_id != public.key_id
            || !lower_hex(&self.root, 32)
            || !lower_hex(&self.sig, 64)
        {
            return Err(MerkleError::InvalidHead);
        }
        let payload = Self::payload(self.size, &self.root, mode)?;
        let signature = hex::decode(&self.sig).map_err(|_| MerkleError::InvalidHex)?;
        public
            .verify(&self.key_id, &payload, &signature)
            .map_err(|_| MerkleError::Verification)
    }

    fn payload(size: u64, root: &str, mode: Canon) -> Result<Vec<u8>, MerkleError> {
        let value = serde_json::json!([HEAD_SIGN_DOMAIN, size, root]);
        let bytes = serde_json::to_vec(&value).map_err(|_| MerkleError::Encoding)?;
        canonicalize(&bytes, mode).map_err(|_| MerkleError::Encoding)
    }
}

fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
