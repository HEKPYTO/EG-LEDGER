use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;

const KEY_VERSION: &str = "egr/1-key";
const PUB_VERSION: &str = "egr/1-pubkey";
const SEED_LEN: usize = 32;
const MAX_KEY_FILE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    UnsafePermissions,
    InvalidKeyFile,
    InvalidPublicKey,
    KeyIdMismatch,
    Signing,
    Verification,
    Io,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsafePermissions => "key file must be a private regular file",
            Self::InvalidKeyFile => "invalid key file",
            Self::InvalidPublicKey => "invalid public key file",
            Self::KeyIdMismatch => "key id mismatch",
            Self::Signing => "signing failed",
            Self::Verification => "signature verification failed",
            Self::Io => "key file I/O failed",
        };
        f.write_str(message)
    }
}

impl Error for KeyError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    v: String,
    key_id: String,
    seed: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicFile {
    v: String,
    key_id: String,
    pubkey: String,
}

#[derive(Clone)]
pub struct KeyPair {
    pub key_id: String,
    seed: Zeroizing<[u8; SEED_LEN]>,
    signing: SigningKey,
}

#[derive(Clone)]
pub struct PublicKey {
    pub key_id: String,
    verifying: VerifyingKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self::generate_with_id("k1")
    }

    pub fn generate_with_id(key_id: impl Into<String>) -> Self {
        let signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        Self {
            key_id: key_id.into(),
            seed: Zeroizing::new(signing.to_bytes()),
            signing,
        }
    }

    pub fn load(path: &Path) -> Result<Self, KeyError> {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(KeyError::UnsafePermissions);
        }
        let file = open_no_follow(path)?;
        let metadata = file.metadata().map_err(|_| KeyError::Io)?;
        if !metadata.is_file() || metadata.mode() & 0o077 != 0 {
            return Err(KeyError::UnsafePermissions);
        }
        let bytes = Zeroizing::new(read_bounded(&file).map_err(|_| KeyError::InvalidKeyFile)?);
        let file: KeyFile = serde_json::from_slice(&bytes).map_err(|_| KeyError::InvalidKeyFile)?;
        if file.v != KEY_VERSION || file.key_id.is_empty() {
            return Err(KeyError::InvalidKeyFile);
        }
        let seed_hex = Zeroizing::new(file.seed);
        let mut seed = [0u8; SEED_LEN];
        hex::decode_to_slice(&seed_hex, &mut seed).map_err(|_| KeyError::InvalidKeyFile)?;
        let seed = Zeroizing::new(seed);
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self {
            key_id: file.key_id,
            seed,
            signing,
        })
    }

    pub fn write_new(&self, key_path: &Path, pub_path: &Path) -> Result<(), KeyError> {
        let seed_hex = Zeroizing::new(hex::encode(*self.seed));
        let key_id = serde_json::to_string(&self.key_id).map_err(|_| KeyError::InvalidKeyFile)?;
        let seed = Zeroizing::new(
            serde_json::to_string(seed_hex.as_str()).map_err(|_| KeyError::InvalidKeyFile)?,
        );
        let json = Zeroizing::new(format!(
            "{{\"v\":\"{KEY_VERSION}\",\"key_id\":{key_id},\"seed\":{}}}",
            seed.as_str()
        ));
        let bytes = Zeroizing::new(json.as_bytes().to_vec());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(key_path)
            .map_err(|_| KeyError::Io)?;
        file.write_all(&bytes).map_err(|_| KeyError::Io)?;
        file.sync_all().map_err(|_| KeyError::Io)?;

        let public = self.public();
        let public_file = PublicFile {
            v: PUB_VERSION.into(),
            key_id: public.key_id.clone(),
            pubkey: hex::encode(public.verifying.to_bytes()),
        };
        let bytes = serde_json::to_vec(&public_file).map_err(|_| KeyError::Io)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(pub_path)
            .map_err(|_| KeyError::Io)?;
        file.write_all(&bytes).map_err(|_| KeyError::Io)?;
        file.sync_all().map_err(|_| KeyError::Io)?;
        Ok(())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            key_id: self.key_id.clone(),
            verifying: self.signing.verifying_key(),
        }
    }

    pub fn sign(&self, key_id: &str, payload: &[u8]) -> Result<Vec<u8>, KeyError> {
        if key_id != self.key_id {
            return Err(KeyError::KeyIdMismatch);
        }
        let signature: EdSignature = self.signing.sign(payload);
        Ok(signature.to_bytes().to_vec())
    }
}

impl PublicKey {
    pub fn load(path: &Path) -> Result<Self, KeyError> {
        let bytes = read_public_file(path)?;
        let file: PublicFile =
            serde_json::from_slice(&bytes).map_err(|_| KeyError::InvalidPublicKey)?;
        if file.v != PUB_VERSION || file.key_id.is_empty() {
            return Err(KeyError::InvalidPublicKey);
        }
        let mut pubkey = [0u8; SEED_LEN];
        hex::decode_to_slice(&file.pubkey, &mut pubkey).map_err(|_| KeyError::InvalidPublicKey)?;
        let verifying =
            VerifyingKey::from_bytes(&pubkey).map_err(|_| KeyError::InvalidPublicKey)?;
        Ok(Self {
            key_id: file.key_id,
            verifying,
        })
    }

    pub fn verify(&self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        if key_id != self.key_id {
            return Err(KeyError::KeyIdMismatch);
        }
        let signature = EdSignature::from_slice(signature).map_err(|_| KeyError::Verification)?;
        self.verifying
            .verify(payload, &signature)
            .map_err(|_| KeyError::Verification)
    }

    pub fn verify_many(
        &self,
        key_ids: &[&str],
        payloads: &[&[u8]],
        signatures: &[&[u8]],
    ) -> Result<(), KeyError> {
        if key_ids.len() != payloads.len() || key_ids.len() != signatures.len() {
            return Err(KeyError::Verification);
        }
        key_ids
            .par_iter()
            .zip(payloads)
            .zip(signatures)
            .try_for_each(|((key_id, payload), signature)| self.verify(key_id, payload, signature))
    }
}

fn open_no_follow(path: &Path) -> Result<File, KeyError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| KeyError::Io)
}

fn read_bounded(file: &File) -> Result<Vec<u8>, KeyError> {
    let mut bytes = Vec::new();
    let length = file
        .take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| KeyError::Io)?;
    if length > MAX_KEY_FILE_BYTES {
        return Err(KeyError::Io);
    }
    Ok(bytes)
}

fn read_public_file(path: &Path) -> Result<Vec<u8>, KeyError> {
    if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(KeyError::UnsafePermissions);
    }
    let file = open_no_follow(path)?;
    let metadata = file.metadata().map_err(|_| KeyError::Io)?;
    if !metadata.is_file() {
        return Err(KeyError::UnsafePermissions);
    }
    read_bounded(&file).map_err(|_| KeyError::InvalidPublicKey)
}
