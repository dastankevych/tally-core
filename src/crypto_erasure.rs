use crate::error::{Result, TallyError};
use crate::types::{SubjectId, Value};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use parking_lot::RwLock;
use rand::RngCore;
use std::collections::BTreeMap;

/// Local keystore managing subject-bound symmetric AES-256-GCM keys for `sensitive` fields.
#[derive(Default)]
pub struct SubjectKeyStore {
    keys: RwLock<BTreeMap<SubjectId, [u8; 32]>>,
}

impl SubjectKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(keys: BTreeMap<SubjectId, [u8; 32]>) -> Self {
        Self {
            keys: RwLock::new(keys),
        }
    }

    pub fn merge_from(&self, keys: BTreeMap<SubjectId, [u8; 32]>) {
        if keys.is_empty() {
            return;
        }
        let mut guard = self.keys.write();
        for (subj, k) in keys {
            guard.entry(subj).or_insert(k);
        }
    }

    /// Returns existing 256-bit key for `subject` or generates and stores a new one.
    pub fn get_or_create_key(&self, subject: &SubjectId) -> [u8; 32] {
        {
            let guard = self.keys.read();
            if let Some(k) = guard.get(subject) {
                return *k;
            }
        }
        let mut guard = self.keys.write();
        if let Some(k) = guard.get(subject) {
            return *k;
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        guard.insert(subject.clone(), key);
        key
    }

    /// Returns the key for `subject` if it has not been forgotten/shredded.
    pub fn get_key(&self, subject: &SubjectId) -> Option<[u8; 32]> {
        self.keys.read().get(subject).copied()
    }

    /// Shreds (zeroizes and removes) the symmetric key for `subject`.
    pub fn shred_key(&self, subject: &SubjectId) -> bool {
        let mut guard = self.keys.write();
        if let Some(mut old) = guard.remove(subject) {
            for b in &mut old {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            true
        } else {
            false
        }
    }

    /// Encrypts a `Value` using the subject's key via AES-256-GCM.
    pub fn encrypt_value(&self, subject: &SubjectId, value: &Value) -> Result<([u8; 12], Vec<u8>)> {
        let key_bytes = self.get_or_create_key(subject);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext =
            bincode::serialize(value).map_err(|e| TallyError::Serialization(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| TallyError::Storage(format!("encryption failed: {}", e)))?;
        Ok((nonce_bytes, ciphertext))
    }

    /// Decrypts a ciphertext using the subject's key (fails if forgotten/shredded).
    pub fn decrypt_value(
        &self,
        subject: &SubjectId,
        nonce_bytes: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Value> {
        let key_bytes = self
            .get_key(subject)
            .ok_or_else(|| TallyError::Unauthorized("subject key erased".into()))?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| TallyError::Unauthorized("decryption failed".into()))?;
        bincode::deserialize(&plaintext).map_err(|e| TallyError::Serialization(e.to_string()))
    }
}
