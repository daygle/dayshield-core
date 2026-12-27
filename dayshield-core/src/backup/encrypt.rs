//! Optional AES-256-GCM backup encryption.
//!
//! The on-disk format for an encrypted backup payload is:
//!
//! ```text
//! ["DSBKENC2"][16-byte salt][12-byte nonce][ciphertext + 16-byte GCM tag]
//! ```
//!
//! The 256-bit encryption key is derived from the passphrase and the random
//! salt using Argon2id (64 MiB, 3 iterations, 4 lanes).
//!
//! Earlier releases wrote no leading marker and derived the key as
//! `SHA256(SHA256(passphrase) || salt)`.  Such backups can still be decrypted,
//! but are no longer written.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};

/// Marks a payload whose key is derived with Argon2id.
const MAGIC: &[u8] = b"DSBKENC2";

// Part of the on-disk format: changing any of these makes existing backups
// unreadable, so new values need a new marker.
const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 4;

/// Encrypt `plaintext` with AES-256-GCM using a key derived from
/// `passphrase`.
///
/// Returns the concatenation `[marker(8) || salt(16) || nonce(12) || ciphertext+tag]`.
///
/// # Errors
///
/// Returns an [`anyhow::Error`] if key derivation or the AEAD cipher
/// fails.
pub fn encrypt(plaintext: &[u8], passphrase: &str) -> anyhow::Result<Vec<u8>> {
    // Generate a random 16-byte salt and 12-byte nonce.
    let salt: [u8; 16] = rand::random();
    let nonce_bytes: [u8; 12] = rand::random();

    let key = derive_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt error: {e}"))?;

    let mut out = Vec::with_capacity(MAGIC.len() + 16 + 12 + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a blob previously produced by [`encrypt`], including by earlier
/// releases.
///
/// # Errors
///
/// Returns an [`anyhow::Error`] when the blob is too short, the passphrase
/// is wrong, or the authentication tag is invalid.
pub fn decrypt(blob: &[u8], passphrase: &str) -> anyhow::Result<Vec<u8>> {
    let (blob, legacy) = match blob.strip_prefix(MAGIC) {
        Some(rest) => (rest, false),
        None => (blob, true),
    };

    if blob.len() < 28 {
        anyhow::bail!(
            "encrypted blob too short: expected at least 28 bytes of payload, got {}",
            blob.len()
        );
    }

    let salt = &blob[..16];
    let nonce_bytes = &blob[16..28];
    let ciphertext = &blob[28..];

    let key = if legacy {
        derive_legacy_key(passphrase, salt)
    } else {
        derive_key(passphrase, salt)?
    };
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
        anyhow::anyhow!("AES-GCM decrypt failed: wrong passphrase or corrupted data")
    })?;

    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

/// Derive a 32-byte AES key from `passphrase` and `salt` using Argon2id.
fn derive_key(passphrase: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(key.len()),
    )
    .map_err(|e| anyhow::anyhow!("invalid Argon2 parameters: {e}"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Argon2 key derivation failed: {e}"))?;
    Ok(key)
}

/// Derive the key for a backup written by an earlier release:
/// `SHA256(SHA256(passphrase) ‖ salt)`.  Only used for decryption.
fn derive_legacy_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(passphrase.as_bytes());
    let mut combined = Vec::with_capacity(32 + salt.len());
    combined.extend_from_slice(&h1);
    combined.extend_from_slice(salt);
    let h2 = Sha256::digest(&combined);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h2);
    out
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty() {
        let blob = encrypt(b"", "secret").unwrap();
        let plain = decrypt(&blob, "secret").unwrap();
        assert_eq!(plain, b"");
    }

    #[test]
    fn roundtrip_data() {
        let data = b"DayShield backup payload";
        let blob = encrypt(data, "hunter2").unwrap();
        let plain = decrypt(&blob, "hunter2").unwrap();
        assert_eq!(plain, data);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let blob = encrypt(b"secret data", "correct").unwrap();
        assert!(decrypt(&blob, "wrong").is_err());
    }

    #[test]
    fn short_blob_returns_error() {
        assert!(decrypt(b"tooshort", "pass").is_err());
    }

    #[test]
    fn new_backups_use_argon2id_format() {
        let blob = encrypt(b"data", "hunter2").unwrap();
        assert!(blob.starts_with(MAGIC));
        assert!(decrypt(MAGIC, "hunter2").is_err());

        // Without the marker the legacy key is tried, which must not work.
        assert!(decrypt(&blob[MAGIC.len()..], "hunter2").is_err());
    }

    /// Pins the key derivation, which existing backups depend on. The expected
    /// value was computed with the reference C implementation.
    #[test]
    fn argon2id_key_matches_reference_implementation() {
        let key = derive_key("hunter2", b"0123456789abcdef").unwrap();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "32c308c1b133bc9be1a13cc2764ad45ee0f8f64efa001c46aa8607cddd33a010");
    }

    /// Backups written by earlier releases (aes-gcm 0.10) must stay restorable
    /// after a dependency upgrade.
    #[test]
    fn decrypts_backups_from_earlier_releases() {
        use base64::Engine;
        let blob = base64::engine::general_purpose::STANDARD
            .decode("4hxqEvADRNDWlj3tzLpqlBRZPJ6Vc+zurvi8hreUzjCQpP2Q11OpDloxXnkKDOjFEj5tmhFNuRAwpNSkVEv3VMfEDjg=")
            .unwrap();
        assert_eq!(
            decrypt(&blob, "hunter2").unwrap(),
            b"DayShield backup payload"
        );
    }
}
