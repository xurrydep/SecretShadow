//! Streaming hash engine (SHA-256, SHA-512, BLAKE3).
//!
//! Files are never loaded fully into memory: a fixed 1 MiB buffer is read in a
//! loop and fed to all hashers. Hashing is aborted up-front when the file is
//! larger than the configured `max_bytes` limit so that a single huge file
//! cannot monopolise the analyser queue. MD5/SHA-1 are intentionally not
//! computed (legacy compatibility only, never used for decisions).

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use blake3::Hasher as Blake3Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

/// Read buffer size used while streaming files.
pub const HASH_CHUNK_BYTES: usize = 1024 * 1024;

/// Hash results for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHashes {
    /// Lowercase hex SHA-256 digest (primary identity).
    pub sha256: String,
    /// Lowercase hex SHA-512 digest.
    pub sha512: String,
    /// Lowercase hex BLAKE3 digest (256-bit default output).
    pub blake3: String,
    /// Number of bytes actually hashed.
    pub size_bytes: u64,
    /// `complete` when the whole file was hashed; `partial` when a byte limit
    /// stopped the stream early.
    pub hash_status: String,
}

impl FileHashes {
    pub const STATUS_COMPLETE: &'static str = "complete";
    pub const STATUS_PARTIAL: &'static str = "partial";
}

/// Errors returned by the hash engine.
#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    #[error("file is {size} bytes, larger than the hash limit of {limit} bytes")]
    TooLarge { size: u64, limit: u64 },
}

/// Incremental hasher that produces SHA-256, SHA-512 and BLAKE3 together.
pub struct StreamHasher {
    sha256: Sha256,
    sha512: Sha512,
    blake3: Blake3Hasher,
    bytes: u64,
}

impl Default for StreamHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamHasher {
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha512: Sha512::new(),
            blake3: Blake3Hasher::new(),
            bytes: 0,
        }
    }

    /// Feeds a chunk into all three hashers.
    pub fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha512.update(data);
        self.blake3.update(data);
        self.bytes = self.bytes.saturating_add(data.len() as u64);
    }

    /// Finalises the digests. `status` is `complete` or `partial`.
    pub fn finalize(self, status: &str) -> FileHashes {
        FileHashes {
            sha256: hex::encode(self.sha256.finalize()),
            sha512: hex::encode(self.sha512.finalize()),
            blake3: self.blake3.finalize().to_hex().to_string(),
            size_bytes: self.bytes,
            hash_status: status.to_string(),
        }
    }
}

/// Hashes in-memory bytes.
pub fn hash_bytes(data: &[u8]) -> FileHashes {
    let mut hasher = StreamHasher::new();
    hasher.update(data);
    hasher.finalize(FileHashes::STATUS_COMPLETE)
}

/// Streams a file through the hashers.
///
/// * `max_bytes = None` hashes the whole file.
/// * With `max_bytes = Some(limit)` a file larger than `limit` fails with
///   [`HashError::TooLarge`] before any data is read.
/// * `allow_partial` (used for very large files when only a bounded prefix is
///   wanted) hashes the first `limit` bytes and marks the result `partial`.
pub fn hash_file(
    path: &Path,
    max_bytes: Option<u64>,
    allow_partial: bool,
) -> Result<FileHashes, HashError> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if let Some(limit) = max_bytes
        && size > limit
    {
        if !allow_partial {
            return Err(HashError::TooLarge { size, limit });
        }
        let status = FileHashes::STATUS_PARTIAL;
        return hash_limited(&mut file, limit, status);
    }

    // `limit` is `u64::MAX` when unbounded, so the loop reads to EOF.
    let limit = max_bytes.unwrap_or(u64::MAX);
    let mut hasher = StreamHasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut remaining = limit;
    while remaining > 0 {
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    // Detect a file that grew past the limit while it was being read.
    if let Some(limit) = max_bytes
        && remaining == 0
    {
        let mut probe = [0u8; 1];
        if file.read(&mut probe)? > 0 {
            return Err(HashError::TooLarge {
                size: size.max(hasher.bytes.saturating_add(1)),
                limit,
            });
        }
    }
    Ok(hasher.finalize(FileHashes::STATUS_COMPLETE))
}

fn hash_limited(file: &mut File, limit: u64, status: &str) -> Result<FileHashes, HashError> {
    let mut hasher = StreamHasher::new();
    let mut buf = vec![0u8; (HASH_CHUNK_BYTES as u64).min(limit.max(1)) as usize];
    let mut remaining = limit;
    while remaining > 0 {
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher.finalize(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn known_vectors_for_empty_input() {
        let h = hash_bytes(b"");
        assert_eq!(
            h.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            h.sha512,
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            h.blake3,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(h.size_bytes, 0);
        assert_eq!(h.hash_status, "complete");
    }

    #[test]
    fn known_vectors_for_abc() {
        let h = hash_bytes(b"abc");
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            h.sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            h.blake3,
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn streamed_file_matches_in_memory_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        let data: Vec<u8> = (0..(HASH_CHUNK_BYTES * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(&data).unwrap();
        }
        let from_file = hash_file(&path, None, false).unwrap();
        let from_mem = hash_bytes(&data);
        assert_eq!(from_file, from_mem);
        assert_eq!(from_file.size_bytes, data.len() as u64);
    }

    #[test]
    fn respects_max_bytes_and_partial_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ten.bin");
        std::fs::write(&path, b"0123456789").unwrap();

        let err = hash_file(&path, Some(5), false).unwrap_err();
        assert!(matches!(err, HashError::TooLarge { size: 10, limit: 5 }));

        let exact = hash_file(&path, Some(10), false).unwrap();
        assert_eq!(exact, hash_bytes(b"0123456789"));
        assert_eq!(exact.hash_status, "complete");

        let partial = hash_file(&path, Some(4), true).unwrap();
        assert_eq!(partial.hash_status, "partial");
        assert_eq!(partial.size_bytes, 4);
        assert_eq!(partial.sha256, hash_bytes(b"0123").sha256);
    }

    #[test]
    fn missing_file_is_io_error() {
        let err = hash_file(Path::new(r"C:\definitely\missing\file.bin"), None, false).unwrap_err();
        assert!(matches!(err, HashError::Io(_)));
    }
}
