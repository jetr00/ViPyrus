use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use crate::error::ScanError;
use crate::progress::ScanProgress;

const HASH_CHUNK: usize = 1024 * 1024;

pub(crate) fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }

    let total = total as f64;
    let mut entropy = 0.0;

    for &count in counts {
        if count == 0 {
            continue;
        }
        let p = count as f64 / total;
        entropy -= p * p.log2();
    }
    entropy
}

pub(crate) fn entropy_from_bytes(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    entropy_from_counts(&counts, bytes.len() as u64)
}

pub(crate) fn hash_and_entropy(
    path: &Path,
    progress: Option<&ScanProgress>,
) -> Result<(String, f64, u64), ScanError> {
    let file = File::open(path)?;
    let file_size = file.metadata()?.len();

    if let Some(p) = progress {
        p.set_phase("hashing");
        p.set_total(file_size.saturating_mul(2));
    }

    let mut reader = BufReader::with_capacity(HASH_CHUNK, file);
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    let mut buf = vec![0u8; HASH_CHUNK];

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };

        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ScanError::Cancelled);
        }

        hasher.update(&buf[..n]);

        for &byte in &buf[..n] {
            counts[byte as usize] += 1;
        }

        total += n as u64;

        if let Some(p) = progress {
            p.add_done(n as u64);
        }
    }

    let hash = format!("{:x}", hasher.finalize());
    let entropy = entropy_from_counts(&counts, total);
    Ok((hash, entropy, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn uniform_entropy_is_eight() {
        let counts = [1u64; 256];
        assert!((entropy_from_counts(&counts, 256) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn empty_entropy_is_zero() {
        assert_eq!(entropy_from_counts(&[0u64; 256], 0), 0.0);
    }

    #[test]
    fn byte_entropy_matches_count_entropy() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        assert!((entropy_from_bytes(&bytes) - 8.0).abs() < 1e-9);
        assert_eq!(entropy_from_bytes(b""), 0.0);
    }

    #[test]
    fn hashes_known_bytes() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"abc").unwrap();

        let (hash, entropy, size) = hash_and_entropy(file.path(), None).unwrap();

        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(size, 3);
        assert!((entropy - 1.5849625).abs() < 1e-6);
    }

    #[test]
    fn cancellation_stops_scan() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&vec![0u8; HASH_CHUNK + 1]).unwrap();

        let progress = ScanProgress::new();
        progress.cancel();

        assert!(matches!(
            hash_and_entropy(file.path(), Some(&progress)),
            Err(ScanError::Cancelled)
        ));
    }
}
