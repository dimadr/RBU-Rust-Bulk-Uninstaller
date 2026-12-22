//! SHA-256 helpers used as the update integrity gate.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

const CHUNK: usize = 64 * 1024;

/// Incremental SHA-256, so a download can be hashed as it streams.
#[derive(Clone, Default)]
pub struct Sha256Digest(Sha256);

impl Sha256Digest {
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Lower-case hex digest, the form `SHA256SUMS.txt` records.
    pub fn finish_hex(self) -> String {
        to_hex(&self.0.finalize())
    }
}

/// Digest a file in fixed-size chunks; never loads the whole archive.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    sha256_reader(&mut file)
}

/// Digest everything `reader` yields in fixed-size chunks.
///
/// Callers that hold a locked handle to a payload hash through it, so the bytes
/// that are verified are exactly the bytes that handle pins.
pub fn sha256_reader<R: Read + ?Sized>(reader: &mut R) -> io::Result<String> {
    let mut hasher = Sha256Digest::new();
    let mut buffer = vec![0_u8; CHUNK];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finish_hex())
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    // NIST test vectors for SHA-256.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const LONG: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";

    #[test]
    fn hashes_known_vectors() {
        let mut hasher = Sha256Digest::new();
        assert_eq!(hasher.clone().finish_hex(), EMPTY);

        hasher.update(b"abc");
        assert_eq!(hasher.finish_hex(), ABC);

        let mut hasher = Sha256Digest::new();
        hasher.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(hasher.finish_hex(), LONG);
    }

    #[test]
    fn hashes_files_in_chunks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("archive.bin");
        let mut body = vec![b'a'; CHUNK * 2 + 7];
        body.extend_from_slice(b"abc");
        std::fs::write(&path, &body).expect("write file");

        let mut expected = Sha256Digest::new();
        expected.update(&body);
        assert_eq!(sha256_file(&path).expect("digest"), expected.finish_hex());
    }

    #[test]
    fn empty_file_matches_the_empty_digest() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("empty.bin");
        std::fs::write(&path, b"").expect("write file");
        assert_eq!(sha256_file(&path).expect("digest"), EMPTY);
    }

    #[test]
    fn missing_file_is_an_error_not_an_empty_digest() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("uninstaller.exe");
        let error = sha256_file(&missing).expect_err("a missing file must not hash");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(
            sha256_file(&missing).is_err(),
            "the empty digest must never stand in for a missing uninstaller"
        );
        // A directory is readable by `File::open` on Windows; hashing must fail
        // rather than report the digest of nothing.
        assert!(sha256_file(dir.path()).is_err());
    }
}
