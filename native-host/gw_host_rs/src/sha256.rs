//! SHA-256 via the same RustCrypto implementation used by gw_core.

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn test_standard_vectors_and_cookie_hash() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 与 Python hashlib.sha256(b"secret-password").hexdigest() 对齐
        assert_eq!(
            sha256_hex(b"secret-password"),
            "d5adca02c9a46dae33101e9727798d0dd091e155cdfb83a851f9706a7d00eb7d"
        );
    }
}
