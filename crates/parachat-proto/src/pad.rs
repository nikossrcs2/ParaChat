use crate::{ProtoError, Result};

/// Size buckets blunt length fingerprinting while keeping overhead bounded.
pub fn bucket_len(len: usize) -> usize {
    const SMALL: [usize; 8] = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
    let needed = len.saturating_add(1); // room for the 0x80 marker
    for bucket in SMALL {
        if needed <= bucket {
            return bucket;
        }
    }
    let chunk = 64 * 1024;
    // Round up to a 64 KiB multiple. Cap at 2 GiB + 1 MiB to stay inside the
    // premium upload bound even after padding.
    let max = 2 * 1024 * 1024 * 1024 + 1024 * 1024;
    let target = needed.div_ceil(chunk).saturating_mul(chunk);
    target.min(max.max(needed))
}

/// ISO/IEC 7816-4 padding: 0x80 followed by zeroes.
pub fn pad(data: &[u8], target: usize) -> Result<Vec<u8>> {
    if target < data.len().saturating_add(1) {
        return Err(ProtoError::TooLarge);
    }
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(target, 0);
    Ok(out)
}

/// Strip and validate padding after AEAD authentication has succeeded.
pub fn unpad(data: &[u8]) -> Result<&[u8]> {
    if data.is_empty() {
        return Err(ProtoError::Invalid("empty padded body".into()));
    }
    let mut end = data.len();
    while end > 0 && data[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 || data[end - 1] != 0x80 {
        return Err(ProtoError::Invalid("invalid padding".into()));
    }
    Ok(&data[..end - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_roundtrip() {
        for len in [0usize, 1, 100, 255, 256, 1000, 70_000] {
            let input = vec![0xABu8; len];
            let target = bucket_len(len);
            let padded = pad(&input, target).unwrap();
            assert_eq!(padded.len(), target);
            assert_eq!(unpad(&padded).unwrap(), input.as_slice());
        }
    }

    #[test]
    fn rejects_bad_padding() {
        assert!(unpad(&[1, 2, 3]).is_err());
        assert!(unpad(&[0, 0, 0]).is_err());
    }
}
