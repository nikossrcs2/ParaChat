use crate::ids::Hex16;
use crate::{ct_eq, now_unix};
use serde::{Deserialize, Serialize};

/// Proof-of-work challenge. The server keeps only a secret and a timestamp;
/// no challenge table is required.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowChallenge {
    pub challenge: Hex16,
    pub expires: u64,
    pub difficulty: u8,
    pub mac: Hex16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowSolution {
    pub challenge: Hex16,
    pub expires: u64,
    pub nonce: u64,
    pub mac: Hex16,
}

fn mac_bytes(
    secret: &[u8; 32],
    purpose: &str,
    challenge: &Hex16,
    expires: u64,
    difficulty: u8,
) -> [u8; 16] {
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(b"ParaChat-pow-v1");
    input.extend_from_slice(purpose.as_bytes());
    input.extend_from_slice(challenge.as_bytes());
    input.extend_from_slice(&expires.to_le_bytes());
    input.push(difficulty);
    let digest = blake3::keyed_hash(secret, &input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

pub fn make_challenge(
    secret: &[u8; 32],
    purpose: &str,
    ttl_secs: u64,
    difficulty: u8,
) -> PowChallenge {
    let challenge = Hex16::random();
    let expires = now_unix().saturating_add(ttl_secs);
    let mac = Hex16(mac_bytes(secret, purpose, &challenge, expires, difficulty));
    PowChallenge {
        challenge,
        expires,
        difficulty,
        mac,
    }
}

pub fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut bits = 0u32;
    for byte in bytes {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

pub fn satisfies(challenge: &[u8; 16], nonce: u64, difficulty: u8) -> bool {
    let mut input = [0u8; 24];
    input[..16].copy_from_slice(challenge);
    input[16..].copy_from_slice(&nonce.to_le_bytes());
    let digest = blake3::hash(&input);
    leading_zero_bits(digest.as_bytes()) >= difficulty as u32
}

pub fn solve(challenge: &[u8; 16], difficulty: u8) -> u64 {
    let mut nonce = 0u64;
    loop {
        if satisfies(challenge, nonce, difficulty) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Verify a solution. Challenges are stateless: the MAC authenticates the
/// challenge, expiry and difficulty, so a client cannot lower the difficulty.
pub fn verify_solution(
    secret: &[u8; 32],
    purpose: &str,
    solution: &PowSolution,
    expected_difficulty: u8,
    now: u64,
) -> bool {
    if solution.expires < now {
        return false;
    }
    // Reject absurd lifetimes so a leaked MAC cannot be replayed forever.
    if solution.expires > now.saturating_add(600) {
        return false;
    }
    let expected = mac_bytes(
        secret,
        purpose,
        &solution.challenge,
        solution.expires,
        expected_difficulty,
    );
    if !ct_eq(&expected, solution.mac.as_bytes()) {
        return false;
    }
    satisfies(
        solution.challenge.as_bytes(),
        solution.nonce,
        expected_difficulty,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_roundtrip() {
        let secret = [7u8; 32];
        let challenge = make_challenge(&secret, "deposit", 120, 8);
        let nonce = solve(challenge.challenge.as_bytes(), challenge.difficulty);
        let solution = PowSolution {
            challenge: challenge.challenge,
            expires: challenge.expires,
            nonce,
            mac: challenge.mac,
        };
        assert!(verify_solution(
            &secret,
            "deposit",
            &solution,
            8,
            now_unix()
        ));
        assert!(!verify_solution(
            &secret,
            "register",
            &solution,
            8,
            now_unix()
        ));
    }
}
