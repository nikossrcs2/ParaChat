use parachat_proto::{AccountId, Key32};

/// Short authentication string: 64 bits rendered as four hex groups.
///
/// It binds both accounts and both master public keys. A one-sided key
/// substitution changes the code, so an in-person comparison detects it.
pub fn sas_code(a: &AccountId, a_master: &Key32, b: &AccountId, b_master: &Key32) -> String {
    let (first, first_key, second, second_key) = if a <= b {
        (a, a_master, b, b_master)
    } else {
        (b, b_master, a, a_master)
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ParaChat-SAS-v1");
    hasher.update(first.as_bytes());
    hasher.update(first_key.as_bytes());
    hasher.update(second.as_bytes());
    hasher.update(second_key.as_bytes());
    let digest = hasher.finalize();
    let bytes = &digest.as_bytes()[..8];
    let hex = hex::encode(bytes).to_uppercase();

    format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sas_is_symmetric() {
        let a = AccountId::random();
        let b = AccountId::random();
        let ka = Key32::random();
        let kb = Key32::random();
        assert_eq!(sas_code(&a, &ka, &b, &kb), sas_code(&b, &kb, &a, &ka));
        assert_eq!(sas_code(&a, &ka, &b, &kb).len(), 19);
    }

    #[test]
    fn sas_changes_with_key() {
        let a = AccountId::random();
        let b = AccountId::random();
        let ka = Key32::random();
        assert_ne!(
            sas_code(&a, &ka, &b, &Key32::random()),
            sas_code(&a, &ka, &b, &Key32::random())
        );
    }
}
