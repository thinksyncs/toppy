//! Transport-independent validation for a receiver with a persistent chain head.
use super::{compute_hash, hex_encode, AuditEntry, AuditError};
use ring::hmac;
use serde::{Deserialize, Serialize};

pub const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RECEIPT_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditReceipt {
    pub ok: bool,
    pub verified: bool,
    pub count: usize,
    pub last_seq: u64,
    pub last_hash: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Batch {
    One(AuditEntry),
    Many(Vec<AuditEntry>),
}

/// The caller authenticates the sender and persists entries, head and deduplication
/// state in one transaction before returning the receipt. Pass None only at genesis.
pub fn validate_delivery(
    bytes: &[u8],
    previous: Option<&AuditHead>,
    signing_key: Option<&[u8]>,
) -> Result<(Vec<AuditEntry>, AuditReceipt), AuditError> {
    if bytes.len() > MAX_BATCH_BYTES {
        return Err(AuditError::Invalid("oversized audit batch".into()));
    }
    let entries = match serde_json::from_slice(bytes)? {
        Batch::One(item) => vec![item],
        Batch::Many(items) => items,
    };
    let last = entries
        .last()
        .ok_or_else(|| AuditError::Invalid("empty delivery".into()))?;
    let mut seq = previous.map_or(0, |head| head.seq);
    let mut hash = previous.map(|head| head.hash.as_str());
    for item in &entries {
        if item.version != 1
            || seq.checked_add(1) != Some(item.seq)
            || item.prev_hash.as_deref() != hash
        {
            return Err(AuditError::Invalid(
                "unexpected audit version, sequence or predecessor".into(),
            ));
        }
        if compute_hash(item.version, item.seq, item.unix_ms, &item.event, hash)? != item.hash {
            return Err(AuditError::Invalid("invalid entry digest".into()));
        }
        match (signing_key, &item.signature) {
            (Some(key), Some(sig))
                if !key.is_empty()
                    && sig.len() == 64
                    && sig.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let raw: Vec<u8> = (0..64)
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&sig[i..i + 2], 16).unwrap())
                    .collect();
                let key = hmac::Key::new(hmac::HMAC_SHA256, key);
                if hex_encode(&raw) != *sig
                    || hmac::verify(&key, item.hash.as_bytes(), &raw).is_err()
                {
                    return Err(AuditError::Invalid("invalid entry signature".into()));
                }
            }
            (None, None) => (),
            _ => return Err(AuditError::Invalid("signature policy mismatch".into())),
        }
        seq = item.seq;
        hash = Some(&item.hash);
    }
    let receipt = AuditReceipt {
        ok: true,
        verified: true,
        count: entries.len(),
        last_seq: last.seq,
        last_hash: last.hash.clone(),
    };
    Ok((entries, receipt))
}

#[derive(Deserialize)]
struct Reply {
    ok: Option<bool>,
    verified: Option<bool>,
    count: Option<usize>,
    last_seq: Option<u64>,
    last_hash: Option<String>,
    message: Option<String>,
}

pub(super) fn check_receipt(
    body: &[u8],
    entries: &[AuditEntry],
    verify: bool,
) -> Result<String, AuditError> {
    let last = entries
        .last()
        .ok_or_else(|| AuditError::Ship("empty audit submission".into()))?;
    if body.len() > MAX_RECEIPT_BYTES as usize {
        return Err(AuditError::Ship("oversized receiver response".into()));
    }
    let reply: Reply = serde_json::from_slice(body)
        .map_err(|_| AuditError::Ship("expected a JSON acknowledgement".into()))?;
    let msg = reply
        .message
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect::<String>();
    if reply.ok == Some(false) || reply.verified == Some(false) {
        return Err(AuditError::Ship(format!(
            "receiver rejected audit submission: {msg}"
        )));
    }
    if (verify && reply.verified != Some(true)) || (!verify && reply.ok != Some(true)) {
        return Err(AuditError::Ship(
            "missing affirmative receiver decision".into(),
        ));
    }
    let summary = if reply.count.is_some() || reply.last_seq.is_some() || reply.last_hash.is_some()
    {
        if reply.count != Some(entries.len())
            || reply.last_seq != Some(last.seq)
            || reply.last_hash.as_ref() != Some(&last.hash)
        {
            return Err(AuditError::Ship(
                "receiver receipt does not match submitted batch".into(),
            ));
        }
        format!(
            "count={} last_seq={} last_hash={}",
            entries.len(),
            last.seq,
            last.hash
        )
    } else {
        String::new()
    };
    Ok(match (msg.is_empty(), summary.is_empty()) {
        (false, false) => format!("{msg} ({summary})"),
        (false, true) => msg,
        (true, false) => summary,
        (true, true) => "acknowledged".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{compute_signature, AuditEvent};
    use serde_json::json;
    fn item(seq: u64, prev_hash: Option<String>) -> AuditEntry {
        let event = AuditEvent {
            actor: "fixture".into(),
            action: "read".into(),
            target: "sample".into(),
            allowed: true,
            auth_subject: None,
            reason: None,
        };
        let hash = compute_hash(1, seq, 1, &event, prev_hash.as_deref()).unwrap();
        let signature = Some(compute_signature(&hash, b"fixture-key"));
        AuditEntry {
            version: 1,
            seq,
            unix_ms: 1,
            event,
            prev_hash,
            hash,
            signature,
        }
    }
    #[test]
    fn receiver_verifies_chain_and_consistent_signature_policy() {
        let first = item(1, None);
        let second = item(2, Some(first.hash.clone()));
        let head = AuditHead {
            seq: 1,
            hash: first.hash.clone(),
        };
        let key = Some(&b"fixture-key"[..]);
        let both = [first.clone(), second.clone()];
        let data = serde_json::to_vec(&both).unwrap();
        let (_, receipt) = validate_delivery(&data, None, key).unwrap();
        assert_eq!(receipt.count, 2);
        assert_eq!(receipt.last_hash, second.hash);
        assert!(
            check_receipt(&serde_json::to_vec(&receipt).unwrap(), &both, true)
                .unwrap()
                .contains("last_seq=2")
        );
        assert!(validate_delivery(&data, Some(&head), key).is_err());
        assert!(validate_delivery(&data, None, Some(b"wrong")).is_err());
        assert!(validate_delivery(&data, None, None).is_err());
        let single = serde_json::to_vec(&second).unwrap();
        assert!(validate_delivery(&single, Some(&head), key).is_ok());
        assert!(validate_delivery(&single, None, key).is_err());
        let mut changed = first.clone();
        changed.signature = None;
        assert!(validate_delivery(&serde_json::to_vec(&changed).unwrap(), None, key).is_err());
        changed.event.allowed = false;
        assert!(validate_delivery(&serde_json::to_vec(&changed).unwrap(), None, None).is_err());
        assert!(validate_delivery(b"[]", None, None).is_err());
        assert!(validate_delivery(&vec![0; MAX_BATCH_BYTES + 1], None, None).is_err());
    }

    #[test]
    fn explicit_decision_and_all_claimed_receipt_fields_must_match() {
        let batch = [item(1, None)];
        for body in [
            "",
            "yes",
            "{}",
            "null",
            r#"{"ok":true}"#,
            r#"{"ok":false,"verified":true}"#,
            r#"{"verified":true,"count":1}"#,
            r#"{"verified":true,"last_seq":1,"last_hash":"wrong","count":1}"#,
        ] {
            assert!(check_receipt(body.as_bytes(), &batch, true).is_err());
        }
        for body in [
            r#"{"ok":false}"#,
            r#"{"verified":false,"ok":true}"#,
            r#"{"ok":true,"count":2}"#,
        ] {
            assert!(check_receipt(body.as_bytes(), &batch, false).is_err());
        }
        let reply = json!({"verified":true,"message":"passed\n","last_seq":1,"count":1,"last_hash":batch[0].hash});
        assert!(
            check_receipt(&serde_json::to_vec(&reply).unwrap(), &batch, true)
                .unwrap()
                .starts_with("passed (count=1")
        );
        assert!(check_receipt(&vec![0; MAX_RECEIPT_BYTES as usize + 1], &batch, false).is_err());
    }
}
