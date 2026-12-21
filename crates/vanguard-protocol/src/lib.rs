//! Vanguard protocol v1 event encoding, identifiers, and Ed25519 operations.
//!
//! The signed wire format is compatible with the existing TypeScript and Kotlin
//! implementations. Payload JSON is canonicalized using ECMAScript-compatible
//! ordering and number formatting before it enters the signed message.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_ENVELOPE_BYTES: usize = 24 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("invalid event field")]
    InvalidField,
    #[error("invalid payload JSON")]
    InvalidPayload,
    #[error("payload exceeds the protocol limit")]
    PayloadTooLarge,
    #[error("event envelope exceeds the protocol limit")]
    EnvelopeTooLarge,
    #[error("invalid event identifier")]
    InvalidEventId,
    #[error("event has expired")]
    ExpiredEvent,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature encoding or signature")]
    InvalidSignature,
    #[error("JSON serialization failed")]
    Serialization,
}

/// Immutable author-signed event. Mutable relay metadata must remain outside it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventEnvelope {
    pub version: u8,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub author_public_key: String,
    pub created_at_epoch_ms: u64,
    pub expires_at_epoch_ms: Option<u64>,
    pub payload_canonical_json: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedEvent<'a> {
    pub version: u8,
    pub event_type: &'a str,
    pub author_public_key: &'a str,
    pub created_at_epoch_ms: u64,
    pub expires_at_epoch_ms: Option<u64>,
    /// Exact canonical JSON object bytes represented as UTF-8 text.
    pub payload_canonical_json: &'a str,
}

/// Encodes the exact protocol-v1 signed message. Field order is wire-format state.
pub fn canonical_unsigned_event(event: &UnsignedEvent<'_>) -> Result<String, ProtocolError> {
    validate_unsigned(event)?;
    let event_type =
        serde_json::to_string(event.event_type).map_err(|_| ProtocolError::Serialization)?;
    let author =
        serde_json::to_string(event.author_public_key).map_err(|_| ProtocolError::Serialization)?;
    let expiry = event
        .expires_at_epoch_ms
        .map_or_else(|| "null".to_owned(), |value| value.to_string());

    let mut output = String::with_capacity(
        128 + event_type.len() + author.len() + event.payload_canonical_json.len(),
    );
    use std::fmt::Write as _;
    write!(
        &mut output,
        "{{\"version\":{},\"type\":{},\"authorPublicKey\":{},\"createdAtEpochMs\":{},\"expiresAtEpochMs\":{},\"payload\":{}}}",
        event.version,
        event_type,
        author,
        event.created_at_epoch_ms,
        expiry,
        event.payload_canonical_json,
    )
    .map_err(|_| ProtocolError::Serialization)?;
    Ok(output)
}

/// Signs an event with a caller-owned Ed25519 key.
///
/// Key custody is deliberately outside this crate. On Android, the caller must
/// obtain signing capability through the platform identity adapter rather than
/// exporting a long-lived private key into application code.
pub fn sign_event(
    signing_key: &SigningKey,
    event_type: &str,
    created_at_epoch_ms: u64,
    expires_at_epoch_ms: Option<u64>,
    payload_canonical_json: &str,
) -> Result<EventEnvelope, ProtocolError> {
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    let author_public_key = URL_SAFE_NO_PAD.encode(spki);
    let unsigned = UnsignedEvent {
        version: PROTOCOL_VERSION,
        event_type,
        author_public_key: &author_public_key,
        created_at_epoch_ms,
        expires_at_epoch_ms,
        payload_canonical_json,
    };
    let message = canonical_unsigned_event(&unsigned)?;
    let signature = signing_key.sign(message.as_bytes());
    let envelope = EventEnvelope {
        version: PROTOCOL_VERSION,
        id: event_id(message.as_bytes()),
        event_type: event_type.to_owned(),
        author_public_key,
        created_at_epoch_ms,
        expires_at_epoch_ms,
        payload_canonical_json: payload_canonical_json.to_owned(),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    validate_envelope_shape(&envelope)?;
    Ok(envelope)
}

fn validate_unsigned(event: &UnsignedEvent<'_>) -> Result<(), ProtocolError> {
    let bytes = event.event_type.as_bytes();
    if event.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_lowercase()
        || !bytes.iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(*byte, b'_' | b'.' | b'-')
        })
        || event.author_public_key.is_empty()
        || event.created_at_epoch_ms > MAX_SAFE_INTEGER
        || event
            .expires_at_epoch_ms
            .is_some_and(|expiry| expiry <= event.created_at_epoch_ms || expiry > MAX_SAFE_INTEGER)
    {
        return Err(ProtocolError::InvalidField);
    }
    validate_payload(event.payload_canonical_json)
}

/// Canonicalizes a JSON object using the same data-model rules as Vanguard's
/// TypeScript canonicalizeJson(): UTF-16 key ordering and ECMAScript Number
/// serialization. The root must be an object and nesting is capped at 64.
pub fn canonicalize_payload_json(payload: &str) -> Result<String, ProtocolError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let value: Value = serde_json::from_str(payload).map_err(|_| ProtocolError::InvalidPayload)?;
    if !value.is_object() {
        return Err(ProtocolError::InvalidPayload);
    }
    canonicalize_json_value(&value, 0)
}

fn canonicalize_json_value(value: &Value, depth: usize) -> Result<String, ProtocolError> {
    if depth > 64 {
        return Err(ProtocolError::InvalidPayload);
    }

    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(value) => Ok(if *value { "true" } else { "false" }.to_owned()),
        Value::Number(value) => {
            let number = value.as_f64().ok_or(ProtocolError::InvalidPayload)?;
            if !number.is_finite() {
                return Err(ProtocolError::InvalidPayload);
            }
            if number == 0.0 {
                return Ok("0".to_owned());
            }
            let mut buffer = ryu_js::Buffer::new();
            Ok(buffer.format(number).to_owned())
        }
        Value::String(value) => {
            serde_json::to_string(value).map_err(|_| ProtocolError::Serialization)
        }
        Value::Array(values) => {
            let mut output = String::from("[");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&canonicalize_json_value(value, depth + 1)?);
            }
            output.push(']');
            Ok(output)
        }
        Value::Object(values) => {
            let mut entries: Vec<_> = values.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));

            let mut output = String::from("{");
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).map_err(|_| ProtocolError::Serialization)?,
                );
                output.push(':');
                output.push_str(&canonicalize_json_value(value, depth + 1)?);
            }
            output.push('}');
            Ok(output)
        }
    }
}

fn validate_payload(payload: &str) -> Result<(), ProtocolError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let canonical = canonicalize_payload_json(payload)?;
    if canonical != payload {
        return Err(ProtocolError::InvalidPayload);
    }
    Ok(())
}

/// SHA-256 identifier, encoded as canonical unpadded base64url.
pub fn event_id(canonical_message: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_message))
}

/// Validates the transport envelope before any cryptographic work.
pub fn validate_envelope_shape(event: &EventEnvelope) -> Result<(), ProtocolError> {
    if event.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if !is_canonical_base64url(&event.id, 32) {
        return Err(ProtocolError::InvalidEventId);
    }
    if !is_canonical_base64url(&event.author_public_key, 44) {
        return Err(ProtocolError::InvalidPublicKey);
    }
    if !is_canonical_base64url(&event.signature, 64) {
        return Err(ProtocolError::InvalidSignature);
    }
    let unsigned = UnsignedEvent {
        version: event.version,
        event_type: &event.event_type,
        author_public_key: &event.author_public_key,
        created_at_epoch_ms: event.created_at_epoch_ms,
        expires_at_epoch_ms: event.expires_at_epoch_ms,
        payload_canonical_json: &event.payload_canonical_json,
    };
    let message = canonical_unsigned_event(&unsigned)?;
    if serde_json::to_vec(event)
        .map_err(|_| ProtocolError::Serialization)?
        .len()
        > MAX_ENVELOPE_BYTES
        || message.len() > MAX_ENVELOPE_BYTES
    {
        return Err(ProtocolError::EnvelopeTooLarge);
    }
    Ok(())
}

fn is_canonical_base64url(value: &str, expected_bytes: usize) -> bool {
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .filter(|decoded| decoded.len() == expected_bytes)
        .is_some_and(|decoded| URL_SAFE_NO_PAD.encode(decoded) == value)
}

/// Verifies the event ID and Ed25519 signature. Public keys use the existing
/// 44-byte X.509 SubjectPublicKeyInfo Ed25519 encoding (base64url, no padding).
pub fn verify_event(event: &EventEnvelope, now_epoch_ms: Option<u64>) -> Result<(), ProtocolError> {
    validate_envelope_shape(event)?;
    let unsigned = UnsignedEvent {
        version: event.version,
        event_type: &event.event_type,
        author_public_key: &event.author_public_key,
        created_at_epoch_ms: event.created_at_epoch_ms,
        expires_at_epoch_ms: event.expires_at_epoch_ms,
        payload_canonical_json: &event.payload_canonical_json,
    };
    let message = canonical_unsigned_event(&unsigned)?;
    if event_id(message.as_bytes()) != event.id {
        return Err(ProtocolError::InvalidEventId);
    }
    if event
        .expires_at_epoch_ms
        .is_some_and(|expiry| now_epoch_ms.is_some_and(|now| now >= expiry))
    {
        return Err(ProtocolError::ExpiredEvent);
    }

    let encoded_key = URL_SAFE_NO_PAD
        .decode(&event.author_public_key)
        .map_err(|_| ProtocolError::InvalidPublicKey)?;
    if encoded_key[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX {
        return Err(ProtocolError::InvalidPublicKey);
    }
    let key_bytes: [u8; 32] = encoded_key[ED25519_SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| ProtocolError::InvalidPublicKey)?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_bytes).map_err(|_| ProtocolError::InvalidPublicKey)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&event.signature)
        .map_err(|_| ProtocolError::InvalidSignature)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ProtocolError::InvalidSignature)?;
    verifying_key
        .verify_strict(message.as_bytes(), &signature)
        .map_err(|_| ProtocolError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn fixture() -> EventEnvelope {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        sign_event(
            &signing_key,
            "message.created",
            1_800_000_000_000,
            Some(1_800_000_060_000),
            r#"{"body":"hello"}"#,
        )
        .unwrap()
    }

    #[test]
    fn matches_the_shared_v1_cross_language_vector() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/test-vectors/v1-basic-message.json"
        ))
        .unwrap();
        let event_type = fixture["type"].as_str().unwrap();
        let author = fixture["authorPublicKey"].as_str().unwrap();
        let payload = fixture["payloadCanonicalJson"].as_str().unwrap();
        let unsigned = UnsignedEvent {
            version: fixture["version"].as_u64().unwrap() as u8,
            event_type,
            author_public_key: author,
            created_at_epoch_ms: fixture["createdAtEpochMs"].as_u64().unwrap(),
            expires_at_epoch_ms: None,
            payload_canonical_json: payload,
        };
        let canonical = canonical_unsigned_event(&unsigned).unwrap();
        assert_eq!(
            canonical,
            fixture["unsignedCanonicalJson"].as_str().unwrap()
        );
        assert_eq!(
            event_id(canonical.as_bytes()),
            fixture["eventId"].as_str().unwrap()
        );
    }

    #[test]
    fn canonical_message_matches_existing_protocol_v1_field_order() {
        let event = fixture();
        let encoded = canonical_unsigned_event(&UnsignedEvent {
            version: event.version,
            event_type: &event.event_type,
            author_public_key: &event.author_public_key,
            created_at_epoch_ms: event.created_at_epoch_ms,
            expires_at_epoch_ms: event.expires_at_epoch_ms,
            payload_canonical_json: &event.payload_canonical_json,
        })
        .unwrap();
        assert!(encoded.starts_with(r#"{"version":1,"type":"message.created","authorPublicKey":"#));
        assert!(encoded.ends_with(r#","payload":{"body":"hello"}}"#));
    }

    #[test]
    fn valid_event_verifies() {
        let event = fixture();
        assert_eq!(verify_event(&event, Some(1_800_000_000_000)), Ok(()));
    }

    #[test]
    fn envelope_uses_existing_camel_case_wire_fields() {
        let event = fixture();
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains(r#""authorPublicKey":"#));
        assert!(json.contains(r#""createdAtEpochMs":"#));
        assert!(!json.contains("author_public_key"));
    }

    #[test]
    fn tampered_payload_fails_event_id_check() {
        let mut event = fixture();
        event.payload_canonical_json = r#"{"body":"changed"}"#.to_owned();
        assert_eq!(
            verify_event(&event, None),
            Err(ProtocolError::InvalidEventId)
        );
    }

    #[test]
    fn expired_event_is_rejected() {
        let event = fixture();
        assert_eq!(
            verify_event(&event, Some(1_800_000_060_000)),
            Err(ProtocolError::ExpiredEvent)
        );
    }

    #[test]
    fn canonicalizes_object_keys_using_javascript_utf16_order() {
        let input = "{\"\\uE000\":1,\"\\uD800\\uDC00\":2}";
        assert_eq!(
            canonicalize_payload_json(input).unwrap(),
            "{\"𐀀\":2,\"\":1}"
        );
    }

    #[test]
    fn canonicalizes_numbers_like_json_stringify() {
        let input = r#"{"a":1.0,"b":-0,"c":1e-6,"d":1e-7,"e":1e21}"#;
        assert_eq!(
            canonicalize_payload_json(input).unwrap(),
            r#"{"a":1,"b":0,"c":0.000001,"d":1e-7,"e":1e+21}"#
        );
    }

    #[test]
    fn canonicalizes_nested_values_and_json_string_escapes() {
        let input = r#"{"z":[true,null,"line\nquote\""],"a":{"n":2}}"#;
        assert_eq!(
            canonicalize_payload_json(input).unwrap(),
            r#"{"a":{"n":2},"z":[true,null,"line\nquote\""]}"#
        );
    }

    #[test]
    fn rejects_noncanonical_payload_whitespace_and_key_order() {
        assert_eq!(
            validate_payload(r#"{ "b":2,"a":1 }"#),
            Err(ProtocolError::InvalidPayload)
        );
    }

    #[test]
    fn rejects_payload_nesting_over_64_levels() {
        let input = format!(
            "{{\"x\":{}}}",
            format!("{}0{}", "[".repeat(65), "]".repeat(65))
        );
        assert_eq!(
            canonicalize_payload_json(&input),
            Err(ProtocolError::InvalidPayload)
        );
    }

    #[test]
    fn rejects_non_object_payload() {
        assert_eq!(
            validate_payload(r#"[1,2,3]"#),
            Err(ProtocolError::InvalidPayload)
        );
    }

    #[test]
    fn rejects_oversized_payload_before_parsing() {
        let payload = format!(r#"{{"data":"{}"}}"#, "x".repeat(MAX_PAYLOAD_BYTES));
        assert_eq!(
            validate_payload(&payload),
            Err(ProtocolError::PayloadTooLarge)
        );
    }

    #[test]
    fn rejects_noncanonical_base64url() {
        let mut event = fixture();
        event.signature.push('=');
        assert_eq!(
            validate_envelope_shape(&event),
            Err(ProtocolError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut event = fixture();
        event.version = 2;
        assert_eq!(
            validate_envelope_shape(&event),
            Err(ProtocolError::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_expiry_not_after_creation() {
        let mut event = fixture();
        event.expires_at_epoch_ms = Some(event.created_at_epoch_ms);
        assert_eq!(
            validate_envelope_shape(&event),
            Err(ProtocolError::InvalidField)
        );
    }
}
