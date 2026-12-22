#![forbid(unsafe_code)]

//! Verification and monotonic-sequence policy for Vanguard campus author
//! registry snapshots.
//!
//! This crate does not fetch snapshots, own server keys, or persist state.
//! Android Keystore-backed key custody and durable sequence/equivocation
//! storage remain platform responsibilities.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const SIGNATURE_DOMAIN: &str = "VANGUARD_AUTHOR_REGISTRY_V1\n";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_AUTHORS: usize = 100_000;
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorRegistryStatus {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuthorRegistryEntry {
    pub public_key: String,
    pub status: AuthorRegistryStatus,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuthorRegistrySnapshot {
    pub version: u8,
    pub campus_id: String,
    pub sequence: u64,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    pub authors: Vec<AuthorRegistryEntry>,
    pub signature: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("snapshot exceeds the 8 MiB limit")]
    SnapshotTooLarge,
    #[error("snapshot JSON is malformed or has duplicate/unknown fields")]
    InvalidJson,
    #[error("unsupported author registry version")]
    UnsupportedVersion,
    #[error("invalid campus identifier")]
    InvalidCampusId,
    #[error("snapshot belongs to a different campus")]
    WrongCampus,
    #[error("invalid sequence number")]
    InvalidSequence,
    #[error("invalid issue or expiry timestamp")]
    InvalidTimestamp,
    #[error("snapshot was issued too far in the future")]
    FutureIssued,
    #[error("snapshot has expired")]
    Expired,
    #[error("snapshot exceeds the configured maximum age")]
    Stale,
    #[error("too many author entries")]
    TooManyAuthors,
    #[error("author entries are not strictly sorted or contain duplicates")]
    UnsortedAuthors,
    #[error("invalid author public key")]
    InvalidAuthorKey,
    #[error("invalid registry signature encoding")]
    InvalidSignatureEncoding,
    #[error("invalid pinned server public key")]
    InvalidPinnedKey,
    #[error("registry server signature verification failed")]
    InvalidSignature,
    #[error("snapshot JSON is not in canonical Vanguard wire form")]
    NonCanonicalJson,
    #[error("invalid freshness configuration")]
    InvalidFreshnessConfiguration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthorRegistrySnapshot {
    snapshot: AuthorRegistrySnapshot,
    canonical_digest: [u8; 32],
}

impl VerifiedAuthorRegistrySnapshot {
    pub fn campus_id(&self) -> &str {
        &self.snapshot.campus_id
    }

    pub fn sequence(&self) -> u64 {
        self.snapshot.sequence
    }

    pub fn issued_at_epoch_ms(&self) -> u64 {
        self.snapshot.issued_at_epoch_ms
    }

    pub fn expires_at_epoch_ms(&self) -> u64 {
        self.snapshot.expires_at_epoch_ms
    }

    pub fn authors(&self) -> &[AuthorRegistryEntry] {
        &self.snapshot.authors
    }

    /// Unknown, suspended, and revoked authors are all untrusted.
    pub fn is_active(&self, public_key: &str) -> bool {
        self.snapshot
            .authors
            .binary_search_by(|entry| entry.public_key.as_str().cmp(public_key))
            .ok()
            .is_some_and(|index| {
                self.snapshot.authors[index].status == AuthorRegistryStatus::Active
            })
    }

    fn digest(&self) -> &[u8; 32] {
        &self.canonical_digest
    }
}

/// Validates exact canonical wire JSON, freshness, campus binding, pinned
/// Ed25519 key and server signature before returning trusted data.
///
/// The pinned key uses Vanguard's 44-byte Ed25519 X.509 SPKI representation,
/// encoded as 59-character canonical unpadded base64url.
pub fn verify_snapshot(
    snapshot_json: &str,
    pinned_server_public_key: &str,
    expected_campus_id: &str,
    now_epoch_ms: u64,
    max_snapshot_age_ms: u64,
    allowed_clock_skew_ms: u64,
) -> Result<VerifiedAuthorRegistrySnapshot, RegistryError> {
    if snapshot_json.len() > MAX_SNAPSHOT_BYTES {
        return Err(RegistryError::SnapshotTooLarge);
    }
    if !valid_campus_id(expected_campus_id) {
        return Err(RegistryError::InvalidCampusId);
    }
    if now_epoch_ms > MAX_SAFE_INTEGER
        || max_snapshot_age_ms == 0
        || max_snapshot_age_ms > MAX_SAFE_INTEGER
        || allowed_clock_skew_ms > MAX_SAFE_INTEGER
    {
        return Err(RegistryError::InvalidFreshnessConfiguration);
    }

    let snapshot: AuthorRegistrySnapshot =
        serde_json::from_str(snapshot_json).map_err(|_| RegistryError::InvalidJson)?;
    validate_snapshot_fields(
        &snapshot,
        expected_campus_id,
        now_epoch_ms,
        max_snapshot_age_ms,
        allowed_clock_skew_ms,
    )?;

    let canonical_unsigned = canonical_unsigned_snapshot(&snapshot)?;
    let canonical_wire = canonical_snapshot(&snapshot)?;
    if canonical_wire != snapshot_json {
        return Err(RegistryError::NonCanonicalJson);
    }

    let server_key = decode_ed25519_spki(pinned_server_public_key)
        .map_err(|_| RegistryError::InvalidPinnedKey)?;
    let server_verifying_key =
        VerifyingKey::from_bytes(&server_key).map_err(|_| RegistryError::InvalidPinnedKey)?;
    let signature_bytes = decode_canonical_base64url(&snapshot.signature, 86, 64)
        .map_err(|_| RegistryError::InvalidSignatureEncoding)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| RegistryError::InvalidSignatureEncoding)?;
    let message = format!("{SIGNATURE_DOMAIN}{canonical_unsigned}");
    server_verifying_key
        .verify_strict(message.as_bytes(), &signature)
        .map_err(|_| RegistryError::InvalidSignature)?;

    Ok(VerifiedAuthorRegistrySnapshot {
        snapshot,
        canonical_digest: Sha256::digest(canonical_wire.as_bytes()).into(),
    })
}

/// Produces the exact UTF-8 message that the registry server signs.
pub fn canonical_author_registry_message(
    snapshot: &AuthorRegistrySnapshot,
) -> Result<String, RegistryError> {
    Ok(format!(
        "{SIGNATURE_DOMAIN}{}",
        canonical_unsigned_snapshot(snapshot)?
    ))
}

fn validate_snapshot_fields(
    snapshot: &AuthorRegistrySnapshot,
    expected_campus_id: &str,
    now: u64,
    max_age: u64,
    allowed_skew: u64,
) -> Result<(), RegistryError> {
    if snapshot.version != 1 {
        return Err(RegistryError::UnsupportedVersion);
    }
    if !valid_campus_id(&snapshot.campus_id) {
        return Err(RegistryError::InvalidCampusId);
    }
    if snapshot.campus_id != expected_campus_id {
        return Err(RegistryError::WrongCampus);
    }
    if snapshot.sequence == 0 || snapshot.sequence > MAX_SAFE_INTEGER {
        return Err(RegistryError::InvalidSequence);
    }
    if snapshot.issued_at_epoch_ms > MAX_SAFE_INTEGER
        || snapshot.expires_at_epoch_ms > MAX_SAFE_INTEGER
        || snapshot.expires_at_epoch_ms <= snapshot.issued_at_epoch_ms
    {
        return Err(RegistryError::InvalidTimestamp);
    }
    if snapshot.issued_at_epoch_ms > now && snapshot.issued_at_epoch_ms - now > allowed_skew {
        return Err(RegistryError::FutureIssued);
    }
    if snapshot.expires_at_epoch_ms <= now {
        return Err(RegistryError::Expired);
    }
    if now.saturating_sub(snapshot.issued_at_epoch_ms) > max_age {
        return Err(RegistryError::Stale);
    }
    if snapshot.authors.len() > MAX_AUTHORS {
        return Err(RegistryError::TooManyAuthors);
    }

    let mut previous: Option<&str> = None;
    for entry in &snapshot.authors {
        if previous.is_some_and(|value| entry.public_key.as_str() <= value) {
            return Err(RegistryError::UnsortedAuthors);
        }
        let key =
            decode_ed25519_spki(&entry.public_key).map_err(|_| RegistryError::InvalidAuthorKey)?;
        VerifyingKey::from_bytes(&key).map_err(|_| RegistryError::InvalidAuthorKey)?;
        previous = Some(&entry.public_key);
    }

    decode_canonical_base64url(&snapshot.signature, 86, 64)
        .map_err(|_| RegistryError::InvalidSignatureEncoding)?;
    Ok(())
}

fn valid_campus_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(*byte, b'.' | b'_' | b'-')
        })
}

fn decode_canonical_base64url(
    value: &str,
    expected_chars: usize,
    expected_bytes: usize,
) -> Result<Vec<u8>, ()> {
    if value.len() != expected_chars
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(());
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|_| ())?;
    if decoded.len() != expected_bytes || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(());
    }
    Ok(decoded)
}

fn decode_ed25519_spki(value: &str) -> Result<[u8; 32], ()> {
    let encoded = decode_canonical_base64url(value, 59, 44)?;
    if encoded[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX {
        return Err(());
    }
    encoded[ED25519_SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| ())
}

fn canonical_unsigned_snapshot(snapshot: &AuthorRegistrySnapshot) -> Result<String, RegistryError> {
    let mut authors = String::from("[");
    for (index, entry) in snapshot.authors.iter().enumerate() {
        if index > 0 {
            authors.push(',');
        }
        let key =
            serde_json::to_string(&entry.public_key).map_err(|_| RegistryError::InvalidJson)?;
        let status = match entry.status {
            AuthorRegistryStatus::Active => "active",
            AuthorRegistryStatus::Suspended => "suspended",
            AuthorRegistryStatus::Revoked => "revoked",
        };
        authors.push_str(&format!("{{\"publicKey\":{key},\"status\":\"{status}\"}}"));
    }
    authors.push(']');
    Ok(format!(
        "{{\"authors\":{authors},\"campusId\":{},\"expiresAtEpochMs\":{},\"issuedAtEpochMs\":{},\"sequence\":{},\"version\":1}}",
        serde_json::to_string(&snapshot.campus_id).map_err(|_| RegistryError::InvalidJson)?,
        snapshot.expires_at_epoch_ms,
        snapshot.issued_at_epoch_ms,
        snapshot.sequence
    ))
}

fn canonical_snapshot(snapshot: &AuthorRegistrySnapshot) -> Result<String, RegistryError> {
    let unsigned = canonical_unsigned_snapshot(snapshot)?;
    let signature =
        serde_json::to_string(&snapshot.signature).map_err(|_| RegistryError::InvalidJson)?;
    Ok(unsigned.replacen(
        ",\"version\":1}",
        &format!(",\"signature\":{signature},\"version\":1}}"),
        1,
    ))
}

/// In-memory monotonic/equivocation state machine. The host must persist the
/// accepted sequence/digest and conflict marker transactionally. This type is
/// not itself durable or rollback-resistant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistrySequenceState {
    accepted_sequence: Option<u64>,
    accepted_digest: Option<[u8; 32]>,
    conflict_sequence: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrySequenceDecision {
    Installed,
    Unchanged,
    Stale,
    Equivocation,
    ConflictResolved,
}

impl RegistrySequenceState {
    pub fn observe(
        &mut self,
        snapshot: &VerifiedAuthorRegistrySnapshot,
    ) -> RegistrySequenceDecision {
        let sequence = snapshot.sequence();
        if let Some(conflict) = self.conflict_sequence {
            if sequence <= conflict {
                return if sequence == conflict {
                    RegistrySequenceDecision::Equivocation
                } else {
                    RegistrySequenceDecision::Stale
                };
            }
            self.accepted_sequence = Some(sequence);
            self.accepted_digest = Some(*snapshot.digest());
            self.conflict_sequence = None;
            return RegistrySequenceDecision::ConflictResolved;
        }

        match self.accepted_sequence {
            None => {
                self.accepted_sequence = Some(sequence);
                self.accepted_digest = Some(*snapshot.digest());
                RegistrySequenceDecision::Installed
            }
            Some(current) if sequence < current => RegistrySequenceDecision::Stale,
            Some(current) if sequence == current => {
                if self.accepted_digest == Some(*snapshot.digest()) {
                    RegistrySequenceDecision::Unchanged
                } else {
                    self.conflict_sequence = Some(sequence);
                    RegistrySequenceDecision::Equivocation
                }
            }
            Some(_) => {
                self.accepted_sequence = Some(sequence);
                self.accepted_digest = Some(*snapshot.digest());
                RegistrySequenceDecision::Installed
            }
        }
    }

    pub fn is_conflicted(&self) -> bool {
        self.conflict_sequence.is_some()
    }

    pub fn accepted_sequence(&self) -> Option<u64> {
        self.accepted_sequence
    }

    pub fn conflict_sequence(&self) -> Option<u64> {
        self.conflict_sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const FIXTURE: &str = include_str!("../../../protocol/test-vectors/author-registry-v1.json");
    const SERVER_KEY: &str = "MCowBQYDK2VwAyEAIVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI";
    const CAMPUS: &str = "vanguard-test-campus";
    const NOW: u64 = 1_800_000_000_000;


    fn verified_variant(
        sequence: u64,
        status: AuthorRegistryStatus,
    ) -> VerifiedAuthorRegistrySnapshot {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let mut snapshot: AuthorRegistrySnapshot =
            serde_json::from_value(fixture["snapshot"].clone()).unwrap();
        snapshot.sequence = sequence;
        snapshot.authors[0].status = status;

        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let message = canonical_author_registry_message(&snapshot).unwrap();
        snapshot.signature =
            URL_SAFE_NO_PAD.encode(signing_key.sign(message.as_bytes()).to_bytes());
        let wire = canonical_snapshot(&snapshot).unwrap();
        verify_snapshot(&wire, SERVER_KEY, CAMPUS, NOW, 120_000, 300_000).unwrap()
    }

    fn verified_fixture() -> VerifiedAuthorRegistrySnapshot {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        verify_snapshot(
            fixture["snapshotCanonicalJson"].as_str().unwrap(),
            SERVER_KEY,
            CAMPUS,
            NOW,
            120_000,
            300_000,
        )
        .unwrap()
    }

    #[test]
    fn verifies_the_shared_registry_interoperability_vector() {
        let verified = verified_fixture();
        assert_eq!(verified.sequence(), 7);
        assert!(verified.is_active("MCowBQYDK2VwAyEA0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"));
        assert!(!verified.is_active("MCowBQYDK2VwAyEAoJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA"));
        assert!(!verified.is_active("MCowBQYDK2VwAyEAinvalid"));
    }

    #[test]
    fn rejects_tampering_and_wrong_pinned_server_key() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let wire = fixture["snapshotCanonicalJson"].as_str().unwrap();
        let tampered = wire.replace("\"active\"", "\"revoked\"");
        assert_eq!(
            verify_snapshot(&tampered, SERVER_KEY, CAMPUS, NOW, 120_000, 300_000),
            Err(RegistryError::InvalidSignature)
        );
        assert_eq!(
            verify_snapshot(wire, "A".repeat(59).as_str(), CAMPUS, NOW, 120_000, 300_000),
            Err(RegistryError::InvalidPinnedKey)
        );
    }

    #[test]
    fn rejects_noncanonical_wire_form_and_unknown_fields() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let wire = fixture["snapshotCanonicalJson"].as_str().unwrap();
        assert_eq!(
            verify_snapshot(
                &format!(" {wire}"),
                SERVER_KEY,
                CAMPUS,
                NOW,
                120_000,
                300_000
            ),
            Err(RegistryError::NonCanonicalJson)
        );
        let unknown = wire.replacen("{\"authors\":", "{\"extra\":0,\"authors\":", 1);
        assert_eq!(
            verify_snapshot(&unknown, SERVER_KEY, CAMPUS, NOW, 120_000, 300_000),
            Err(RegistryError::InvalidJson)
        );
    }

    #[test]
    fn rejects_expired_stale_future_and_wrong_campus_snapshots() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let wire = fixture["snapshotCanonicalJson"].as_str().unwrap();
        assert_eq!(
            verify_snapshot(
                wire,
                SERVER_KEY,
                CAMPUS,
                1_800_000_060_000,
                120_000,
                300_000
            ),
            Err(RegistryError::Expired)
        );
        assert_eq!(
            verify_snapshot(wire, SERVER_KEY, CAMPUS, 1_800_000_000_000, 10, 300_000),
            Err(RegistryError::Stale)
        );
        assert_eq!(
            verify_snapshot(
                wire,
                SERVER_KEY,
                CAMPUS,
                1_799_999_000_000,
                120_000,
                300_000
            ),
            Err(RegistryError::FutureIssued)
        );
        assert_eq!(
            verify_snapshot(wire, SERVER_KEY, "another-campus", NOW, 120_000, 300_000),
            Err(RegistryError::WrongCampus)
        );
    }

    #[test]
    fn sequence_state_rejects_rollback_and_accepts_identical_snapshot() {
        let verified = verified_fixture();
        let mut state = RegistrySequenceState::default();
        assert_eq!(
            state.observe(&verified),
            RegistrySequenceDecision::Installed
        );
        assert_eq!(
            state.observe(&verified),
            RegistrySequenceDecision::Unchanged
        );
        assert_eq!(state.accepted_sequence(), Some(7));
        assert!(!state.is_conflicted());
    }

    #[test]
    fn sequence_state_blocks_equivocation_until_a_strictly_newer_snapshot() {
        let first = verified_fixture();
        let rollback = verified_variant(6, AuthorRegistryStatus::Active);
        let conflict = verified_variant(7, AuthorRegistryStatus::Revoked);
        let newer = verified_variant(8, AuthorRegistryStatus::Active);
        let mut state = RegistrySequenceState::default();

        assert_eq!(state.observe(&first), RegistrySequenceDecision::Installed);
        assert_eq!(state.observe(&rollback), RegistrySequenceDecision::Stale);
        assert_eq!(
            state.observe(&conflict),
            RegistrySequenceDecision::Equivocation
        );
        assert!(state.is_conflicted());
        assert_eq!(state.conflict_sequence(), Some(7));
        assert_eq!(
            state.observe(&first),
            RegistrySequenceDecision::Equivocation
        );
        assert_eq!(
            state.observe(&newer),
            RegistrySequenceDecision::ConflictResolved
        );
        assert!(!state.is_conflicted());
        assert_eq!(state.accepted_sequence(), Some(8));
    }

    #[test]
    fn rejects_invalid_freshness_configuration() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let wire = fixture["snapshotCanonicalJson"].as_str().unwrap();
        assert_eq!(
            verify_snapshot(wire, SERVER_KEY, CAMPUS, NOW, 0, 300_000),
            Err(RegistryError::InvalidFreshnessConfiguration)
        );
    }
}
