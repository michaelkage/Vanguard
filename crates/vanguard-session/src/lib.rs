#![forbid(unsafe_code)]

//! Vanguard authenticated peer-session protocol v2.
//!
//! Ed25519 authenticates the transcript; fresh X25519 ephemeral secrets derive
//! directional AES-256-GCM keys. Identity signing is injected so Android can
//! retain private-key custody in its Keystore-backed native identity module.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Instant;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const VERSION: u32 = 2;
pub const MAX_PACKET_BYTES: usize = 24 * 1024;
pub const MAX_PLAINTEXT_BYTES: usize = MAX_PACKET_BYTES - 9 - 16;
pub const MAX_HANDSHAKE_AGE_MILLIS: u64 = 120_000;
pub const MAX_FUTURE_SKEW_MILLIS: u64 = 30_000;
pub const REPLAY_RETENTION_MARGIN_MILLIS: u64 = 1_000;
pub const MIN_REPLAY_RETENTION_MILLIS: u64 =
    MAX_HANDSHAKE_AGE_MILLIS + MAX_FUTURE_SKEW_MILLIS + REPLAY_RETENTION_MARGIN_MILLIS;

const SESSION_ID_BYTES: usize = 16;
const NONCE_BYTES: usize = 32;
const HELLO_FRAME_BYTES: usize = 217;
const RESPONSE_FRAME_BYTES: usize = 241;
const ED25519_SPKI_BYTES: usize = 44;
const X25519_SPKI_BYTES: usize = 44;
const SIGNATURE_BYTES: usize = 64;
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];
const HANDSHAKE_MAGIC: [u8; 4] = *b"VGH2";
const HELLO_DOMAIN: &[u8] = b"VANGUARD_PEER_HELLO_V2";
const RESPONSE_DOMAIN: &[u8] = b"VANGUARD_PEER_RESPONSE_V2";
const KEY_DERIVATION_DOMAIN: &[u8] = b"VANGUARD_PEER_TRAFFIC_KEYS_V2";
const KEY_CONFIRMATION_DOMAIN: &[u8] = b"VANGUARD_PEER_KEY_CONFIRMATION_V1";
const PACKET_DOMAIN: &[u8] = b"VANGUARD_PEER_PACKET_V2";
const HKDF_OUTPUT_BYTES: usize = 104;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("invalid handshake frame")]
    InvalidFrame,
    #[error("invalid handshake input or key encoding")]
    InvalidInput,
    #[error("unsupported peer-session version")]
    UnsupportedVersion,
    #[error("peer identity signature is invalid")]
    InvalidSignature,
    #[error("peer identity is not trusted")]
    UntrustedPeer,
    #[error("replay guard retention is insufficient")]
    InsufficientReplayRetention,
    #[error("handshake was replayed or replay storage is full")]
    Replay,
    #[error("handshake clock moved backwards")]
    ClockRollback,
    #[error("peer-session hello has expired")]
    Expired,
    #[error("peer-session hello is too far in the future")]
    Future,
    #[error("invalid freshness configuration")]
    InvalidFreshnessConfiguration,
    #[error("identity signing operation failed")]
    IdentitySigningFailed,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("invalid state transition")]
    InvalidState,
    #[error("peer session is not key-confirmed")]
    NotConfirmed,
    #[error("peer session is closed")]
    Closed,
    #[error("peer-session packet exceeds the protocol limit")]
    PacketTooLarge,
    #[error("peer-session packet is malformed")]
    InvalidPacket,
    #[error("peer-session packet is replayed or out of order")]
    OutOfOrder,
    #[error("peer-session packet authentication failed")]
    AuthenticationFailed,
    #[error("peer-session sequence is exhausted")]
    SequenceExhausted,
    #[error("invalid HKDF output length")]
    InvalidHkdfLength,
}

pub trait IdentitySigner {
    fn public_key_spki(&self) -> [u8; ED25519_SPKI_BYTES];
    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], SessionError>;
}

pub trait AuthorTrustPolicy {
    fn is_trusted(&self, public_key_spki: &[u8; ED25519_SPKI_BYTES]) -> bool;
}

impl<F> AuthorTrustPolicy for F
where
    F: Fn(&[u8; ED25519_SPKI_BYTES]) -> bool,
{
    fn is_trusted(&self, public_key_spki: &[u8; ED25519_SPKI_BYTES]) -> bool {
        self(public_key_spki)
    }
}

pub trait ReplayGuard {
    fn retention_millis(&self) -> u64;
    fn claim(
        &mut self,
        session_id: &[u8; SESSION_ID_BYTES],
        initiator_nonce: &[u8; NONCE_BYTES],
    ) -> bool;
}

pub struct HandshakeTimePolicy<F>
where
    F: FnMut() -> u64,
{
    epoch_millis: F,
    maximum_age_millis: u64,
    maximum_future_skew_millis: u64,
    last_observed_epoch_millis: Option<u64>,
}

impl<F> HandshakeTimePolicy<F>
where
    F: FnMut() -> u64,
{
    pub fn new(
        epoch_millis: F,
        maximum_age_millis: u64,
        maximum_future_skew_millis: u64,
    ) -> Result<Self, SessionError> {
        if !(1..=600_000).contains(&maximum_age_millis) || maximum_future_skew_millis > 120_000 {
            return Err(SessionError::InvalidFreshnessConfiguration);
        }
        Ok(Self {
            epoch_millis,
            maximum_age_millis,
            maximum_future_skew_millis,
            last_observed_epoch_millis: None,
        })
    }

    pub fn with_defaults(epoch_millis: F) -> Self {
        Self::new(
            epoch_millis,
            MAX_HANDSHAKE_AGE_MILLIS,
            MAX_FUTURE_SKEW_MILLIS,
        )
        .expect("default handshake freshness values are valid")
    }

    pub fn minimum_replay_retention_millis(&self) -> u64 {
        self.maximum_age_millis + self.maximum_future_skew_millis + REPLAY_RETENTION_MARGIN_MILLIS
    }

    pub fn capture_now(&mut self) -> Result<u64, SessionError> {
        let now = (self.epoch_millis)();
        if self
            .last_observed_epoch_millis
            .is_some_and(|previous| now < previous)
        {
            return Err(SessionError::ClockRollback);
        }
        self.last_observed_epoch_millis = Some(now);
        Ok(now)
    }

    pub fn validate_created_at(&mut self, created_at_epoch_ms: u64) -> Result<(), SessionError> {
        let now = self.capture_now()?;
        if created_at_epoch_ms > now {
            if created_at_epoch_ms - now > self.maximum_future_skew_millis {
                return Err(SessionError::Future);
            }
        } else if now - created_at_epoch_ms > self.maximum_age_millis {
            return Err(SessionError::Expired);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u32,
    pub created_at_epoch_ms: u64,
    pub session_id: [u8; SESSION_ID_BYTES],
    pub initiator_nonce: [u8; NONCE_BYTES],
    pub ephemeral_public_key_spki: [u8; X25519_SPKI_BYTES],
    pub identity_public_key_spki: [u8; ED25519_SPKI_BYTES],
    pub signature: [u8; SIGNATURE_BYTES],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub version: u32,
    pub session_id: [u8; SESSION_ID_BYTES],
    pub initiator_nonce: [u8; NONCE_BYTES],
    pub responder_nonce: [u8; NONCE_BYTES],
    pub ephemeral_public_key_spki: [u8; X25519_SPKI_BYTES],
    pub identity_public_key_spki: [u8; ED25519_SPKI_BYTES],
    pub signature: [u8; SIGNATURE_BYTES],
}

pub struct ResponderResult {
    pub response: Response,
    pub session: SecurePeerSession,
}

pub struct PendingInitiatorHandshake {
    hello: Hello,
    ephemeral_private_key: Option<StaticSecret>,
    local_identity_public_key: [u8; ED25519_SPKI_BYTES],
}

impl PendingInitiatorHandshake {
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Consumes this pending handshake exactly once. The ephemeral secret is
    /// dropped on success and on every failure path.
    pub fn complete<T, F>(
        mut self,
        response: &Response,
        author_trust_policy: &T,
        time_policy: &mut HandshakeTimePolicy<F>,
    ) -> Result<SecurePeerSession, SessionError>
    where
        T: AuthorTrustPolicy,
        F: FnMut() -> u64,
    {
        time_policy.validate_created_at(self.hello.created_at_epoch_ms)?;
        validate_response_for_hello(response, &self.hello)?;
        if response.identity_public_key_spki == self.local_identity_public_key {
            return Err(SessionError::InvalidInput);
        }
        verify_ed25519(
            &response.identity_public_key_spki,
            &response_unsigned_bytes(
                &self.hello,
                &response.session_id,
                &response.initiator_nonce,
                &response.responder_nonce,
                &response.ephemeral_public_key_spki,
                &response.identity_public_key_spki,
            )?,
            &response.signature,
        )?;
        if !author_trust_policy.is_trusted(&response.identity_public_key_spki) {
            return Err(SessionError::UntrustedPeer);
        }
        time_policy.validate_created_at(self.hello.created_at_epoch_ms)?;

        let ephemeral = self
            .ephemeral_private_key
            .take()
            .ok_or(SessionError::InvalidState)?;
        let shared_secret = Zeroizing::new(agree(&ephemeral, &response.ephemeral_public_key_spki)?);
        let transcript = transcript_hash(&self.hello, response)?;
        derive_session(
            &shared_secret,
            &transcript,
            Role::Initiator,
            response.identity_public_key_spki,
        )
    }
}

pub fn begin<S, R, F>(
    identity: &S,
    time_policy: &mut HandshakeTimePolicy<F>,
    rng: &mut R,
) -> Result<PendingInitiatorHandshake, SessionError>
where
    S: IdentitySigner,
    R: RngCore + CryptoRng,
    F: FnMut() -> u64,
{
    let created_at_epoch_ms = time_policy.capture_now()?;
    let identity_public_key_spki = identity.public_key_spki();
    validate_ed25519_spki(&identity_public_key_spki)?;
    let ephemeral_private_key = StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public_key_spki =
        encode_x25519_spki(*X25519PublicKey::from(&ephemeral_private_key).as_bytes());
    let mut session_id = [0_u8; SESSION_ID_BYTES];
    let mut initiator_nonce = [0_u8; NONCE_BYTES];
    rng.fill_bytes(&mut session_id);
    rng.fill_bytes(&mut initiator_nonce);

    let unsigned = hello_unsigned_bytes(
        created_at_epoch_ms,
        &session_id,
        &initiator_nonce,
        &ephemeral_public_key_spki,
        &identity_public_key_spki,
    )?;
    let signature = identity.sign(&unsigned)?;
    let hello = Hello {
        version: VERSION,
        created_at_epoch_ms,
        session_id,
        initiator_nonce,
        ephemeral_public_key_spki,
        identity_public_key_spki,
        signature,
    };
    validate_hello(&hello)?;

    Ok(PendingInitiatorHandshake {
        hello,
        ephemeral_private_key: Some(ephemeral_private_key),
        local_identity_public_key: identity_public_key_spki,
    })
}

pub fn accept<S, T, G, F, R>(
    candidate_hello: &Hello,
    identity: &S,
    author_trust_policy: &T,
    replay_guard: &mut G,
    time_policy: &mut HandshakeTimePolicy<F>,
    rng: &mut R,
) -> Result<ResponderResult, SessionError>
where
    S: IdentitySigner,
    T: AuthorTrustPolicy,
    G: ReplayGuard,
    F: FnMut() -> u64,
    R: RngCore + CryptoRng,
{
    validate_hello(candidate_hello)?;
    time_policy.validate_created_at(candidate_hello.created_at_epoch_ms)?;
    let initiator_unsigned = hello_unsigned_bytes(
        candidate_hello.created_at_epoch_ms,
        &candidate_hello.session_id,
        &candidate_hello.initiator_nonce,
        &candidate_hello.ephemeral_public_key_spki,
        &candidate_hello.identity_public_key_spki,
    )?;
    verify_ed25519(
        &candidate_hello.identity_public_key_spki,
        &initiator_unsigned,
        &candidate_hello.signature,
    )?;
    if !author_trust_policy.is_trusted(&candidate_hello.identity_public_key_spki) {
        return Err(SessionError::UntrustedPeer);
    }
    time_policy.validate_created_at(candidate_hello.created_at_epoch_ms)?;
    if replay_guard.retention_millis() < time_policy.minimum_replay_retention_millis() {
        return Err(SessionError::InsufficientReplayRetention);
    }
    if !replay_guard.claim(
        &candidate_hello.session_id,
        &candidate_hello.initiator_nonce,
    ) {
        return Err(SessionError::Replay);
    }

    let responder_identity = identity.public_key_spki();
    validate_ed25519_spki(&responder_identity)?;
    if responder_identity == candidate_hello.identity_public_key_spki {
        return Err(SessionError::InvalidInput);
    }

    let ephemeral_private_key = StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public_key_spki =
        encode_x25519_spki(*X25519PublicKey::from(&ephemeral_private_key).as_bytes());
    let mut responder_nonce = [0_u8; NONCE_BYTES];
    rng.fill_bytes(&mut responder_nonce);
    if responder_nonce == candidate_hello.initiator_nonce {
        return Err(SessionError::InvalidInput);
    }

    let unsigned_response = response_unsigned_bytes(
        candidate_hello,
        &candidate_hello.session_id,
        &candidate_hello.initiator_nonce,
        &responder_nonce,
        &ephemeral_public_key_spki,
        &responder_identity,
    )?;
    let signature = identity.sign(&unsigned_response)?;
    let response = Response {
        version: VERSION,
        session_id: candidate_hello.session_id,
        initiator_nonce: candidate_hello.initiator_nonce,
        responder_nonce,
        ephemeral_public_key_spki,
        identity_public_key_spki: responder_identity,
        signature,
    };

    let shared_secret = Zeroizing::new(agree(
        &ephemeral_private_key,
        &candidate_hello.ephemeral_public_key_spki,
    )?);
    let transcript = transcript_hash(candidate_hello, &response)?;
    let session = derive_session(
        &shared_secret,
        &transcript,
        Role::Responder,
        candidate_hello.identity_public_key_spki,
    )?;
    Ok(ResponderResult { response, session })
}

pub fn encode_hello_frame(hello: &Hello) -> Result<Vec<u8>, SessionError> {
    validate_hello(hello)?;
    let mut frame = Vec::with_capacity(HELLO_FRAME_BYTES);
    frame.extend_from_slice(&HANDSHAKE_MAGIC);
    frame.push(1);
    frame.extend_from_slice(&hello.version.to_be_bytes());
    frame.extend_from_slice(&hello.created_at_epoch_ms.to_be_bytes());
    frame.extend_from_slice(&hello.session_id);
    frame.extend_from_slice(&hello.initiator_nonce);
    frame.extend_from_slice(&hello.ephemeral_public_key_spki);
    frame.extend_from_slice(&hello.identity_public_key_spki);
    frame.extend_from_slice(&hello.signature);
    if frame.len() != HELLO_FRAME_BYTES || frame.len() > MAX_PACKET_BYTES {
        return Err(SessionError::InvalidFrame);
    }
    Ok(frame)
}

pub fn decode_hello_frame(frame: &[u8]) -> Result<Hello, SessionError> {
    if frame.len() != HELLO_FRAME_BYTES
        || frame.get(..4) != Some(HANDSHAKE_MAGIC.as_slice())
        || frame.get(4) != Some(&1)
    {
        return Err(SessionError::InvalidFrame);
    }
    let mut cursor = 5;
    let version = take_u32(frame, &mut cursor)?;
    let created_at_epoch_ms = take_u64(frame, &mut cursor)?;
    if created_at_epoch_ms > i64::MAX as u64 {
        return Err(SessionError::InvalidInput);
    }
    let hello = Hello {
        version,
        created_at_epoch_ms,
        session_id: take_array(frame, &mut cursor)?,
        initiator_nonce: take_array(frame, &mut cursor)?,
        ephemeral_public_key_spki: take_array(frame, &mut cursor)?,
        identity_public_key_spki: take_array(frame, &mut cursor)?,
        signature: take_array(frame, &mut cursor)?,
    };
    if cursor != frame.len() {
        return Err(SessionError::InvalidFrame);
    }
    validate_hello(&hello)?;
    Ok(hello)
}

pub fn encode_response_frame(response: &Response) -> Result<Vec<u8>, SessionError> {
    validate_response_shape(response)?;
    let mut frame = Vec::with_capacity(RESPONSE_FRAME_BYTES);
    frame.extend_from_slice(&HANDSHAKE_MAGIC);
    frame.push(2);
    frame.extend_from_slice(&response.version.to_be_bytes());
    frame.extend_from_slice(&response.session_id);
    frame.extend_from_slice(&response.initiator_nonce);
    frame.extend_from_slice(&response.responder_nonce);
    frame.extend_from_slice(&response.ephemeral_public_key_spki);
    frame.extend_from_slice(&response.identity_public_key_spki);
    frame.extend_from_slice(&response.signature);
    if frame.len() != RESPONSE_FRAME_BYTES || frame.len() > MAX_PACKET_BYTES {
        return Err(SessionError::InvalidFrame);
    }
    Ok(frame)
}

pub fn decode_response_frame(frame: &[u8]) -> Result<Response, SessionError> {
    if frame.len() != RESPONSE_FRAME_BYTES
        || frame.get(..4) != Some(HANDSHAKE_MAGIC.as_slice())
        || frame.get(4) != Some(&2)
    {
        return Err(SessionError::InvalidFrame);
    }
    let mut cursor = 5;
    let response = Response {
        version: take_u32(frame, &mut cursor)?,
        session_id: take_array(frame, &mut cursor)?,
        initiator_nonce: take_array(frame, &mut cursor)?,
        responder_nonce: take_array(frame, &mut cursor)?,
        ephemeral_public_key_spki: take_array(frame, &mut cursor)?,
        identity_public_key_spki: take_array(frame, &mut cursor)?,
        signature: take_array(frame, &mut cursor)?,
    };
    if cursor != frame.len() {
        return Err(SessionError::InvalidFrame);
    }
    validate_response_shape(&response)?;
    Ok(response)
}

fn take_array<const N: usize>(input: &[u8], cursor: &mut usize) -> Result<[u8; N], SessionError> {
    let end = cursor.checked_add(N).ok_or(SessionError::InvalidFrame)?;
    let bytes = input.get(*cursor..end).ok_or(SessionError::InvalidFrame)?;
    *cursor = end;
    bytes.try_into().map_err(|_| SessionError::InvalidFrame)
}

fn take_u32(input: &[u8], cursor: &mut usize) -> Result<u32, SessionError> {
    Ok(u32::from_be_bytes(take_array(input, cursor)?))
}

fn take_u64(input: &[u8], cursor: &mut usize) -> Result<u64, SessionError> {
    Ok(u64::from_be_bytes(take_array(input, cursor)?))
}

fn validate_hello(hello: &Hello) -> Result<(), SessionError> {
    if hello.version != VERSION {
        return Err(SessionError::UnsupportedVersion);
    }
    if hello.created_at_epoch_ms > i64::MAX as u64 {
        return Err(SessionError::InvalidInput);
    }
    validate_x25519_spki(&hello.ephemeral_public_key_spki)?;
    validate_ed25519_spki(&hello.identity_public_key_spki)?;
    Ok(())
}

fn validate_response_shape(response: &Response) -> Result<(), SessionError> {
    if response.version != VERSION {
        return Err(SessionError::UnsupportedVersion);
    }
    if response.responder_nonce == response.initiator_nonce {
        return Err(SessionError::InvalidInput);
    }
    validate_x25519_spki(&response.ephemeral_public_key_spki)?;
    validate_ed25519_spki(&response.identity_public_key_spki)?;
    Ok(())
}

fn validate_response_for_hello(response: &Response, hello: &Hello) -> Result<(), SessionError> {
    validate_response_shape(response)?;
    if response.session_id != hello.session_id || response.initiator_nonce != hello.initiator_nonce
    {
        return Err(SessionError::InvalidInput);
    }
    Ok(())
}

fn validate_ed25519_spki(spki: &[u8; ED25519_SPKI_BYTES]) -> Result<(), SessionError> {
    if spki[..12] != ED25519_SPKI_PREFIX {
        return Err(SessionError::InvalidInput);
    }
    let raw: [u8; 32] = spki[12..]
        .try_into()
        .map_err(|_| SessionError::InvalidInput)?;
    VerifyingKey::from_bytes(&raw).map_err(|_| SessionError::InvalidInput)?;
    Ok(())
}

fn validate_x25519_spki(spki: &[u8; X25519_SPKI_BYTES]) -> Result<(), SessionError> {
    if spki[..12] != X25519_SPKI_PREFIX {
        return Err(SessionError::InvalidInput);
    }
    Ok(())
}

fn verify_ed25519(
    public_key_spki: &[u8; ED25519_SPKI_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<(), SessionError> {
    validate_ed25519_spki(public_key_spki)?;
    let raw: [u8; 32] = public_key_spki[12..]
        .try_into()
        .map_err(|_| SessionError::InvalidInput)?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| SessionError::InvalidInput)?;
    let signature = Signature::from_bytes(signature);
    key.verify_strict(message, &signature)
        .map_err(|_| SessionError::InvalidSignature)
}

fn encode_x25519_spki(raw: [u8; 32]) -> [u8; X25519_SPKI_BYTES] {
    let mut encoded = [0_u8; X25519_SPKI_BYTES];
    encoded[..12].copy_from_slice(&X25519_SPKI_PREFIX);
    encoded[12..].copy_from_slice(&raw);
    encoded
}

fn agree(
    private_key: &StaticSecret,
    remote_public_key_spki: &[u8; X25519_SPKI_BYTES],
) -> Result<[u8; 32], SessionError> {
    validate_x25519_spki(remote_public_key_spki)?;
    let remote_raw: [u8; 32] = remote_public_key_spki[12..]
        .try_into()
        .map_err(|_| SessionError::InvalidInput)?;
    let remote = X25519PublicKey::from(remote_raw);
    let shared = private_key.diffie_hellman(&remote);
    let secret = shared.to_bytes();
    if secret.iter().all(|byte| *byte == 0) {
        return Err(SessionError::InvalidInput);
    }
    Ok(secret)
}

fn hello_unsigned_bytes(
    created_at_epoch_ms: u64,
    session_id: &[u8; SESSION_ID_BYTES],
    nonce: &[u8; NONCE_BYTES],
    ephemeral_public_key: &[u8; X25519_SPKI_BYTES],
    identity_public_key: &[u8; ED25519_SPKI_BYTES],
) -> Result<Vec<u8>, SessionError> {
    encode_fields(&[
        HELLO_DOMAIN,
        &VERSION.to_be_bytes(),
        &created_at_epoch_ms.to_be_bytes(),
        session_id,
        nonce,
        ephemeral_public_key,
        identity_public_key,
    ])
}

fn response_unsigned_bytes(
    hello: &Hello,
    session_id: &[u8; SESSION_ID_BYTES],
    initiator_nonce: &[u8; NONCE_BYTES],
    responder_nonce: &[u8; NONCE_BYTES],
    ephemeral_public_key: &[u8; X25519_SPKI_BYTES],
    identity_public_key: &[u8; ED25519_SPKI_BYTES],
) -> Result<Vec<u8>, SessionError> {
    let encoded_hello = encode_hello(hello)?;
    encode_fields(&[
        RESPONSE_DOMAIN,
        &encoded_hello,
        &VERSION.to_be_bytes(),
        session_id,
        initiator_nonce,
        responder_nonce,
        ephemeral_public_key,
        identity_public_key,
    ])
}

fn encode_hello(hello: &Hello) -> Result<Vec<u8>, SessionError> {
    let unsigned = hello_unsigned_bytes(
        hello.created_at_epoch_ms,
        &hello.session_id,
        &hello.initiator_nonce,
        &hello.ephemeral_public_key_spki,
        &hello.identity_public_key_spki,
    )?;
    encode_fields(&[&unsigned, &hello.signature])
}

fn transcript_hash(hello: &Hello, response: &Response) -> Result<[u8; 32], SessionError> {
    let encoded_hello = encode_hello(hello)?;
    let unsigned_response = response_unsigned_bytes(
        hello,
        &response.session_id,
        &response.initiator_nonce,
        &response.responder_nonce,
        &response.ephemeral_public_key_spki,
        &response.identity_public_key_spki,
    )?;
    let transcript = encode_fields(&[&encoded_hello, &unsigned_response, &response.signature])?;
    Ok(Sha256::digest(transcript).into())
}

fn encode_fields(fields: &[&[u8]]) -> Result<Vec<u8>, SessionError> {
    let total = fields
        .iter()
        .try_fold(0_usize, |sum, field| {
            if field.len() > MAX_PACKET_BYTES {
                return None;
            }
            sum.checked_add(4)?.checked_add(field.len())
        })
        .ok_or(SessionError::InvalidInput)?;
    let mut output = Vec::with_capacity(total);
    for field in fields {
        let length = u32::try_from(field.len()).map_err(|_| SessionError::InvalidInput)?;
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(field);
    }
    Ok(output)
}

pub fn hkdf_sha256(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
    output_length: usize,
) -> Result<Vec<u8>, SessionError> {
    if !(1..=255 * 32).contains(&output_length) {
        return Err(SessionError::InvalidHkdfLength);
    }
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input_key_material);
    let mut output = vec![0_u8; output_length];
    hkdf.expand(info, &mut output)
        .map_err(|_| SessionError::InvalidHkdfLength)?;
    Ok(output)
}

fn derive_session(
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    role: Role,
    remote_identity_public_key: [u8; ED25519_SPKI_BYTES],
) -> Result<SecurePeerSession, SessionError> {
    let mut output = [0_u8; HKDF_OUTPUT_BYTES];
    let hkdf = Hkdf::<Sha256>::new(Some(transcript_hash), shared_secret);
    hkdf.expand(KEY_DERIVATION_DOMAIN, &mut output)
        .map_err(|_| SessionError::Crypto)?;

    let i2r_key: [u8; 32] = output[0..32].try_into().map_err(|_| SessionError::Crypto)?;
    let i2r_prefix: [u8; 4] = output[32..36]
        .try_into()
        .map_err(|_| SessionError::Crypto)?;
    let r2i_key: [u8; 32] = output[36..68]
        .try_into()
        .map_err(|_| SessionError::Crypto)?;
    let r2i_prefix: [u8; 4] = output[68..72]
        .try_into()
        .map_err(|_| SessionError::Crypto)?;
    let confirmation_key: [u8; 32] = output[72..104]
        .try_into()
        .map_err(|_| SessionError::Crypto)?;
    output.zeroize();

    let (send_key, send_prefix, receive_key, receive_prefix, send_direction, receive_direction) =
        match role {
            Role::Initiator => (
                i2r_key,
                i2r_prefix,
                r2i_key,
                r2i_prefix,
                b"i2r".to_vec(),
                b"r2i".to_vec(),
            ),
            Role::Responder => (
                r2i_key,
                r2i_prefix,
                i2r_key,
                i2r_prefix,
                b"r2i".to_vec(),
                b"i2r".to_vec(),
            ),
        };

    Ok(SecurePeerSession {
        send_key,
        send_nonce_prefix: send_prefix,
        receive_key,
        receive_nonce_prefix: receive_prefix,
        transcript_hash: *transcript_hash,
        send_direction,
        receive_direction,
        remote_identity_public_key,
        confirmation_key,
        role,
        send_sequence: 0,
        receive_sequence: 0,
        confirmation_state: 0,
        closed: false,
    })
}

pub struct SecurePeerSession {
    send_key: [u8; 32],
    send_nonce_prefix: [u8; 4],
    receive_key: [u8; 32],
    receive_nonce_prefix: [u8; 4],
    transcript_hash: [u8; 32],
    send_direction: Vec<u8>,
    receive_direction: Vec<u8>,
    remote_identity_public_key: [u8; ED25519_SPKI_BYTES],
    confirmation_key: [u8; 32],
    role: Role,
    send_sequence: u64,
    receive_sequence: u64,
    confirmation_state: u8,
    closed: bool,
}

impl SecurePeerSession {
    pub fn remote_identity_public_key_spki(&self) -> [u8; ED25519_SPKI_BYTES] {
        self.remote_identity_public_key
    }

    pub fn is_confirmed(&self) -> bool {
        !self.closed && self.confirmation_state == 2
    }

    pub fn create_initiator_key_confirmation(&mut self) -> Result<[u8; 32], SessionError> {
        self.check_open()?;
        if self.role != Role::Initiator || self.confirmation_state != 0 {
            return Err(SessionError::InvalidState);
        }
        let proof = self.confirmation_mac(b"initiator")?;
        self.confirmation_state = 1;
        Ok(proof)
    }

    pub fn accept_initiator_key_confirmation(
        &mut self,
        candidate: &[u8],
    ) -> Result<[u8; 32], SessionError> {
        self.check_open()?;
        if self.role != Role::Responder || self.confirmation_state != 0 {
            return Err(SessionError::InvalidState);
        }
        self.verify_confirmation(b"initiator", candidate)?;
        self.confirmation_state = 1;
        self.confirmation_mac(b"responder")
    }

    pub fn accept_responder_key_confirmation(
        &mut self,
        candidate: &[u8],
    ) -> Result<[u8; 32], SessionError> {
        self.check_open()?;
        if self.role != Role::Initiator || self.confirmation_state != 1 {
            return Err(SessionError::InvalidState);
        }
        self.verify_confirmation(b"responder", candidate)?;
        let acknowledgement = self.confirmation_mac(b"initiator-ack")?;
        self.confirmation_state = 2;
        Ok(acknowledgement)
    }

    pub fn accept_initiator_key_confirmation_ack(
        &mut self,
        candidate: &[u8],
    ) -> Result<(), SessionError> {
        self.check_open()?;
        if self.role != Role::Responder || self.confirmation_state != 1 {
            return Err(SessionError::InvalidState);
        }
        self.verify_confirmation(b"initiator-ack", candidate)?;
        self.confirmation_state = 2;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        self.check_open()?;
        if !self.is_confirmed() {
            return Err(SessionError::NotConfirmed);
        }
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(SessionError::PacketTooLarge);
        }
        if self.send_sequence >= i64::MAX as u64 {
            return Err(SessionError::SequenceExhausted);
        }

        let sequence = self.send_sequence;
        let nonce = make_nonce(&self.send_nonce_prefix, sequence);
        let aad = packet_aad(&self.transcript_hash, &self.send_direction, sequence)?;
        let cipher = Aes256Gcm::new_from_slice(&self.send_key).map_err(|_| SessionError::Crypto)?;
        let mut ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::Crypto)?;
        let mut packet = Vec::with_capacity(9 + ciphertext.len());
        packet.push(VERSION as u8);
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&ciphertext);
        ciphertext.zeroize();
        self.send_sequence += 1;
        Ok(packet)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, SessionError> {
        self.check_open()?;
        if !self.is_confirmed() {
            return Err(SessionError::NotConfirmed);
        }
        if !(25..=MAX_PACKET_BYTES).contains(&packet.len()) {
            return Err(SessionError::InvalidPacket);
        }
        if packet[0] != VERSION as u8 {
            return Err(SessionError::UnsupportedVersion);
        }
        let sequence = u64::from_be_bytes(
            packet[1..9]
                .try_into()
                .map_err(|_| SessionError::InvalidPacket)?,
        );
        if sequence != self.receive_sequence {
            return Err(SessionError::OutOfOrder);
        }
        let nonce = make_nonce(&self.receive_nonce_prefix, sequence);
        let aad = packet_aad(&self.transcript_hash, &self.receive_direction, sequence)?;
        let cipher =
            Aes256Gcm::new_from_slice(&self.receive_key).map_err(|_| SessionError::Crypto)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[9..],
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::AuthenticationFailed)?;
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(SessionError::PacketTooLarge);
        }
        self.receive_sequence += 1;
        Ok(plaintext)
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.send_key.zeroize();
        self.send_nonce_prefix.zeroize();
        self.receive_key.zeroize();
        self.receive_nonce_prefix.zeroize();
        self.transcript_hash.zeroize();
        self.remote_identity_public_key.zeroize();
        self.confirmation_key.zeroize();
        self.send_direction.zeroize();
        self.receive_direction.zeroize();
        self.confirmation_state = 3;
    }

    fn confirmation_mac(&self, label: &[u8]) -> Result<[u8; 32], SessionError> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.confirmation_key)
            .map_err(|_| SessionError::Crypto)?;
        mac.update(KEY_CONFIRMATION_DOMAIN);
        mac.update(&self.transcript_hash);
        mac.update(label);
        Ok(mac.finalize().into_bytes().into())
    }

    fn verify_confirmation(&mut self, label: &[u8], candidate: &[u8]) -> Result<(), SessionError> {
        if candidate.len() != 32 {
            self.close();
            return Err(SessionError::AuthenticationFailed);
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.confirmation_key)
            .map_err(|_| SessionError::Crypto)?;
        mac.update(KEY_CONFIRMATION_DOMAIN);
        mac.update(&self.transcript_hash);
        mac.update(label);
        if mac.verify_slice(candidate).is_err() {
            self.close();
            return Err(SessionError::AuthenticationFailed);
        }
        Ok(())
    }

    fn check_open(&self) -> Result<(), SessionError> {
        if self.closed {
            Err(SessionError::Closed)
        } else {
            Ok(())
        }
    }
}

impl Drop for SecurePeerSession {
    fn drop(&mut self) {
        self.close();
    }
}

fn make_nonce(prefix: &[u8; 4], sequence: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..4].copy_from_slice(prefix);
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn packet_aad(
    transcript_hash: &[u8; 32],
    direction: &[u8],
    sequence: u64,
) -> Result<Vec<u8>, SessionError> {
    encode_fields(&[
        PACKET_DOMAIN,
        transcript_hash,
        direction,
        &sequence.to_be_bytes(),
    ])
}

pub struct BoundedInMemoryReplayGuard {
    capacity: usize,
    ttl_millis: u64,
    entries: HashMap<([u8; SESSION_ID_BYTES], [u8; NONCE_BYTES]), u64>,
    origin: Instant,
    injected_clock: Option<Box<dyn FnMut() -> u64>>,
    last_observed_elapsed_millis: Option<u64>,
}

impl BoundedInMemoryReplayGuard {
    pub fn new(capacity: usize, ttl_millis: u64) -> Result<Self, SessionError> {
        Self::build(capacity, ttl_millis, None)
    }

    pub fn with_clock<F>(capacity: usize, ttl_millis: u64, clock: F) -> Result<Self, SessionError>
    where
        F: FnMut() -> u64 + 'static,
    {
        Self::build(capacity, ttl_millis, Some(Box::new(clock)))
    }

    fn build(
        capacity: usize,
        ttl_millis: u64,
        injected_clock: Option<Box<dyn FnMut() -> u64>>,
    ) -> Result<Self, SessionError> {
        if !(1..=100_000).contains(&capacity) || !(1..=86_400_000).contains(&ttl_millis) {
            return Err(SessionError::InvalidInput);
        }
        Ok(Self {
            capacity,
            ttl_millis,
            entries: HashMap::with_capacity(capacity),
            origin: Instant::now(),
            injected_clock,
            last_observed_elapsed_millis: None,
        })
    }

    fn now_elapsed_millis(&mut self) -> u64 {
        self.injected_clock.as_mut().map_or_else(
            || self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64,
            |clock| clock(),
        )
    }
}

impl ReplayGuard for BoundedInMemoryReplayGuard {
    fn retention_millis(&self) -> u64 {
        self.ttl_millis
    }

    fn claim(
        &mut self,
        session_id: &[u8; SESSION_ID_BYTES],
        initiator_nonce: &[u8; NONCE_BYTES],
    ) -> bool {
        let now = self.now_elapsed_millis();
        if self
            .last_observed_elapsed_millis
            .is_some_and(|previous| now < previous)
        {
            return false;
        }
        self.last_observed_elapsed_millis = Some(now);
        self.entries.retain(|_, expires_at| *expires_at > now);
        let key = (*session_id, *initiator_nonce);
        if self.entries.contains_key(&key) || self.entries.len() >= self.capacity {
            return false;
        }
        self.entries
            .insert(key, now.saturating_add(self.ttl_millis));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    struct TestIdentity {
        signing_key: SigningKey,
        public_key: [u8; ED25519_SPKI_BYTES],
    }

    impl TestIdentity {
        fn new(seed: u8) -> Self {
            let signing_key = SigningKey::from_bytes(&[seed; 32]);
            let mut public_key = [0_u8; ED25519_SPKI_BYTES];
            public_key[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
            public_key[12..].copy_from_slice(signing_key.verifying_key().as_bytes());
            Self {
                signing_key,
                public_key,
            }
        }
    }

    impl IdentitySigner for TestIdentity {
        fn public_key_spki(&self) -> [u8; ED25519_SPKI_BYTES] {
            self.public_key
        }

        fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], SessionError> {
            Ok(self.signing_key.sign(message).to_bytes())
        }
    }

    struct TestReplayGuard {
        claims: HashMap<([u8; SESSION_ID_BYTES], [u8; NONCE_BYTES]), ()>,
        retention: u64,
    }

    impl TestReplayGuard {
        fn new(retention: u64) -> Self {
            Self {
                claims: HashMap::new(),
                retention,
            }
        }
    }

    impl ReplayGuard for TestReplayGuard {
        fn retention_millis(&self) -> u64 {
            self.retention
        }

        fn claim(&mut self, id: &[u8; SESSION_ID_BYTES], nonce: &[u8; NONCE_BYTES]) -> bool {
            self.claims.insert((*id, *nonce), ()).is_none()
        }
    }

    fn time_policy() -> HandshakeTimePolicy<impl FnMut() -> u64> {
        HandshakeTimePolicy::with_defaults(|| 1_000_000)
    }

    fn establish_unconfirmed() -> (SecurePeerSession, SecurePeerSession) {
        let initiator = TestIdentity::new(7);
        let responder = TestIdentity::new(9);
        let trusted = |_key: &[u8; ED25519_SPKI_BYTES]| true;
        let mut initiator_clock = time_policy();
        let mut responder_clock = time_policy();
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let pending = begin(&initiator, &mut initiator_clock, &mut rng).unwrap();
        let hello_frame = encode_hello_frame(pending.hello()).unwrap();
        let hello = decode_hello_frame(&hello_frame).unwrap();
        let mut replay = TestReplayGuard::new(MIN_REPLAY_RETENTION_MILLIS);
        let accepted = accept(
            &hello,
            &responder,
            &trusted,
            &mut replay,
            &mut responder_clock,
            &mut rng,
        )
        .unwrap();
        let response_frame = encode_response_frame(&accepted.response).unwrap();
        let response = decode_response_frame(&response_frame).unwrap();
        let initiator_session = pending
            .complete(&response, &trusted, &mut initiator_clock)
            .unwrap();
        (initiator_session, accepted.session)
    }

    fn confirm(initiator: &mut SecurePeerSession, responder: &mut SecurePeerSession) {
        let first = initiator.create_initiator_key_confirmation().unwrap();
        let second = responder.accept_initiator_key_confirmation(&first).unwrap();
        let acknowledgement = initiator
            .accept_responder_key_confirmation(&second)
            .unwrap();
        responder
            .accept_initiator_key_confirmation_ack(&acknowledgement)
            .unwrap();
    }

    #[test]
    fn fixed_width_handshake_frames_round_trip() {
        let (mut initiator, mut responder) = establish_unconfirmed();
        assert_eq!(
            initiator.remote_identity_public_key_spki().len(),
            ED25519_SPKI_BYTES
        );
        confirm(&mut initiator, &mut responder);
        let payload = b"handshake codec parity";
        let packet = initiator.encrypt(payload).unwrap();
        assert_eq!(responder.decrypt(&packet).unwrap(), payload);
    }

    #[test]
    fn mutual_key_confirmation_gates_application_traffic() {
        let (mut initiator, mut responder) = establish_unconfirmed();
        assert!(!initiator.is_confirmed());
        assert!(!responder.is_confirmed());
        assert_eq!(
            initiator.encrypt(b"blocked"),
            Err(SessionError::NotConfirmed)
        );
        confirm(&mut initiator, &mut responder);
        assert!(initiator.is_confirmed());
        assert!(responder.is_confirmed());
        let payload = b"confirmed";
        let packet = initiator.encrypt(payload).unwrap();
        assert_eq!(responder.decrypt(&packet).unwrap(), payload);
    }

    #[test]
    fn directional_keys_interoperate_both_ways() {
        let (mut initiator, mut responder) = establish_unconfirmed();
        confirm(&mut initiator, &mut responder);
        let first = initiator.encrypt(b"i2r").unwrap();
        let second = responder.encrypt(b"r2i").unwrap();
        assert_eq!(responder.decrypt(&first).unwrap(), b"i2r");
        assert_eq!(initiator.decrypt(&second).unwrap(), b"r2i");
    }

    #[test]
    fn tampered_handshake_signature_and_untrusted_author_fail_closed() {
        let initiator = TestIdentity::new(7);
        let responder = TestIdentity::new(9);
        let mut initiator_clock = time_policy();
        let mut responder_clock = time_policy();
        let mut rng = ChaCha20Rng::from_seed([4; 32]);
        let pending = begin(&initiator, &mut initiator_clock, &mut rng).unwrap();
        let mut tampered = pending.hello().clone();
        tampered.signature[0] ^= 1;
        let mut replay = TestReplayGuard::new(MIN_REPLAY_RETENTION_MILLIS);
        let trusted = |_key: &[u8; ED25519_SPKI_BYTES]| true;
        assert_eq!(
            accept(
                &tampered,
                &responder,
                &trusted,
                &mut replay,
                &mut responder_clock,
                &mut rng
            )
            .err(),
            Some(SessionError::InvalidSignature)
        );
        let untrusted = |_key: &[u8; ED25519_SPKI_BYTES]| false;
        assert_eq!(
            accept(
                pending.hello(),
                &responder,
                &untrusted,
                &mut replay,
                &mut responder_clock,
                &mut rng
            )
            .err(),
            Some(SessionError::UntrustedPeer)
        );
        assert!(replay.claims.is_empty());
    }

    #[test]
    fn replay_guard_retention_and_duplicate_claims_fail_closed() {
        let mut guard = TestReplayGuard::new(MIN_REPLAY_RETENTION_MILLIS - 1);
        let id = [1; SESSION_ID_BYTES];
        let nonce = [2; NONCE_BYTES];
        assert!(guard.retention_millis() < MIN_REPLAY_RETENTION_MILLIS);
        guard.retention = MIN_REPLAY_RETENTION_MILLIS;
        assert!(guard.claim(&id, &nonce));
        assert!(!guard.claim(&id, &nonce));
    }

    #[test]
    fn bounded_replay_guard_expires_entries_and_rejects_clock_rollback() {
        use std::sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        };
        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let mut guard =
            BoundedInMemoryReplayGuard::with_clock(1, 100, move || clock.load(Ordering::SeqCst))
                .unwrap();
        assert!(guard.claim(&[1; 16], &[2; 32]));
        assert!(!guard.claim(&[3; 16], &[4; 32]));
        now.store(100, Ordering::SeqCst);
        assert!(guard.claim(&[3; 16], &[4; 32]));
        now.store(99, Ordering::SeqCst);
        assert!(!guard.claim(&[5; 16], &[6; 32]));
    }

    #[test]
    fn failed_packet_authentication_does_not_consume_receive_sequence() {
        let (mut initiator, mut responder) = establish_unconfirmed();
        confirm(&mut initiator, &mut responder);
        let valid = initiator.encrypt(b"authenticated").unwrap();
        let mut tampered = valid.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            responder.decrypt(&tampered),
            Err(SessionError::AuthenticationFailed)
        );
        assert_eq!(responder.decrypt(&valid).unwrap(), b"authenticated");
    }

    #[test]
    fn packet_replay_order_and_size_limits_are_enforced() {
        let (mut initiator, mut responder) = establish_unconfirmed();
        confirm(&mut initiator, &mut responder);
        let first = initiator.encrypt(b"first").unwrap();
        let second = initiator.encrypt(b"second").unwrap();
        assert_eq!(responder.decrypt(&first).unwrap(), b"first");
        assert_eq!(responder.decrypt(&first), Err(SessionError::OutOfOrder));
        assert_eq!(responder.decrypt(&second).unwrap(), b"second");
        assert_eq!(
            initiator.encrypt(&vec![0; MAX_PLAINTEXT_BYTES + 1]),
            Err(SessionError::PacketTooLarge)
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc_5869_test_case_one() {
        fn hex(value: &str) -> Vec<u8> {
            value
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| {
                    let text = std::str::from_utf8(pair).unwrap();
                    u8::from_str_radix(text, 16).unwrap()
                })
                .collect()
        }
        let ikm = vec![0x0b; 22];
        let output = hkdf_sha256(
            &ikm,
            &hex("000102030405060708090a0b0c"),
            &hex("f0f1f2f3f4f5f6f7f8f9"),
            42,
        )
        .unwrap();
        assert_eq!(
            output,
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        assert_eq!(
            hkdf_sha256(&ikm, &[], &[], 0),
            Err(SessionError::InvalidHkdfLength)
        );
        assert_eq!(
            hkdf_sha256(&ikm, &[], &[], 8161),
            Err(SessionError::InvalidHkdfLength)
        );
    }

    #[test]
    fn handshake_time_policy_enforces_inclusive_freshness_and_rollback() {
        use std::cell::Cell;

        let now = Cell::new(1_000_000);
        let mut policy = HandshakeTimePolicy::with_defaults(|| now.get());
        assert_eq!(
            policy.validate_created_at(now.get() + MAX_FUTURE_SKEW_MILLIS),
            Ok(())
        );
        assert_eq!(
            policy.validate_created_at(now.get() - MAX_HANDSHAKE_AGE_MILLIS),
            Ok(())
        );
        now.set(now.get() - 1);
        assert_eq!(policy.capture_now(), Err(SessionError::ClockRollback));
    }

    #[test]
    fn rejects_wrong_handshake_frame_type_and_trailing_bytes() {
        let identity = TestIdentity::new(7);
        let mut clock = time_policy();
        let mut rng = ChaCha20Rng::from_seed([8; 32]);
        let pending = begin(&identity, &mut clock, &mut rng).unwrap();
        let frame = encode_hello_frame(pending.hello()).unwrap();
        assert_eq!(
            decode_response_frame(&frame),
            Err(SessionError::InvalidFrame)
        );
        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(
            decode_hello_frame(&trailing),
            Err(SessionError::InvalidFrame)
        );
    }

    const PEER_SESSION_VECTOR: &str =
        include_str!("../../../protocol/test-vectors/peer-session-v2.properties");

    fn vector_text(key: &str) -> &'static str {
        PEER_SESSION_VECTOR
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(name, value)| (name == key).then_some(value))
            .unwrap_or_else(|| panic!("missing peer-session vector field: {key}"))
    }

    fn vector_bytes(key: &str) -> Vec<u8> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD.decode(vector_text(key)).unwrap()
    }

    fn vector_hex32(key: &str) -> [u8; 32] {
        let value = vector_text(key);
        assert_eq!(value.len(), 64);
        let mut output = [0_u8; 32];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let pair = std::str::from_utf8(pair).unwrap();
            output[index] = u8::from_str_radix(pair, 16).unwrap();
        }
        output
    }

    #[test]
    fn matches_shared_kotlin_peer_session_v2_interoperability_vector() {
        let hello_frame = vector_bytes("helloFrame");
        let response_frame = vector_bytes("responseFrame");
        let hello = decode_hello_frame(&hello_frame).unwrap();
        let response = decode_response_frame(&response_frame).unwrap();

        assert_eq!(hello.version, VERSION);
        assert_eq!(
            hello.created_at_epoch_ms,
            vector_text("createdAtEpochMs").parse().unwrap()
        );
        assert_eq!(hello.session_id.as_slice(), vector_bytes("sessionId"));
        assert_eq!(
            hello.initiator_nonce.as_slice(),
            vector_bytes("initiatorNonce")
        );
        assert_eq!(
            hello.identity_public_key_spki.as_slice(),
            vector_bytes("initiatorIdentitySpki")
        );
        assert_eq!(
            hello.ephemeral_public_key_spki.as_slice(),
            vector_bytes("initiatorEphemeralSpki")
        );
        assert_eq!(
            response.identity_public_key_spki.as_slice(),
            vector_bytes("responderIdentitySpki")
        );
        assert_eq!(
            response.ephemeral_public_key_spki.as_slice(),
            vector_bytes("responderEphemeralSpki")
        );
        assert_eq!(encode_hello_frame(&hello).unwrap(), hello_frame);
        assert_eq!(encode_response_frame(&response).unwrap(), response_frame);

        let hello_unsigned = hello_unsigned_bytes(
            hello.created_at_epoch_ms,
            &hello.session_id,
            &hello.initiator_nonce,
            &hello.ephemeral_public_key_spki,
            &hello.identity_public_key_spki,
        )
        .unwrap();
        verify_ed25519(
            &hello.identity_public_key_spki,
            &hello_unsigned,
            &hello.signature,
        )
        .unwrap();
        assert_eq!(
            hello.signature.as_slice(),
            vector_bytes("initiatorSignature")
        );

        let response_unsigned = response_unsigned_bytes(
            &hello,
            &response.session_id,
            &response.initiator_nonce,
            &response.responder_nonce,
            &response.ephemeral_public_key_spki,
            &response.identity_public_key_spki,
        )
        .unwrap();
        verify_ed25519(
            &response.identity_public_key_spki,
            &response_unsigned,
            &response.signature,
        )
        .unwrap();
        assert_eq!(
            response.signature.as_slice(),
            vector_bytes("responderSignature")
        );

        let transcript = transcript_hash(&hello, &response).unwrap();
        assert_eq!(transcript.as_slice(), vector_bytes("transcriptHash"));

        let initiator_ephemeral = StaticSecret::from(vector_hex32("initiatorEphemeralPrivateKey"));
        let responder_ephemeral = StaticSecret::from(vector_hex32("responderEphemeralPrivateKey"));
        assert_eq!(
            encode_x25519_spki(*X25519PublicKey::from(&initiator_ephemeral).as_bytes()),
            hello.ephemeral_public_key_spki
        );
        assert_eq!(
            encode_x25519_spki(*X25519PublicKey::from(&responder_ephemeral).as_bytes()),
            response.ephemeral_public_key_spki
        );
        let initiator_shared =
            agree(&initiator_ephemeral, &response.ephemeral_public_key_spki).unwrap();
        let responder_shared =
            agree(&responder_ephemeral, &hello.ephemeral_public_key_spki).unwrap();
        assert_eq!(initiator_shared, responder_shared);
        assert_eq!(
            initiator_shared.as_slice(),
            vector_bytes("x25519SharedSecret")
        );

        let mut initiator = derive_session(
            &initiator_shared,
            &transcript,
            Role::Initiator,
            response.identity_public_key_spki,
        )
        .unwrap();
        let mut responder = derive_session(
            &responder_shared,
            &transcript,
            Role::Responder,
            hello.identity_public_key_spki,
        )
        .unwrap();

        assert_eq!(
            initiator.send_key.as_slice(),
            vector_bytes("initiatorToResponderKey")
        );
        assert_eq!(
            initiator.send_nonce_prefix.as_slice(),
            vector_bytes("initiatorToResponderNoncePrefix")
        );
        assert_eq!(
            responder.send_key.as_slice(),
            vector_bytes("responderToInitiatorKey")
        );
        assert_eq!(
            responder.send_nonce_prefix.as_slice(),
            vector_bytes("responderToInitiatorNoncePrefix")
        );
        assert_eq!(
            initiator.confirmation_key.as_slice(),
            vector_bytes("confirmationKey")
        );

        let initiator_proof = initiator.create_initiator_key_confirmation().unwrap();
        assert_eq!(
            initiator_proof.as_slice(),
            vector_bytes("initiatorConfirmation")
        );
        let responder_proof = responder
            .accept_initiator_key_confirmation(&initiator_proof)
            .unwrap();
        assert_eq!(
            responder_proof.as_slice(),
            vector_bytes("responderConfirmation")
        );
        let acknowledgement = initiator
            .accept_responder_key_confirmation(&responder_proof)
            .unwrap();
        assert_eq!(
            acknowledgement.as_slice(),
            vector_bytes("initiatorAcknowledgement")
        );
        responder
            .accept_initiator_key_confirmation_ack(&acknowledgement)
            .unwrap();
        assert!(initiator.is_confirmed());
        assert!(responder.is_confirmed());

        let plaintext = vector_bytes("packetPlaintext");
        let initiator_packet = initiator.encrypt(&plaintext).unwrap();
        assert_eq!(initiator_packet, vector_bytes("initiatorPacketSequence0"));
        assert_eq!(responder.decrypt(&initiator_packet).unwrap(), plaintext);

        let reverse_plaintext = vector_bytes("responderPacketPlaintext");
        let responder_packet = responder.encrypt(&reverse_plaintext).unwrap();
        assert_eq!(responder_packet, vector_bytes("responderPacketSequence0"));
        assert_eq!(
            initiator.decrypt(&responder_packet).unwrap(),
            reverse_plaintext
        );
    }
}
