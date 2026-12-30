#![allow(clippy::missing_safety_doc)]

use crate::{VG_BUFFER_TOO_SMALL, VG_CALLBACK_FAILED, VG_INVALID_ARGUMENT, VG_NULL_POINTER, VG_OK};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use vanguard_session::{
    accept, begin, decode_hello_frame, decode_response_frame, encode_hello_frame,
    encode_response_frame, AuthorTrustPolicy, HandshakeTimePolicy, IdentitySigner,
    PendingInitiatorHandshake, ReplayGuard, Role, SecurePeerSession, SessionError,
    MAX_PACKET_BYTES, MAX_PLAINTEXT_BYTES, MIN_REPLAY_RETENTION_MILLIS,
};
use zeroize::Zeroize;

pub const VG_SESSION_KEY_BYTES: usize = 32;
pub const VG_SESSION_IDENTITY_KEY_BYTES: usize = 44;
const RESPONSE_FRAME_BYTES: usize = 241;

pub type VgSignCallback = unsafe extern "C" fn(
    context: *mut c_void,
    message: *const u8,
    message_len: usize,
    signature_out: *mut u8,
) -> i32;
pub type VgClockCallback =
    unsafe extern "C" fn(context: *mut c_void, epoch_ms_out: *mut u64) -> i32;
pub type VgRandomCallback =
    unsafe extern "C" fn(context: *mut c_void, output: *mut u8, output_len: usize) -> i32;
pub type VgTrustCallback =
    unsafe extern "C" fn(context: *mut c_void, public_key_spki: *const u8) -> u8;
pub type VgReplayClaimCallback = unsafe extern "C" fn(
    context: *mut c_void,
    session_id: *const u8,
    initiator_nonce: *const u8,
    minimum_retention_ms: u64,
) -> u8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgIdentityCallbacks {
    pub context: *mut c_void,
    pub public_key_spki: [u8; VG_SESSION_IDENTITY_KEY_BYTES],
    pub sign: Option<VgSignCallback>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgHostCallbacks {
    pub context: *mut c_void,
    pub clock: Option<VgClockCallback>,
    pub random: Option<VgRandomCallback>,
    pub is_trusted: Option<VgTrustCallback>,
    pub claim_replay: Option<VgReplayClaimCallback>,
}

struct CallbackIdentity(VgIdentityCallbacks, Arc<AtomicBool>);

impl IdentitySigner for CallbackIdentity {
    fn public_key_spki(&self) -> [u8; VG_SESSION_IDENTITY_KEY_BYTES] {
        self.0.public_key_spki
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SessionError> {
        let callback = self.0.sign.ok_or(SessionError::IdentitySigningFailed)?;
        let mut signature = [0_u8; 64];
        let status = unsafe {
            callback(
                self.0.context,
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
            )
        };
        if status != VG_OK {
            signature.zeroize();
            self.1.store(true, Ordering::Release);
            return Err(SessionError::IdentitySigningFailed);
        }
        Ok(signature)
    }
}

struct CallbackTrust(VgHostCallbacks);

impl AuthorTrustPolicy for CallbackTrust {
    fn is_trusted(&self, public_key_spki: &[u8; VG_SESSION_IDENTITY_KEY_BYTES]) -> bool {
        self.0.is_trusted.is_some_and(|callback| unsafe {
            callback(self.0.context, public_key_spki.as_ptr()) == 1
        })
    }
}

struct CallbackReplay(VgHostCallbacks);

impl ReplayGuard for CallbackReplay {
    fn retention_millis(&self) -> u64 {
        MIN_REPLAY_RETENTION_MILLIS
    }

    fn claim(&mut self, session_id: &[u8; 16], initiator_nonce: &[u8; 32]) -> bool {
        self.0.claim_replay.is_some_and(|callback| unsafe {
            callback(
                self.0.context,
                session_id.as_ptr(),
                initiator_nonce.as_ptr(),
                MIN_REPLAY_RETENTION_MILLIS,
            ) == 1
        })
    }
}

type HostTimePolicy = HandshakeTimePolicy<Box<dyn FnMut() -> u64 + Send>>;

fn make_time_policy(host: VgHostCallbacks) -> Result<(HostTimePolicy, Arc<AtomicBool>), i32> {
    let callback = host.clock.ok_or(VG_INVALID_ARGUMENT)?;
    let failed = Arc::new(AtomicBool::new(false));
    let failed_in_clock = Arc::clone(&failed);
    let context = host.context as usize;
    let clock: Box<dyn FnMut() -> u64 + Send> = Box::new(move || {
        let mut now = 0_u64;
        let status = unsafe { callback(context as *mut c_void, &mut now) };
        if status != VG_OK {
            failed_in_clock.store(true, Ordering::Release);
            0
        } else {
            now
        }
    });
    let policy = HandshakeTimePolicy::with_defaults(clock);
    Ok((policy, failed))
}

fn make_rng(host: VgHostCallbacks) -> Result<ChaCha20Rng, i32> {
    let callback = host.random.ok_or(VG_INVALID_ARGUMENT)?;
    let mut seed = [0_u8; 32];
    let status = unsafe { callback(host.context, seed.as_mut_ptr(), seed.len()) };
    if status != VG_OK {
        seed.zeroize();
        return Err(VG_CALLBACK_FAILED);
    }
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    Ok(rng)
}

fn valid_identity(identity: *const VgIdentityCallbacks) -> Result<VgIdentityCallbacks, i32> {
    if identity.is_null() {
        return Err(VG_NULL_POINTER);
    }
    let value = unsafe { *identity };
    if value.sign.is_none() {
        return Err(VG_INVALID_ARGUMENT);
    }
    Ok(value)
}

fn valid_host(host: *const VgHostCallbacks) -> Result<VgHostCallbacks, i32> {
    if host.is_null() {
        return Err(VG_NULL_POINTER);
    }
    let value = unsafe { *host };
    if value.clock.is_none()
        || value.random.is_none()
        || value.is_trusted.is_none()
        || value.claim_replay.is_none()
    {
        return Err(VG_INVALID_ARGUMENT);
    }
    Ok(value)
}

#[derive(Clone, Copy)]
struct StoredHostCallbacks {
    context: usize,
    clock: Option<VgClockCallback>,
    random: Option<VgRandomCallback>,
    is_trusted: Option<VgTrustCallback>,
    claim_replay: Option<VgReplayClaimCallback>,
}

impl From<VgHostCallbacks> for StoredHostCallbacks {
    fn from(value: VgHostCallbacks) -> Self {
        Self {
            context: value.context as usize,
            clock: value.clock,
            random: value.random,
            is_trusted: value.is_trusted,
            claim_replay: value.claim_replay,
        }
    }
}

impl StoredHostCallbacks {
    fn as_abi(self) -> VgHostCallbacks {
        VgHostCallbacks {
            context: self.context as *mut c_void,
            clock: self.clock,
            random: self.random,
            is_trusted: self.is_trusted,
            claim_replay: self.claim_replay,
        }
    }
}

pub struct VgPendingHandshake {
    pending: Option<PendingInitiatorHandshake>,
    time: HostTimePolicy,
    clock_failed: Arc<AtomicBool>,
    host: StoredHostCallbacks,
}

pub struct VgSession {
    inner: SecurePeerSession,
    role: Role,
    traffic_enabled: bool,
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_begin(
    identity: *const VgIdentityCallbacks,
    host: *const VgHostCallbacks,
    out_pending: *mut *mut VgPendingHandshake,
) -> i32 {
    if out_pending.is_null() {
        return VG_NULL_POINTER;
    }
    unsafe { out_pending.write(ptr::null_mut()) };
    let identity = match valid_identity(identity) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let host = match valid_host(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let (mut time, clock_failed) = match make_time_policy(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut rng = match make_rng(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let sign_failed = Arc::new(AtomicBool::new(false));
    let pending = match begin(
        &CallbackIdentity(identity, Arc::clone(&sign_failed)),
        &mut time,
        &mut rng,
    ) {
        Ok(value) => value,
        Err(_) if clock_failed.load(Ordering::Acquire) || sign_failed.load(Ordering::Acquire) => {
            return VG_CALLBACK_FAILED
        }
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    if clock_failed.load(Ordering::Acquire) {
        return VG_CALLBACK_FAILED;
    }
    let handle = Box::new(VgPendingHandshake {
        pending: Some(pending),
        time,
        clock_failed,
        host: StoredHostCallbacks::from(host),
    });
    unsafe { out_pending.write(Box::into_raw(handle)) };
    VG_OK
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_pending_hello(
    pending: *const VgPendingHandshake,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    if pending.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &*pending };
    let Some(pending) = handle.pending.as_ref() else {
        return VG_INVALID_ARGUMENT;
    };
    let frame = match encode_hello_frame(pending.hello()) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    unsafe { crate::write_output(&frame, output, output_capacity, out_len) }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_pending_free(pending: *mut VgPendingHandshake) {
    if !pending.is_null() {
        drop(unsafe { Box::from_raw(pending) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_accept_hello(
    identity: *const VgIdentityCallbacks,
    host: *const VgHostCallbacks,
    hello_frame: *const u8,
    hello_frame_len: usize,
    response_output: *mut u8,
    response_capacity: usize,
    response_out_len: *mut usize,
    out_session: *mut *mut VgSession,
) -> i32 {
    if response_out_len.is_null() || out_session.is_null() {
        return VG_NULL_POINTER;
    }
    unsafe {
        response_out_len.write(RESPONSE_FRAME_BYTES);
        out_session.write(ptr::null_mut());
    }
    if response_capacity < RESPONSE_FRAME_BYTES {
        return VG_BUFFER_TOO_SMALL;
    }
    if response_output.is_null() {
        return VG_NULL_POINTER;
    }
    let identity = match valid_identity(identity) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let host = match valid_host(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if hello_frame.is_null() || hello_frame_len > MAX_PACKET_BYTES {
        return VG_INVALID_ARGUMENT;
    }
    let bytes = unsafe { std::slice::from_raw_parts(hello_frame, hello_frame_len) };
    let hello = match decode_hello_frame(bytes) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    let (mut time, clock_failed) = match make_time_policy(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut rng = match make_rng(host) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut replay = CallbackReplay(host);
    let sign_failed = Arc::new(AtomicBool::new(false));
    let result = match accept(
        &hello,
        &CallbackIdentity(identity, Arc::clone(&sign_failed)),
        &CallbackTrust(host),
        &mut replay,
        &mut time,
        &mut rng,
    ) {
        Ok(value) => value,
        Err(_) if clock_failed.load(Ordering::Acquire) || sign_failed.load(Ordering::Acquire) => {
            return VG_CALLBACK_FAILED
        }
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    if clock_failed.load(Ordering::Acquire) || sign_failed.load(Ordering::Acquire) {
        return VG_CALLBACK_FAILED;
    }
    let response = match encode_response_frame(&result.response) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    if response.len() > response_capacity {
        return VG_BUFFER_TOO_SMALL;
    }
    unsafe { ptr::copy_nonoverlapping(response.as_ptr(), response_output, response.len()) };
    unsafe { response_out_len.write(response.len()) };
    let handle = Box::new(VgSession {
        inner: result.session,
        role: Role::Responder,
        traffic_enabled: false,
    });
    unsafe { out_session.write(Box::into_raw(handle)) };
    VG_OK
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_pending_complete(
    pending: *mut VgPendingHandshake,
    response_frame: *const u8,
    response_frame_len: usize,
    out_session: *mut *mut VgSession,
    initiator_confirmation_out: *mut u8,
) -> i32 {
    if pending.is_null() || out_session.is_null() || initiator_confirmation_out.is_null() {
        return VG_NULL_POINTER;
    }
    unsafe { out_session.write(ptr::null_mut()) };
    if response_frame.is_null() || response_frame_len > MAX_PACKET_BYTES {
        return VG_INVALID_ARGUMENT;
    }
    let handle = unsafe { &mut *pending };
    let Some(pending_handshake) = handle.pending.take() else {
        return VG_INVALID_ARGUMENT;
    };
    let response = match decode_response_frame(unsafe {
        std::slice::from_raw_parts(response_frame, response_frame_len)
    }) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    let session = match pending_handshake.complete(
        &response,
        &CallbackTrust(handle.host.as_abi()),
        &mut handle.time,
    ) {
        Ok(value) if !handle.clock_failed.load(Ordering::Acquire) => value,
        Err(_) if handle.clock_failed.load(Ordering::Acquire) => return VG_CALLBACK_FAILED,
        Err(_) => return VG_INVALID_ARGUMENT,
        Ok(_) => return VG_CALLBACK_FAILED,
    };
    let mut session = session;
    let proof = match session.create_initiator_key_confirmation() {
        Ok(value) => value,
        Err(_) => return VG_INVALID_ARGUMENT,
    };
    unsafe { ptr::copy_nonoverlapping(proof.as_ptr(), initiator_confirmation_out, proof.len()) };
    let result = Box::new(VgSession {
        inner: session,
        role: Role::Initiator,
        traffic_enabled: false,
    });
    unsafe { out_session.write(Box::into_raw(result)) };
    VG_OK
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_accept_initiator_confirmation(
    session: *mut VgSession,
    proof: *const u8,
    responder_proof_out: *mut u8,
) -> i32 {
    if session.is_null() || proof.is_null() || responder_proof_out.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if handle.role != Role::Responder || handle.traffic_enabled {
        return VG_INVALID_ARGUMENT;
    }
    let proof = unsafe { std::slice::from_raw_parts(proof, VG_SESSION_KEY_BYTES) };
    match handle.inner.accept_initiator_key_confirmation(proof) {
        Ok(response) => {
            unsafe {
                ptr::copy_nonoverlapping(response.as_ptr(), responder_proof_out, response.len())
            };
            VG_OK
        }
        Err(_) => VG_INVALID_ARGUMENT,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_accept_responder_confirmation(
    session: *mut VgSession,
    proof: *const u8,
    initiator_ack_out: *mut u8,
) -> i32 {
    if session.is_null() || proof.is_null() || initiator_ack_out.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if handle.role != Role::Initiator || handle.traffic_enabled {
        return VG_INVALID_ARGUMENT;
    }
    let proof = unsafe { std::slice::from_raw_parts(proof, VG_SESSION_KEY_BYTES) };
    match handle.inner.accept_responder_key_confirmation(proof) {
        Ok(ack) => {
            unsafe { ptr::copy_nonoverlapping(ack.as_ptr(), initiator_ack_out, ack.len()) };
            // The initiator must call mark_confirmation_sent only after the
            // transport reports delivery of this acknowledgement.
            VG_OK
        }
        Err(_) => VG_INVALID_ARGUMENT,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_mark_confirmation_sent(session: *mut VgSession) -> i32 {
    if session.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if handle.role != Role::Initiator || !handle.inner.is_confirmed() {
        return VG_INVALID_ARGUMENT;
    }
    handle.traffic_enabled = true;
    VG_OK
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_accept_confirmation_ack(
    session: *mut VgSession,
    proof: *const u8,
) -> i32 {
    if session.is_null() || proof.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if handle.role != Role::Responder || handle.traffic_enabled {
        return VG_INVALID_ARGUMENT;
    }
    let proof = unsafe { std::slice::from_raw_parts(proof, VG_SESSION_KEY_BYTES) };
    match handle.inner.accept_initiator_key_confirmation_ack(proof) {
        Ok(()) => {
            handle.traffic_enabled = true;
            VG_OK
        }
        Err(_) => VG_INVALID_ARGUMENT,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_encrypt(
    session: *mut VgSession,
    plaintext: *const u8,
    plaintext_len: usize,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    if session.is_null() || out_len.is_null() {
        return VG_NULL_POINTER;
    }
    if plaintext_len > MAX_PLAINTEXT_BYTES {
        return VG_INVALID_ARGUMENT;
    }
    let required = 9 + plaintext_len + 16;
    unsafe { out_len.write(required) };
    if output_capacity < required {
        return VG_BUFFER_TOO_SMALL;
    }
    if output.is_null() || (plaintext_len > 0 && plaintext.is_null()) {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if !handle.traffic_enabled {
        return VG_INVALID_ARGUMENT;
    }
    let bytes = if plaintext_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) }
    };
    match handle.inner.encrypt(bytes) {
        Ok(packet) => {
            unsafe { ptr::copy_nonoverlapping(packet.as_ptr(), output, packet.len()) };
            unsafe { out_len.write(packet.len()) };
            VG_OK
        }
        Err(_) => VG_INVALID_ARGUMENT,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_decrypt(
    session: *mut VgSession,
    packet: *const u8,
    packet_len: usize,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    if session.is_null() || out_len.is_null() || packet.is_null() {
        return VG_NULL_POINTER;
    }
    if !(25..=MAX_PACKET_BYTES).contains(&packet_len) {
        return VG_INVALID_ARGUMENT;
    }
    let required = packet_len - 25;
    unsafe { out_len.write(required) };
    if output_capacity < required {
        return VG_BUFFER_TOO_SMALL;
    }
    if required > 0 && output.is_null() {
        return VG_NULL_POINTER;
    }
    let handle = unsafe { &mut *session };
    if !handle.traffic_enabled {
        return VG_INVALID_ARGUMENT;
    }
    let bytes = unsafe { std::slice::from_raw_parts(packet, packet_len) };
    match handle.inner.decrypt(bytes) {
        Ok(plaintext) => {
            if !plaintext.is_empty() {
                unsafe { ptr::copy_nonoverlapping(plaintext.as_ptr(), output, plaintext.len()) };
            }
            unsafe { out_len.write(plaintext.len()) };
            VG_OK
        }
        Err(_) => VG_INVALID_ARGUMENT,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_close(session: *mut VgSession) {
    if !session.is_null() {
        let handle = unsafe { &mut *session };
        handle.inner.close();
        handle.traffic_enabled = false;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vanguard_session_free(session: *mut VgSession) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};
    use std::collections::HashSet;

    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    const HELLO_FRAME_LEN: usize = 217;
    const RESPONSE_FRAME_LEN: usize = 241;

    struct TestHost {
        signing_key: SigningKey,
        rng: ChaCha20Rng,
        replay_claims: HashSet<([u8; 16], [u8; 32])>,
        now_ms: u64,
    }

    impl TestHost {
        fn new(identity_seed: [u8; 32], random_seed: [u8; 32]) -> Self {
            Self {
                signing_key: SigningKey::from_bytes(&identity_seed),
                rng: ChaCha20Rng::from_seed(random_seed),
                replay_claims: HashSet::new(),
                now_ms: 1_000_000,
            }
        }

        fn public_key_spki(&self) -> [u8; VG_SESSION_IDENTITY_KEY_BYTES] {
            let mut output = [0_u8; VG_SESSION_IDENTITY_KEY_BYTES];
            output[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
            output[12..].copy_from_slice(&self.signing_key.verifying_key().to_bytes());
            output
        }
    }

    unsafe extern "C" fn sign(
        context: *mut c_void,
        message: *const u8,
        message_len: usize,
        signature_out: *mut u8,
    ) -> i32 {
        if context.is_null() || signature_out.is_null() || (message_len > 0 && message.is_null()) {
            return VG_NULL_POINTER;
        }
        let host = unsafe { &*(context.cast::<TestHost>()) };
        let message = if message_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(message, message_len) }
        };
        let signature = host.signing_key.sign(message).to_bytes();
        unsafe { ptr::copy_nonoverlapping(signature.as_ptr(), signature_out, signature.len()) };
        VG_OK
    }

    unsafe extern "C" fn clock(context: *mut c_void, output: *mut u64) -> i32 {
        if context.is_null() || output.is_null() {
            return VG_NULL_POINTER;
        }
        let host = unsafe { &*(context.cast::<TestHost>()) };
        unsafe { output.write(host.now_ms) };
        VG_OK
    }

    unsafe extern "C" fn random(context: *mut c_void, output: *mut u8, output_len: usize) -> i32 {
        if context.is_null() || (output_len > 0 && output.is_null()) {
            return VG_NULL_POINTER;
        }
        let host = unsafe { &mut *(context.cast::<TestHost>()) };
        if output_len > 0 {
            let output = unsafe { std::slice::from_raw_parts_mut(output, output_len) };
            host.rng.fill_bytes(output);
        }
        VG_OK
    }

    unsafe extern "C" fn is_trusted(context: *mut c_void, _key: *const u8) -> u8 {
        if context.is_null() {
            0
        } else {
            1
        }
    }

    unsafe extern "C" fn claim_replay(
        context: *mut c_void,
        session_id: *const u8,
        nonce: *const u8,
        _retention_ms: u64,
    ) -> u8 {
        if context.is_null() || session_id.is_null() || nonce.is_null() {
            return 0;
        }
        let host = unsafe { &mut *(context.cast::<TestHost>()) };
        let mut id = [0_u8; 16];
        let mut initiator_nonce = [0_u8; 32];
        unsafe {
            ptr::copy_nonoverlapping(session_id, id.as_mut_ptr(), id.len());
            ptr::copy_nonoverlapping(nonce, initiator_nonce.as_mut_ptr(), initiator_nonce.len());
        }
        u8::from(host.replay_claims.insert((id, initiator_nonce)))
    }

    fn callbacks(host: &mut TestHost) -> (VgIdentityCallbacks, VgHostCallbacks) {
        let context = (host as *mut TestHost).cast::<c_void>();
        (
            VgIdentityCallbacks {
                context,
                public_key_spki: host.public_key_spki(),
                sign: Some(sign),
            },
            VgHostCallbacks {
                context,
                clock: Some(clock),
                random: Some(random),
                is_trusted: Some(is_trusted),
                claim_replay: Some(claim_replay),
            },
        )
    }

    #[test]
    fn opaque_c_handles_are_send_for_serialized_native_thread_handoffs() {
        fn assert_send<T: Send>() {}
        assert_send::<VgPendingHandshake>();
        assert_send::<VgSession>();
    }

    #[test]
    fn opaque_c_handles_complete_handshake_and_gate_traffic() {
        let mut initiator_host = TestHost::new([0x11; 32], [0x31; 32]);
        let mut responder_host = TestHost::new([0x22; 32], [0x42; 32]);
        let (initiator_identity, initiator_callbacks) = callbacks(&mut initiator_host);
        let (responder_identity, responder_callbacks) = callbacks(&mut responder_host);

        let mut pending = ptr::null_mut();
        assert_eq!(
            unsafe {
                vanguard_session_begin(&initiator_identity, &initiator_callbacks, &mut pending)
            },
            VG_OK
        );
        assert!(!pending.is_null());

        let mut hello = [0_u8; HELLO_FRAME_LEN];
        let mut hello_len = 0;
        assert_eq!(
            unsafe {
                vanguard_session_pending_hello(
                    pending,
                    hello.as_mut_ptr(),
                    hello.len(),
                    &mut hello_len,
                )
            },
            VG_OK
        );
        assert_eq!(hello_len, HELLO_FRAME_LEN);

        let mut response = [0_u8; RESPONSE_FRAME_LEN];
        let mut response_len = 0;
        let mut responder = ptr::null_mut();
        assert_eq!(
            unsafe {
                vanguard_session_accept_hello(
                    &responder_identity,
                    &responder_callbacks,
                    hello.as_ptr(),
                    hello_len,
                    response.as_mut_ptr(),
                    response.len(),
                    &mut response_len,
                    &mut responder,
                )
            },
            VG_OK
        );
        assert_eq!(response_len, RESPONSE_FRAME_LEN);
        assert!(!responder.is_null());

        let mut initiator = ptr::null_mut();
        let mut initiator_proof = [0_u8; VG_SESSION_KEY_BYTES];
        assert_eq!(
            unsafe {
                vanguard_session_pending_complete(
                    pending,
                    response.as_ptr(),
                    response_len,
                    &mut initiator,
                    initiator_proof.as_mut_ptr(),
                )
            },
            VG_OK
        );
        assert!(!initiator.is_null());

        let mut responder_proof = [0_u8; VG_SESSION_KEY_BYTES];
        assert_eq!(
            unsafe {
                vanguard_session_accept_initiator_confirmation(
                    responder,
                    initiator_proof.as_ptr(),
                    responder_proof.as_mut_ptr(),
                )
            },
            VG_OK
        );

        let mut acknowledgement = [0_u8; VG_SESSION_KEY_BYTES];
        assert_eq!(
            unsafe {
                vanguard_session_accept_responder_confirmation(
                    initiator,
                    responder_proof.as_ptr(),
                    acknowledgement.as_mut_ptr(),
                )
            },
            VG_OK
        );

        let plaintext = *b"hello";
        let mut packet = [0_u8; 64];
        let mut packet_len = 0;
        assert_eq!(
            unsafe {
                vanguard_session_encrypt(
                    initiator,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    packet.as_mut_ptr(),
                    packet.len(),
                    &mut packet_len,
                )
            },
            VG_INVALID_ARGUMENT,
            "initiator traffic must remain disabled before transport delivery"
        );

        assert_eq!(
            unsafe { vanguard_session_mark_confirmation_sent(initiator) },
            VG_OK
        );
        assert_eq!(
            unsafe {
                vanguard_session_accept_confirmation_ack(responder, acknowledgement.as_ptr())
            },
            VG_OK
        );

        let mut too_small = [0_u8; 1];
        assert_eq!(
            unsafe {
                vanguard_session_encrypt(
                    initiator,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    too_small.as_mut_ptr(),
                    too_small.len(),
                    &mut packet_len,
                )
            },
            VG_BUFFER_TOO_SMALL
        );
        assert_eq!(
            unsafe {
                vanguard_session_encrypt(
                    initiator,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    packet.as_mut_ptr(),
                    packet.len(),
                    &mut packet_len,
                )
            },
            VG_OK
        );
        assert_eq!(u64::from_be_bytes(packet[1..9].try_into().unwrap()), 0);

        let mut too_small_plaintext = [0_u8; 4];
        let mut recovered_len = 0;
        assert_eq!(
            unsafe {
                vanguard_session_decrypt(
                    responder,
                    packet.as_ptr(),
                    packet_len,
                    too_small_plaintext.as_mut_ptr(),
                    too_small_plaintext.len(),
                    &mut recovered_len,
                )
            },
            VG_BUFFER_TOO_SMALL
        );
        let mut recovered = [0_u8; 5];
        assert_eq!(
            unsafe {
                vanguard_session_decrypt(
                    responder,
                    packet.as_ptr(),
                    packet_len,
                    recovered.as_mut_ptr(),
                    recovered.len(),
                    &mut recovered_len,
                )
            },
            VG_OK
        );
        assert_eq!(&recovered, &plaintext);

        let reply = *b"world";
        let mut reply_packet = [0_u8; 64];
        let mut reply_len = 0;
        assert_eq!(
            unsafe {
                vanguard_session_encrypt(
                    responder,
                    reply.as_ptr(),
                    reply.len(),
                    reply_packet.as_mut_ptr(),
                    reply_packet.len(),
                    &mut reply_len,
                )
            },
            VG_OK
        );
        let mut reply_output = [0_u8; 5];
        assert_eq!(
            unsafe {
                vanguard_session_decrypt(
                    initiator,
                    reply_packet.as_ptr(),
                    reply_len,
                    reply_output.as_mut_ptr(),
                    reply_output.len(),
                    &mut recovered_len,
                )
            },
            VG_OK
        );
        assert_eq!(&reply_output, &reply);

        unsafe {
            vanguard_session_pending_free(pending);
            vanguard_session_free(initiator);
            vanguard_session_free(responder);
        }
    }
}
