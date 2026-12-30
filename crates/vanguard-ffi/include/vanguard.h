#ifndef VANGUARD_H
#define VANGUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VANGUARD_ABI_VERSION 1u

typedef int32_t VgStatus;
enum {
    VG_OK = 0,
    VG_INVALID_ARGUMENT = 1,
    VG_NULL_POINTER = 2,
    VG_INPUT_TOO_LARGE = 3,
    VG_INVALID_UTF8 = 4,
    VG_INVALID_JSON = 5,
    VG_INVALID_PROTOCOL = 6,
    VG_INVALID_FRAME = 7,
    VG_BUFFER_TOO_SMALL = 8,
    VG_INVALID_REGISTRY = 9,
    VG_CALLBACK_FAILED = 10
};


/* Host-owned callbacks. Identity context is borrowed during the call. For an
 * initiator, host context remains borrowed by the pending handle until complete/free. */
typedef struct VgIdentityCallbacks {
    void *context;
    uint8_t public_key_spki[44];
    VgStatus (*sign)(void *context, const uint8_t *message, size_t message_len,
                     uint8_t signature_out[64]);
} VgIdentityCallbacks;

typedef struct VgHostCallbacks {
    void *context;
    VgStatus (*clock)(void *context, uint64_t *epoch_ms_out);
    VgStatus (*random)(void *context, uint8_t *output, size_t output_len);
    uint8_t (*is_trusted)(void *context, const uint8_t public_key_spki[44]);
    uint8_t (*claim_replay)(void *context, const uint8_t session_id[16],
                            const uint8_t initiator_nonce[32],
                            uint64_t minimum_retention_ms);
} VgHostCallbacks;

typedef struct VgPendingHandshake VgPendingHandshake;
typedef struct VgSession VgSession;

/* Two-pass output: call with output=NULL/capacity=0 to obtain out_len. */
uint32_t vanguard_abi_version(void);
VgStatus vanguard_protocol_canonicalize_payload(
    const uint8_t *input, size_t input_len,
    uint8_t *output, size_t output_capacity, size_t *out_len);

/* message must already be the exact canonical protocol-v1 unsigned message. */
VgStatus vanguard_protocol_event_id(
    const uint8_t *message, size_t message_len,
    uint8_t *output, size_t output_capacity, size_t *out_len);

VgStatus vanguard_protocol_verify_event_json(
    const uint8_t *event_json, size_t event_json_len, uint64_t now_epoch_ms);

VgStatus vanguard_wire_encode_frame(
    const uint8_t *payload, size_t payload_len,
    uint8_t *output, size_t output_capacity, size_t *out_len);

/* Returns offsets into input; no Rust-owned pointer crosses the ABI. */
VgStatus vanguard_wire_decode_frame_prefix(
    const uint8_t *input, size_t input_len,
    size_t *payload_offset, size_t *payload_len, size_t *consumed);

VgStatus vanguard_trust_verify_snapshot(
    const uint8_t *snapshot_json, size_t snapshot_json_len,
    const uint8_t *pinned_server_key, size_t pinned_server_key_len,
    const uint8_t *expected_campus_id, size_t expected_campus_id_len,
    uint64_t now_epoch_ms, uint64_t max_snapshot_age_ms,
    uint64_t allowed_clock_skew_ms, uint64_t *out_sequence);


/* Peer-session v2. Identity signing, clock, entropy, trust and replay state
 * are delegated to host callbacks. */
VgStatus vanguard_session_begin(const VgIdentityCallbacks *identity,
                                const VgHostCallbacks *host,
                                VgPendingHandshake **out_pending);
VgStatus vanguard_session_pending_hello(const VgPendingHandshake *pending,
                                        uint8_t *output, size_t output_capacity,
                                        size_t *out_len);
void vanguard_session_pending_free(VgPendingHandshake *pending);
VgStatus vanguard_session_accept_hello(const VgIdentityCallbacks *identity,
                                       const VgHostCallbacks *host,
                                       const uint8_t *hello_frame, size_t hello_frame_len,
                                       uint8_t *response_output, size_t response_capacity,
                                       size_t *response_out_len, VgSession **out_session);
VgStatus vanguard_session_pending_complete(VgPendingHandshake *pending,
                                           const uint8_t *response_frame,
                                           size_t response_frame_len,
                                           VgSession **out_session,
                                           uint8_t initiator_confirmation_out[32]);
VgStatus vanguard_session_accept_initiator_confirmation(
    VgSession *session, const uint8_t proof[32], uint8_t responder_proof_out[32]);
VgStatus vanguard_session_accept_responder_confirmation(
    VgSession *session, const uint8_t proof[32], uint8_t initiator_ack_out[32]);
/* Call only after the transport confirms delivery of initiator_ack_out. */
VgStatus vanguard_session_mark_confirmation_sent(VgSession *session);
VgStatus vanguard_session_accept_confirmation_ack(VgSession *session,
                                                   const uint8_t proof[32]);
VgStatus vanguard_session_encrypt(VgSession *session,
                                  const uint8_t *plaintext, size_t plaintext_len,
                                  uint8_t *output, size_t output_capacity,
                                  size_t *out_len);
VgStatus vanguard_session_decrypt(VgSession *session,
                                  const uint8_t *packet, size_t packet_len,
                                  uint8_t *output, size_t output_capacity,
                                  size_t *out_len);
void vanguard_session_close(VgSession *session);
void vanguard_session_free(VgSession *session);

#ifdef __cplusplus
}
#endif
#endif
