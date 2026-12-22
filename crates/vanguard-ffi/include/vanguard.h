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
    VG_INVALID_REGISTRY = 9
};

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

#ifdef __cplusplus
}
#endif
#endif
