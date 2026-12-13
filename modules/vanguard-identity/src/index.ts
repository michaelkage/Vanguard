import { requireNativeModule } from "expo-modules-core";

export interface VanguardDeviceIdentity {
  readonly algorithm: "Ed25519";
  /** Base64url-encoded X.509 SubjectPublicKeyInfo bytes. */
  readonly publicKey: string;
  readonly keyProtection: "android-keystore-wrapped";
}

interface NativeVanguardIdentity {
  getOrCreateIdentity(): Promise<VanguardDeviceIdentity>;
  sign(message: string): Promise<string>;
  signBytes(messageBase64Url: string): Promise<string>;
  verify(publicKey: string, message: string, signature: string): Promise<boolean>;
  verifyBytes(publicKey: string, messageBase64Url: string, signature: string): Promise<boolean>;
  deleteIdentity(): Promise<boolean>;
  configurePeerSessions(campusId: string, maxSnapshotAgeMillis: number): Promise<string>;
  installAuthorRegistrySnapshot(snapshotJson: string): Promise<"INSTALLED" | "UNCHANGED" | "STALE" | "CONFLICT">;
  beginPeerHandshake(): Promise<{ handle: string; hello: string }>;
  acceptPeerHandshakeHello(helloFrame: string): Promise<{ handle: string; response: string }>;
  completePeerHandshake(handle: string, responseFrame: string): Promise<string>;
  acceptPeerKeyConfirmation(handle: string, proof: string): Promise<string>;
  completePeerKeyConfirmation(handle: string, proof: string): Promise<string>;
  markPeerKeyConfirmationSent(handle: string): Promise<void>;
  ackPeerKeyConfirmation(handle: string, acknowledgement: string): Promise<void>;
  encryptPeerPacket(handle: string, plaintext: string): Promise<string>;
  decryptPeerPacket(handle: string, packet: string): Promise<string>;
  cancelPeerHandshake(handle: string): Promise<boolean>;
  closePeerSessions(): Promise<void>;
}

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_SIGNING_MESSAGE_BYTES = 64 * 1024;

/** Encodes opaque bytes without interpreting them as text. */
function encodeBase64Url(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Vanguard signing input must be a Uint8Array");
  }
  if (bytes.byteLength > MAX_SIGNING_MESSAGE_BYTES) {
    throw new RangeError("Vanguard signing input exceeds 64 KiB");
  }

  let encoded = "";
  for (let offset = 0; offset < bytes.length; offset += 3) {
    const remaining = bytes.length - offset;
    const first = bytes[offset]!;
    const second = remaining > 1 ? bytes[offset + 1]! : 0;
    const third = remaining > 2 ? bytes[offset + 2]! : 0;
    encoded += BASE64URL_ALPHABET[first >>> 2];
    encoded += BASE64URL_ALPHABET[((first & 0x03) << 4) | (second >>> 4)];
    if (remaining > 1) {
      encoded += BASE64URL_ALPHABET[((second & 0x0f) << 2) | (third >>> 6)];
    }
    if (remaining > 2) {
      encoded += BASE64URL_ALPHABET[third & 0x3f];
    }
  }
  return encoded;
}


function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw new TypeError("Invalid Vanguard base64url data");
  }
  const output = new Uint8Array(Math.floor((value.length * 6) / 8));
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (const character of value) {
    const index = BASE64URL_ALPHABET.indexOf(character);
    if (index < 0) throw new TypeError("Invalid Vanguard base64url data");
    accumulator = (accumulator << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[offset++] = (accumulator >>> bits) & 0xff;
      accumulator &= (1 << bits) - 1;
    }
  }
  if (bits > 0 && (accumulator & ((1 << bits) - 1)) !== 0) {
    throw new TypeError("Non-canonical Vanguard base64url data");
  }
  return output;
}

const MAX_PEER_PLAINTEXT_BYTES = 24 * 1024 - 1 - 8 - 16;
const NativeIdentity = requireNativeModule<NativeVanguardIdentity>("VanguardIdentity");

export const VanguardIdentity = {
  getOrCreate: (): Promise<VanguardDeviceIdentity> => NativeIdentity.getOrCreateIdentity(),
  sign: (canonicalMessage: string): Promise<string> => NativeIdentity.sign(canonicalMessage),
  /** Signs exact binary input (for example, a protocol transcript) without UTF-8 conversion. */
  signBytes: (message: Uint8Array): Promise<string> =>
    NativeIdentity.signBytes(encodeBase64Url(message)),
  verify: (
    publicKey: string,
    canonicalMessage: string,
    signature: string
  ): Promise<boolean> => NativeIdentity.verify(publicKey, canonicalMessage, signature),
  /** Verifies exact binary input without UTF-8 conversion. */
  verifyBytes: (
    publicKey: string,
    message: Uint8Array,
    signature: string
  ): Promise<boolean> =>
    NativeIdentity.verifyBytes(publicKey, encodeBase64Url(message), signature),
  delete: (): Promise<boolean> => NativeIdentity.deleteIdentity()
};

export const VanguardPeerSessions = {
  /** Configures native trust, persistent clock and replay protection. Returns the local Ed25519 public key. */
  configure: (campusId: string, maxSnapshotAgeMillis: number): Promise<string> =>
    NativeIdentity.configurePeerSessions(campusId, maxSnapshotAgeMillis),
  installAuthorRegistrySnapshot: (snapshotJson: string): Promise<
    "INSTALLED" | "UNCHANGED" | "STALE" | "CONFLICT"
  > => NativeIdentity.installAuthorRegistrySnapshot(snapshotJson),
  begin: (): Promise<{ handle: string; hello: string }> => NativeIdentity.beginPeerHandshake(),
  acceptHello: (helloFrame: string): Promise<{ handle: string; response: string }> =>
    NativeIdentity.acceptPeerHandshakeHello(helloFrame),
  complete: (handle: string, responseFrame: string): Promise<string> =>
    NativeIdentity.completePeerHandshake(handle, responseFrame),
  acceptInitiatorConfirmation: (handle: string, proof: string): Promise<string> =>
    NativeIdentity.acceptPeerKeyConfirmation(handle, proof),
  completeResponderConfirmation: (handle: string, proof: string): Promise<string> =>
    NativeIdentity.completePeerKeyConfirmation(handle, proof),
  /** Call only after the Nearby payload-success callback for the final acknowledgement. */
  markConfirmationSent: (handle: string): Promise<void> =>
    NativeIdentity.markPeerKeyConfirmationSent(handle),
  acceptInitiatorAcknowledgement: (handle: string, acknowledgement: string): Promise<void> =>
    NativeIdentity.ackPeerKeyConfirmation(handle, acknowledgement),
  encrypt: (handle: string, plaintext: Uint8Array): Promise<string> => {
    if (plaintext.byteLength > MAX_PEER_PLAINTEXT_BYTES) {
      throw new RangeError("Vanguard peer plaintext exceeds the protocol packet limit");
    }
    return NativeIdentity.encryptPeerPacket(handle, encodeBase64Url(plaintext));
  },
  decrypt: async (handle: string, packet: string): Promise<Uint8Array> =>
    decodeBase64Url(await NativeIdentity.decryptPeerPacket(handle, packet)),
  cancel: (handle: string): Promise<boolean> => NativeIdentity.cancelPeerHandshake(handle),
  close: (): Promise<void> => NativeIdentity.closePeerSessions()
};
