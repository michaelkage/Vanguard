# Android radio transports

Status: native Bluetooth Classic and Wi-Fi Direct socket implementations are present in `modules/vanguard-radio`. The module and TypeScript adapter compile in CI before being considered device-validated. No physical-device interoperability result is claimed.

## Bluetooth Classic

- Uses Android `BluetoothAdapter` discovery, SDP service-UUID filtering, and secure RFCOMM sockets. Devices are surfaced as Vanguard peers only after their SDP record advertises Vanguard's fixed RFCOMM service UUID.
- Both devices use the same fixed Vanguard RFCOMM service UUID.
- A listening device starts an RFCOMM server socket.
- The app requests temporary system-level discoverability (default five minutes); Android displays its own consent dialog. The native call waits for the Activity result and starts the RFCOMM listener only after the user approves. A decline rejects advertising startup.
- Connecting to an unpaired device can trigger Android's system pairing flow. Pairing is controlled by Android, not silently forced by Vanguard.
- Incoming RFCOMM sockets are held pending an explicit app approval. The request expires after 30 seconds.
- RFCOMM is stream-oriented, so Vanguard adds a four-byte big-endian length prefix to each frame.

## Wi-Fi Direct

- Uses `WifiP2pManager` with DNS-SD service advertisement and discovery. Only devices advertising the Vanguard `_vanguard._tcp` service with protocol version 1 and the expected TCP port are surfaced as Vanguard peers.
- Uses native peer discovery, group negotiation and connection-state callbacks.
- The group owner opens a TCP server socket on port 39417; the other peer connects to the negotiated group-owner address after discovering the Vanguard DNS-SD service.
- The client retries socket connection while the group-owner listener starts.
- The group-owner side surfaces accepted TCP sockets as pending connection requests; app approval is required before the stream is attached.
- Wi-Fi Direct discovery and group formation do not require a wireless router or internet connection. Device/OEM support and Android permission policy still apply.
- Group formation is managed by Android; Vanguard does not promise arbitrary simultaneous Wi-Fi Direct groups.

## Common frame contract

- Both transports deliver opaque byte frames through the same TypeScript adapter.
- Each stream frame is a four-byte big-endian unsigned length followed by the frame bytes.
- Frame payloads are limited to 24 KiB and must be non-empty.
- The transport reports local write/flush completion, not authenticated peer receipt or durable delivery.
- Peer IDs are local transport handles: `bt:<Bluetooth address>` and `p2p:<device address or group-owner address>`. They are not identity keys and must never be used as trust credentials.
- Inbound socket acceptance is explicit and times out after 30 seconds.

## Security boundary

Bluetooth secure RFCOMM provides Android-managed link security after pairing. Wi-Fi Direct's TCP socket is not independently encrypted by this module. Neither radio transport proves campus membership, author identity, or Vanguard session ownership.

The signed Vanguard peer-session protocol must be completed over the transport before application traffic is enabled. Application frames must then be encrypted with the native session manager. The current `AndroidRadioTransport` adapter is intentionally not exposed through a production mesh-session factory yet; it is a raw transport foundation. Do not send direct messages, private profile data, credentials, or other sensitive content over it.

The adapter must eventually connect the peer-session handshake control frames to the transport, bind each local socket endpoint to exactly one authenticated Vanguard identity, and invoke the initiator's final-confirmation delivery gate only after the transport's send-success semantics are verified. Wi-Fi Direct TCP writes and RFCOMM stream flushes alone are not remote-delivery acknowledgements.

## Permissions and platform behavior

The module declares Bluetooth Classic, Bluetooth scan/connect/advertise, Wi-Fi state, network state, internet, location on Android versions that require it, and `NEARBY_WIFI_DEVICES` on Android 13+. Runtime permissions are checked per operation: Bluetooth scanning, Bluetooth connection, Bluetooth discoverability, and Wi-Fi Direct do not unnecessarily request one another's permissions. Concurrent permission prompts are serialized. Bluetooth discoverability is a separate Android system consent prompt and its result is awaited.

Android 17 (API 37) requires `ACCESS_LOCAL_NETWORK` for raw local TCP sockets when the app targets API 37 or higher. Vanguard's Wi-Fi Direct transport uses a local TCP socket, so the target-SDK 37 upgrade must add the manifest declaration and runtime permission flow before that upgrade. Do not request `ACCESS_LOCAL_NETWORK` while targeting API 36 or lower; Android's current guidance says the permission is not required for those target levels. See the [Android local network permission guidance](https://developer.android.com/privacy-and-security/local-network-permission).

Android may suspend background discovery and sockets when the app is backgrounded or the process is reclaimed. Vanguard does not promise continuous background mesh availability. A foreground service and its notification/policy requirements are a separate future design decision.

## Validation still required

- CI compilation, Expo module autolinking, and the native frame-codec JVM tests (fragmented reads, maximum frame, malformed lengths, and truncation).
- Android instrumentation tests for request expiry, teardown, permission revocation, concurrent socket behavior, and DNS-SD/SDP discovery callbacks.
- Two physical Android devices for Bluetooth discovery, pairing, RFCOMM accept/reject, fragmented stream reads, reconnect, and radio toggling.
- Two physical Android devices for Wi-Fi Direct discovery, both group-owner roles, TCP startup races, accept/reject, reconnect, and disconnect cleanup.
- Real-device end-to-end authenticated handshake, key confirmation, encrypted packet exchange and transport-delivery semantics before private application traffic is enabled.
