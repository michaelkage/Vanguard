import { EventEmitter, requireNativeModule } from "expo-modules-core";
import { PermissionsAndroid, Platform } from "react-native";
import type {
  NearbyConnectionRequest,
  NearbyPeer,
  NearbyTransferUpdate,
  NearbyTransport,
  TransportState
} from "./transport";
import type { RadioConnectionRequest, RadioPeer, RadioBytes } from "../../modules/vanguard-radio/src";

type NativeRadio = {
  getMissingPermissions(transport?: "bluetooth" | "wifi_direct" | "all" | "bluetooth_advertise" | "bluetooth_connect"): Promise<string[]>;
  startBluetoothDiscovery(): Promise<void>;
  startBluetoothServer(): Promise<void>;
  requestBluetoothDiscoverable(durationSeconds: number): Promise<boolean>;
  connectBluetooth(address: string): Promise<void>;
  stopBluetooth(): Promise<void>;
  startWifiDirectAdvertising(endpointName: string): Promise<void>;
  startWifiDirectDiscovery(): Promise<void>;
  connectWifiDirect(address: string): Promise<void>;
  stopWifiDirect(): Promise<void>;
  acceptConnection(requestId: string): Promise<void>;
  rejectConnection(requestId: string): Promise<void>;
  sendBytes(peerId: string, payloadBase64Url: string): Promise<{ queued: boolean; byteLength: number }>;
  disconnect(peerId: string): Promise<void>;
  stopAll(): Promise<void>;
};
interface NativeEventEmitter { addListener<T>(eventName: string, listener: (event: T) => void): { remove(): void } }

type Listener<T> = (value: T) => void;

/**
 * Multi-radio Android adapter. Peer IDs are transport-scoped (bt: or p2p:).
 * Bluetooth RFCOMM and Wi-Fi Direct sockets both carry the exact same
 * authenticated Vanguard wire frames; neither transport is itself trusted.
 */
export class AndroidRadioTransport implements NearbyTransport {
  private currentState: TransportState = "idle";
  private advertisingActive = false;
  private discoveryActive = false;
  private readonly peers = new Set<Listener<NearbyPeer>>();
  private readonly peerLost = new Set<Listener<string>>();
  private readonly requests = new Set<Listener<NearbyConnectionRequest>>();
  private readonly payloads = new Set<(deviceId: string, payload: Uint8Array) => void>();
  private readonly transfers = new Set<Listener<NearbyTransferUpdate>>();
  private readonly errors = new Set<Listener<{ code: string; deviceId?: string }>>();
  private readonly pendingRequests = new Map<string, string>();
  private readonly connectedPeers = new Set<string>();
  private permissionQueue: Promise<void> = Promise.resolve();
  private readonly subscriptions: Array<{ remove(): void }>;
  private readonly native: NativeRadio;
  private readonly emitter: NativeEventEmitter;

  constructor() {
    if (Platform.OS !== "android") throw new Error("AndroidRadioTransport is Android-only");
    this.native = requireNativeModule<NativeRadio>("VanguardRadio");
    this.emitter = new EventEmitter(this.native as never) as unknown as NativeEventEmitter;
    this.subscriptions = [
      this.emitter.addListener("onPeerFound", (peer: RadioPeer) => {
        this.peers.forEach(listener => listener({ deviceId: peer.peerId, displayName: peer.name }));
      }),
      this.emitter.addListener("onPeerLost", (event: { peerId: string }) => {
        this.peerLost.forEach(listener => listener(event.peerId));
      }),
      this.emitter.addListener("onConnectionRequest", (request: RadioConnectionRequest) => {
        this.pendingRequests.set(request.peerId, request.requestId);
        this.requests.forEach(listener => listener({
          deviceId: request.peerId,
          displayName: request.peerName,
          authenticationDigits: "",
          isIncomingConnection: true
        }));
      }),
      this.emitter.addListener("onConnectionStateChanged", (event: { peerId: string; state: string }) => {
        if (event.state === "connected") {
          this.connectedPeers.add(event.peerId);
          this.currentState = "connected";
        } else {
          if (["disconnected", "approval_timeout", "rejected", "failed"].includes(event.state)) {
            this.pendingRequests.delete(event.peerId);
          }
          this.connectedPeers.delete(event.peerId);
          if (this.connectedPeers.size === 0 && this.currentState === "connected") {
            this.currentState = this.discoveryActive ? "discovering" : this.advertisingActive ? "advertising" : "idle";
          }
        }
      }),
      this.emitter.addListener("onBytesReceived", (event: RadioBytes) => {
        const bytes = decodeBase64Url(event.payloadBase64Url);
        if (bytes.byteLength !== event.byteLength) {
          bytes.fill(0);
          this.errors.forEach(listener => listener({ code: "radio_payload_length_mismatch", deviceId: event.peerId }));
          return;
        }
        try {
          this.payloads.forEach(listener => listener(event.peerId, bytes.slice()));
        } finally {
          bytes.fill(0);
        }
      }),
      this.emitter.addListener("onTransportError", (event: { code: string; message?: string }) => {
        this.errors.forEach(listener => listener({ code: event.code }));
      }),
      this.emitter.addListener("onTransportStateChanged", (event: { state: string }) => {
        if (event.state === "stopped") {
          this.currentState = this.connectedPeers.size > 0 ? "connected" : this.discoveryActive ? "discovering" : this.advertisingActive ? "advertising" : "idle";
        } else if (event.state === "discovering") {
          this.discoveryActive = true;
          if (this.connectedPeers.size === 0) this.currentState = "discovering";
        } else if (event.state === "advertising" || event.state === "listening" || event.state === "group_owner_listening") {
          this.advertisingActive = true;
          if (this.connectedPeers.size === 0) this.currentState = "advertising";
        }
      })
    ];
  }

  get state(): TransportState { return this.currentState; }

  async startAdvertising(_serviceId: string, endpointName: string): Promise<void> {
    const failures: unknown[] = [];
    let started = 0;
    try {
      await this.ensurePermissions("wifi_direct");
      await this.native.startWifiDirectAdvertising(endpointName);
      started += 1;
    } catch (error) {
      failures.push(error);
      this.errors.forEach(listener => listener({ code: "wifi_direct_advertising_failed" }));
    }
    try {
      await this.ensurePermissions("bluetooth_advertise");
      const discoverable = await this.native.requestBluetoothDiscoverable(300);
      if (!discoverable) throw new Error("Bluetooth discoverability was not approved");
      await this.native.startBluetoothServer();
      started += 1;
    } catch (error) {
      failures.push(error);
      this.errors.forEach(listener => listener({ code: "bluetooth_advertising_failed" }));
    }
    if (started === 0) throw new AggregateError(failures, "Neither Bluetooth nor Wi-Fi Direct advertising could be started");
    this.advertisingActive = true;
    this.currentState = this.connectedPeers.size > 0 ? "connected" : "advertising";
  }

  async startDiscovery(_serviceId: string): Promise<void> {
    const failures: unknown[] = [];
    let started = 0;
    try {
      await this.ensurePermissions("wifi_direct");
      await this.native.startWifiDirectDiscovery();
      started += 1;
    } catch (error) {
      failures.push(error);
      this.errors.forEach(listener => listener({ code: "wifi_direct_discovery_failed" }));
    }
    try {
      await this.ensurePermissions("bluetooth");
      await this.native.startBluetoothDiscovery();
      started += 1;
    } catch (error) {
      failures.push(error);
      this.errors.forEach(listener => listener({ code: "bluetooth_discovery_failed" }));
    }
    if (started === 0) {
      throw new AggregateError(failures, "Bluetooth and Wi-Fi Direct discovery could not be started");
    }
    this.discoveryActive = true;
    this.currentState = this.connectedPeers.size > 0 ? "connected" : "discovering";
  }

  async connect(deviceId: string): Promise<void> {
    const separator = deviceId.indexOf(":");
    if (separator < 0) throw new TypeError("Unknown radio peer ID");
    const transport = deviceId.slice(0, separator);
    const address = deviceId.slice(separator + 1);
    if (transport === "bt") {
      await this.ensurePermissions("bluetooth_connect");
      return this.native.connectBluetooth(address);
    }
    if (transport === "p2p") {
      await this.ensurePermissions("wifi_direct");
      return this.native.connectWifiDirect(address);
    }
    throw new TypeError("Unsupported radio transport");
  }

  async acceptConnection(deviceId: string): Promise<void> {
    const requestId = this.pendingRequests.get(deviceId);
    if (!requestId) throw new Error("No pending radio request for this peer");
    await this.native.acceptConnection(requestId);
    this.pendingRequests.delete(deviceId);
  }

  async rejectConnection(deviceId: string): Promise<void> {
    const requestId = this.pendingRequests.get(deviceId);
    if (!requestId) throw new Error("No pending radio request for this peer");
    await this.native.rejectConnection(requestId);
    this.pendingRequests.delete(deviceId);
  }

  async send(deviceId: string, payload: Uint8Array): Promise<void> {
    if (payload.byteLength < 1 || payload.byteLength > 24 * 1024) throw new RangeError("Radio frame must contain 1-24576 bytes");
    await this.native.sendBytes(deviceId, encodeBase64Url(payload));
  }

  disconnect(deviceId: string): Promise<void> { return this.native.disconnect(deviceId); }

  async stop(): Promise<void> {
    await this.native.stopAll();
    this.pendingRequests.clear();
    this.connectedPeers.clear();
    this.advertisingActive = false;
    this.discoveryActive = false;
    this.currentState = "idle";
  }

  addPeerListener(listener: Listener<NearbyPeer>): () => void { this.peers.add(listener); return () => this.peers.delete(listener); }
  addPeerLostListener(listener: Listener<string>): () => void { this.peerLost.add(listener); return () => this.peerLost.delete(listener); }
  addConnectionRequestListener(listener: Listener<NearbyConnectionRequest>): () => void { this.requests.add(listener); return () => this.requests.delete(listener); }
  addPayloadListener(listener: (deviceId: string, payload: Uint8Array) => void): () => void { this.payloads.add(listener); return () => this.payloads.delete(listener); }
  addTransferListener(listener: Listener<NearbyTransferUpdate>): () => void { this.transfers.add(listener); return () => this.transfers.delete(listener); }
  addErrorListener(listener: Listener<{ code: string; deviceId?: string }>): () => void { this.errors.add(listener); return () => this.errors.delete(listener); }

  dispose(): void {
    this.subscriptions.forEach(subscription => subscription.remove());
    this.peers.clear(); this.peerLost.clear(); this.requests.clear();
    this.payloads.clear(); this.transfers.clear(); this.errors.clear();
    this.pendingRequests.clear();
  }

  private ensurePermissions(scope: "bluetooth" | "wifi_direct" | "bluetooth_advertise" | "bluetooth_connect"): Promise<void> {
    const task = this.permissionQueue.then(async () => {
      const missing = await this.native.getMissingPermissions(scope);
      if (missing.length === 0) return;
      const required = missing as Parameters<typeof PermissionsAndroid.requestMultiple>[0];
      const results = await PermissionsAndroid.requestMultiple(required);
      if (!required.every(permission => results[permission] === PermissionsAndroid.RESULTS.GRANTED)) {
        throw new Error("Android permissions denied for " + scope);
      }
    });
    this.permissionQueue = task.catch(() => undefined);
    return task;
  }
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function decodeBase64Url(value: string): Uint8Array {
  if (value.length < 1 || value.length > 32768 || !/^[A-Za-z0-9_-]+$/.test(value)) throw new TypeError("Invalid or oversized base64url frame");
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));
  const result = Uint8Array.from(binary, char => char.charCodeAt(0));
  if (encodeBase64Url(result) !== value) throw new TypeError("Non-canonical base64url frame");
  return result;
}
