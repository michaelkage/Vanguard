import { EventEmitter, requireNativeModule } from "expo-modules-core";

export type RadioTransport = "bluetooth" | "wifi_direct";
export type RadioPermissionScope = RadioTransport | "all" | "bluetooth_advertise" | "bluetooth_connect";
export interface RadioPeer {
  readonly transport: RadioTransport;
  readonly peerId: string;
  readonly deviceAddress: string;
  readonly name: string;
}
export interface RadioConnectionRequest {
  readonly requestId: string;
  readonly transport: RadioTransport;
  readonly peerId: string;
  readonly peerName: string;
}
export interface RadioBytes {
  readonly transport: RadioTransport;
  readonly peerId: string;
  readonly payloadBase64Url: string;
  readonly byteLength: number;
}
export interface RadioConnectionState {
  readonly transport: RadioTransport;
  readonly peerId: string;
  readonly peerName?: string;
  readonly state: string;
}
export interface RadioError {
  readonly code: string;
  readonly message: string;
}

interface NativeRadioModule {
  getMissingPermissions(transport?: RadioPermissionScope): Promise<string[]>;
  startBluetoothDiscovery(): Promise<void>;
  startBluetoothServer(): Promise<void>;
  requestBluetoothDiscoverable(durationSeconds: number): Promise<boolean>;
  connectBluetooth(address: string): Promise<void>;
  stopBluetooth(): Promise<void>;
  startWifiDirectAdvertising(endpointName: string): Promise<void>;
  startWifiDirectDiscovery(): Promise<void>;
  connectWifiDirect(deviceAddress: string): Promise<void>;
  stopWifiDirect(): Promise<void>;
  acceptConnection(requestId: string): Promise<void>;
  rejectConnection(requestId: string): Promise<void>;
  sendBytes(peerId: string, payloadBase64Url: string): Promise<{ queued: boolean; byteLength: number }>;
  disconnect(peerId: string): Promise<void>;
  stopAll(): Promise<void>;
}

const native = requireNativeModule<NativeRadioModule>("VanguardRadio");
interface NativeEventEmitter { addListener<T>(eventName: string, listener: (event: T) => void): { remove(): void } }
const emitter = new EventEmitter(native as never) as unknown as NativeEventEmitter;

export const VanguardRadio = {
  getMissingPermissions: (transport: RadioPermissionScope = "all") => native.getMissingPermissions(transport),
  startBluetoothDiscovery: () => native.startBluetoothDiscovery(),
  startBluetoothServer: () => native.startBluetoothServer(),
  requestBluetoothDiscoverable: (durationSeconds = 300) => native.requestBluetoothDiscoverable(durationSeconds),
  connectBluetooth: (address: string) => native.connectBluetooth(address),
  stopBluetooth: () => native.stopBluetooth(),
  startWifiDirectAdvertising: (endpointName: string) => native.startWifiDirectAdvertising(endpointName),
  startWifiDirectDiscovery: () => native.startWifiDirectDiscovery(),
  connectWifiDirect: (deviceAddress: string) => native.connectWifiDirect(deviceAddress),
  stopWifiDirect: () => native.stopWifiDirect(),
  acceptConnection: (requestId: string) => native.acceptConnection(requestId),
  rejectConnection: (requestId: string) => native.rejectConnection(requestId),
  sendBytes: (peerId: string, payload: Uint8Array) =>
    native.sendBytes(peerId, encodeBytesBase64Url(payload)),
  disconnect: (peerId: string) => native.disconnect(peerId),
  stopAll: () => native.stopAll(),
  addPeerFoundListener: (listener: (peer: RadioPeer) => void) =>
    emitter.addListener("onPeerFound", listener),
  addPeerLostListener: (listener: (event: { transport: RadioTransport; peerId: string }) => void) =>
    emitter.addListener("onPeerLost", listener),
  addConnectionRequestListener: (listener: (request: RadioConnectionRequest) => void) =>
    emitter.addListener("onConnectionRequest", listener),
  addConnectionStateListener: (listener: (event: RadioConnectionState) => void) =>
    emitter.addListener("onConnectionStateChanged", listener),
  addBytesListener: (listener: (event: RadioBytes) => void) =>
    emitter.addListener("onBytesReceived", listener),
  addErrorListener: (listener: (event: RadioError) => void) =>
    emitter.addListener("onTransportError", listener),
  addTransportStateListener: (listener: (event: { transport: RadioTransport; state: string }) => void) =>
    emitter.addListener("onTransportStateChanged", listener)
};

function encodeBytesBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
