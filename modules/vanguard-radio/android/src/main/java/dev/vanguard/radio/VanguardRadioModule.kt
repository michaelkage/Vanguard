package dev.vanguard.radio

import android.Manifest
import android.app.Activity
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceInfo
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceRequest
import android.os.Build
import android.os.ParcelUuid
import android.util.Base64
import expo.modules.kotlin.Promise
import expo.modules.kotlin.functions.Coroutine
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Native Android Bluetooth Classic (secure RFCOMM) and Wi-Fi Direct transports.
 *
 * These transports carry opaque Vanguard frames only. A socket is not an
 * authenticated Vanguard peer; the app must run the signed peer handshake.
 */
class VanguardRadioModule : Module() {
  private val io: ExecutorService = Executors.newCachedThreadPool()
  private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
  private val connections = ConcurrentHashMap<String, RadioConnection>()
  private val pending = ConcurrentHashMap<String, PendingConnection>()
  private val bluetoothPeers = ConcurrentHashMap<String, BluetoothDevice>()
  private val bluetoothAdvertisedPeers: MutableSet<String> = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
  private val wifiPeers = ConcurrentHashMap<String, WifiP2pDevice>()
  private val lock = Any()

  private var bluetoothAdapter: BluetoothAdapter? = null
  @Volatile private var bluetoothServer: BluetoothServerSocket? = null
  private var bluetoothDiscoveryReceiver: BroadcastReceiver? = null
  private var wifiManager: WifiP2pManager? = null
  private var wifiChannel: WifiP2pManager.Channel? = null
  private var wifiReceiver: BroadcastReceiver? = null
  private var wifiReceiverRegistered = false
  @Volatile private var wifiServer: ServerSocket? = null
  @Volatile private var requestedWifiPeerId: String? = null
  @Volatile private var wifiGroupFormed = false
  @Volatile private var wifiServiceRequestPending = false
  private var wifiServiceRequest: WifiP2pDnsSdServiceRequest? = null
  private var wifiLocalService: WifiP2pDnsSdServiceInfo? = null
  private val wifiServiceNames = ConcurrentHashMap<String, String>()
  private val wifiServiceTxtRecords = ConcurrentHashMap<String, Map<String, String>>()
  private val wifiAdvertisedPeers: MutableSet<String> = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
  @Volatile private var closed = false
  private var discoverabilityPromise: Promise? = null

  override fun definition() = ModuleDefinition {
    Name("VanguardRadio")
    Events(
      "onPeerFound",
      "onPeerLost",
      "onConnectionRequest",
      "onConnectionStateChanged",
      "onBytesReceived",
      "onTransportError",
      "onTransportStateChanged"
    )

    AsyncFunction("getMissingPermissions") { transport: String? ->
      missingPermissions(requireContext(), transport ?: "all")
    }

    AsyncFunction("startBluetoothDiscovery") Coroutine {
      withContext(Dispatchers.IO) { startBluetoothDiscovery() }
    }

    AsyncFunction("startBluetoothServer") Coroutine {
      withContext(Dispatchers.IO) { startBluetoothServer() }
    }

    AsyncFunction("requestBluetoothDiscoverable") { durationSeconds: Int, promise: Promise ->
      require(durationSeconds in 60..3600) { "Discoverability duration must be 60-3600 seconds" }
      if (Build.VERSION.SDK_INT >= 31) requirePermission(Manifest.permission.BLUETOOTH_ADVERTISE)
      val activity = appContext.currentActivity ?: error("An active Activity is required to request Bluetooth discoverability")
      synchronized(lock) {
        check(discoverabilityPromise == null) { "A Bluetooth discoverability request is already pending" }
        discoverabilityPromise = promise
      }
      val intent = Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE)
        .putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, durationSeconds)
      activity.runOnUiThread {
        try {
          activity.startActivityForResult(intent, DISCOVERABILITY_REQUEST_CODE)
        } catch (error: Exception) {
          synchronized(lock) { discoverabilityPromise = null }
          promise.reject("ERR_BLUETOOTH_DISCOVERABILITY", error.message, error)
        }
      }
    }

    OnActivityResult { _, payload ->
      if (payload.requestCode == DISCOVERABILITY_REQUEST_CODE) {
        val promise = synchronized(lock) {
          discoverabilityPromise.also { discoverabilityPromise = null }
        }
        if (payload.resultCode == Activity.RESULT_OK) {
          promise?.resolve(true)
        } else {
          promise?.reject("ERR_BLUETOOTH_DISCOVERABILITY_DENIED", "Bluetooth discoverability was not approved", null)
        }
      }
    }

    AsyncFunction("connectBluetooth") Coroutine { address: String ->
      withContext(Dispatchers.IO) { connectBluetooth(address) }
    }

    AsyncFunction("stopBluetooth") Coroutine {
      withContext(Dispatchers.IO) { stopBluetooth() }
    }

    AsyncFunction("startWifiDirectAdvertising") { endpointName: String, promise: Promise ->
      try {
        startWifiDirectAdvertising(endpointName, promise)
      } catch (error: Exception) {
        promise.reject("ERR_WIFI_DIRECT_ADVERTISE", error.message, error)
      }
    }

    AsyncFunction("startWifiDirectDiscovery") { promise: Promise ->
      try {
        startWifiDirectDiscovery(promise)
      } catch (error: Exception) {
        promise.reject("ERR_WIFI_DIRECT_DISCOVERY", error.message, error)
      }
    }

    AsyncFunction("connectWifiDirect") { deviceAddress: String ->
      connectWifiDirect(deviceAddress)
    }

    AsyncFunction("stopWifiDirect") Coroutine {
      withContext(Dispatchers.IO) { stopWifiDirect() }
    }

    AsyncFunction("acceptConnection") Coroutine { requestId: String ->
      withContext(Dispatchers.IO) { acceptConnection(requestId) }
    }

    AsyncFunction("rejectConnection") Coroutine { requestId: String ->
      withContext(Dispatchers.IO) { rejectConnection(requestId) }
    }

    AsyncFunction("sendBytes") Coroutine { peerId: String, payloadBase64Url: String ->
      withContext(Dispatchers.IO) { sendBytes(peerId, payloadBase64Url) }
    }

    AsyncFunction("disconnect") Coroutine { peerId: String ->
      withContext(Dispatchers.IO) { disconnect(peerId) }
    }

    AsyncFunction("stopAll") Coroutine {
      withContext(Dispatchers.IO) {
        stopBluetooth()
        stopWifiDirect()
        connections.keys.toList().forEach { disconnect(it) }
        null
      }
    }

    OnDestroy {
      closed = true
      synchronized(lock) { discoverabilityPromise?.reject("ERR_MODULE_DESTROYED", "Radio module was destroyed", null); discoverabilityPromise = null }
      stopBluetooth()
      stopWifiDirect()
      pending.keys.toList().forEach { rejectConnection(it) }
      connections.keys.toList().forEach { disconnect(it) }
      io.shutdownNow()
      timer.shutdownNow()
    }
  }

  private fun requireContext(): Context =
    requireNotNull(appContext.reactContext) { "Vanguard Radio requires an active Android context" }
      .applicationContext

  private fun requirePermission(permission: String) {
    check(requireContext().checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) {
      "Missing Android permission: $permission"
    }
  }

  private fun requireBluetoothPermissions(scan: Boolean = false) {
    if (Build.VERSION.SDK_INT >= 31) {
      requirePermission(Manifest.permission.BLUETOOTH_CONNECT)
      if (scan) requirePermission(Manifest.permission.BLUETOOTH_SCAN)
    } else if (scan && Build.VERSION.SDK_INT >= 23) {
      requirePermission(Manifest.permission.ACCESS_FINE_LOCATION)
    }
  }

  private fun requireWifiPermissions() {
    if (Build.VERSION.SDK_INT >= 33) {
      requirePermission(Manifest.permission.NEARBY_WIFI_DEVICES)
    } else if (Build.VERSION.SDK_INT >= 23) {
      requirePermission(Manifest.permission.ACCESS_FINE_LOCATION)
    }
  }

  private fun adapter(): BluetoothAdapter {
    requireBluetoothPermissions()
    val manager = requireContext().getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    val value = manager.adapter ?: error("Bluetooth is not supported on this device")
    check(value.isEnabled) { "Bluetooth is disabled" }
    bluetoothAdapter = value
    return value
  }

  @SuppressLint("MissingPermission")
  private fun startBluetoothDiscovery() {
    requireBluetoothPermissions(scan = true)
    val value = adapter()
    if (bluetoothDiscoveryReceiver == null) {
      val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
          when (intent.action) {
            BluetoothDevice.ACTION_FOUND -> {
              val device = if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
              } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
              } ?: return
              val address = device.address ?: return
              bluetoothPeers[address] = device
              device.fetchUuidsWithSdp()
            }
            BluetoothDevice.ACTION_UUID -> {
              val device = if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
              } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
              } ?: return
              val uuids = if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableArrayExtra(BluetoothDevice.EXTRA_UUID, ParcelUuid::class.java)
              } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayExtra(BluetoothDevice.EXTRA_UUID)?.filterIsInstance<ParcelUuid>()?.toTypedArray()
              }
              if (uuids?.any { it.uuid == SERVICE_UUID } == true) {
                val address = device.address ?: return
                bluetoothPeers[address] = device
                if (bluetoothAdvertisedPeers.add(address)) {
                  emitPeerFound("bluetooth", address, device.name ?: "Vanguard device")
                }
              }
            }
            BluetoothAdapter.ACTION_DISCOVERY_FINISHED ->
              sendEvent("onTransportStateChanged", mapOf("transport" to "bluetooth", "state" to "discovery_finished"))
          }
        }
      }
      val filter = IntentFilter().apply {
        addAction(BluetoothDevice.ACTION_FOUND)
        addAction(BluetoothDevice.ACTION_UUID)
        addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
      }
      if (Build.VERSION.SDK_INT >= 33) requireContext().registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
      else @Suppress("DEPRECATION") requireContext().registerReceiver(receiver, filter)
      bluetoothDiscoveryReceiver = receiver
    }
    if (value.isDiscovering) value.cancelDiscovery()
    check(value.startDiscovery()) { "Bluetooth discovery could not be started" }
    sendEvent("onTransportStateChanged", mapOf("transport" to "bluetooth", "state" to "discovering"))
  }

  @SuppressLint("MissingPermission")
  private fun startBluetoothServer() {
    requireBluetoothPermissions()
    val value = adapter()
    synchronized(lock) {
      bluetoothServer?.close()
      bluetoothServer = value.listenUsingRfcommWithServiceRecord(SERVICE_NAME, SERVICE_UUID)
    }
    val server = bluetoothServer ?: error("Bluetooth RFCOMM server did not start")
    io.execute {
      while (!closed && bluetoothServer === server) {
        try {
          val socket = server.accept()
          if (socket != null) holdIncoming("bluetooth", socket.remoteDevice.address, socket.remoteDevice.name ?: "Bluetooth device", socket)
        } catch (error: IOException) {
          if (bluetoothServer === server && !closed) emitError("bluetooth_accept_failed", error.message)
          break
        } catch (error: SecurityException) {
          emitError("bluetooth_permission_revoked", error.message)
          break
        }
      }
    }
    sendEvent("onTransportStateChanged", mapOf("transport" to "bluetooth", "state" to "listening"))
  }

  @SuppressLint("MissingPermission")
  private fun connectBluetooth(address: String) {
    requireBluetoothPermissions()
    require(address.matches(Regex("(?i)^[0-9A-F]{2}(:[0-9A-F]{2}){5}$"))) { "Invalid Bluetooth device address" }
    require(address in bluetoothAdvertisedPeers) { "Bluetooth peer does not advertise Vanguard RFCOMM service UUID" }
    val value = adapter()
    if (value.isDiscovering) value.cancelDiscovery()
    val device = bluetoothPeers[address] ?: value.getRemoteDevice(address)
    io.execute {
      var socket: BluetoothSocket? = null
      try {
        socket = device.createRfcommSocketToServiceRecord(SERVICE_UUID)
        socket.connect()
        attachConnection("bluetooth", "bt:${device.address}", device.name ?: "Bluetooth device", socket)
      } catch (error: Exception) {
        try { socket?.close() } catch (_: Exception) {}
        emitError("bluetooth_connect_failed", error.message)
        sendEvent("onConnectionStateChanged", mapOf("transport" to "bluetooth", "peerId" to "bt:${device.address}", "state" to "failed"))
      }
    }
    sendEvent("onConnectionStateChanged", mapOf("transport" to "bluetooth", "peerId" to "bt:$address", "state" to "connecting"))
  }

  private fun stopBluetooth() {
    pending.entries.filter { it.value.transport == "bluetooth" }.forEach { rejectConnection(it.key) }
    try { bluetoothAdapter?.cancelDiscovery() } catch (_: Exception) {}
    try { bluetoothServer?.close() } catch (_: Exception) {}
    bluetoothServer = null
    bluetoothDiscoveryReceiver?.let {
      try { requireContext().unregisterReceiver(it) } catch (_: Exception) {}
    }
    bluetoothDiscoveryReceiver = null
    bluetoothAdvertisedPeers.toList().forEach { address ->
      sendEvent("onPeerLost", mapOf("transport" to "bluetooth", "peerId" to "bt:$address"))
    }
    bluetoothAdvertisedPeers.clear()
    bluetoothPeers.clear()
    connections.values.filter { it.transport == "bluetooth" }.map { it.peerId }.forEach(::disconnect)
    sendEvent("onTransportStateChanged", mapOf("transport" to "bluetooth", "state" to "stopped"))
  }

  private fun wifi(): Pair<WifiP2pManager, WifiP2pManager.Channel> {
    requireWifiPermissions()
    val context = requireContext()
    val manager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
      ?: error("Wi-Fi Direct is not supported on this device")
    return synchronized(lock) {
      if (wifiChannel == null) {
        wifiManager = manager
        wifiChannel = manager.initialize(context, context.mainLooper) {
          emitError("wifi_direct_channel_disconnected", "Wi-Fi Direct channel was disconnected")
        }
      }
      manager to requireNotNull(wifiChannel)
    }
  }

  private fun ensureWifiReceiver(manager: WifiP2pManager, channel: WifiP2pManager.Channel) {
    synchronized(lock) {
      if (wifiReceiverRegistered) return
      val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
          when (intent.action) {
            WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
              val state = intent.getIntExtra(WifiP2pManager.EXTRA_WIFI_STATE, -1)
              sendEvent("onTransportStateChanged", mapOf(
                "transport" to "wifi_direct",
                "state" to if (state == WifiP2pManager.WIFI_P2P_STATE_ENABLED) "enabled" else "disabled"
              ))
            }
            WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
              manager.requestPeers(channel) { list ->
                val present = HashSet<String>()
                list.deviceList.forEach { device ->
                  val address = device.deviceAddress ?: return@forEach
                  present.add(address)
                  wifiPeers[address] = device
                }
                wifiAdvertisedPeers.toList().filter { it !in present }.forEach { address ->
                  if (wifiAdvertisedPeers.remove(address)) {
                    sendEvent("onPeerLost", mapOf("transport" to "wifi_direct", "peerId" to "p2p:$address"))
                  }
                  wifiPeers.remove(address)
                  wifiServiceNames.remove(address)
                  wifiServiceTxtRecords.remove(address)
                }
              }
            }
            WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
              manager.requestConnectionInfo(channel) { info -> handleWifiConnectionInfo(info) }
            }
          }
        }
      }
      val filter = IntentFilter().apply {
        addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
      }
      if (Build.VERSION.SDK_INT >= 33) {
        requireContext().registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
      } else {
        @Suppress("DEPRECATION")
        requireContext().registerReceiver(receiver, filter)
      }
      wifiReceiver = receiver
      wifiReceiverRegistered = true
    }
  }

  private fun startWifiDirectAdvertising(endpointName: String, promise: Promise) {
    val (manager, channel) = wifi()
    ensureWifiReceiver(manager, channel)
    val instanceName = endpointName.trim()
      .replace(Regex("[^A-Za-z0-9 _-]"), "")
      .take(48)
      .ifBlank { "Vanguard" }
    val serviceInfo = WifiP2pDnsSdServiceInfo.newInstance(
      instanceName,
      WIFI_SERVICE_TYPE,
      mapOf("protocol" to "vanguard", "version" to "1", "port" to WIFI_PORT.toString())
    )
    manager.clearLocalServices(channel, object : WifiP2pManager.ActionListener {
      override fun onSuccess() {
        manager.addLocalService(channel, serviceInfo, object : WifiP2pManager.ActionListener {
          override fun onSuccess() {
            synchronized(lock) { wifiLocalService = serviceInfo }
            sendEvent("onTransportStateChanged", mapOf("transport" to "wifi_direct", "state" to "advertising"))
            promise.resolve(null)
          }
          override fun onFailure(reason: Int) {
            promise.reject("ERR_WIFI_DIRECT_ADVERTISE", "addLocalService failed: $reason", null)
          }
        })
      }
      override fun onFailure(reason: Int) {
        promise.reject("ERR_WIFI_DIRECT_ADVERTISE", "clearLocalServices failed: $reason", null)
      }
    })
  }

  private fun startWifiDirectDiscovery(promise: Promise) {
    val (manager, channel) = wifi()
    ensureWifiReceiver(manager, channel)
    manager.setDnsSdResponseListeners(
      channel,
      object : WifiP2pManager.DnsSdServiceResponseListener {
        override fun onDnsSdServiceAvailable(
          instanceName: String,
          registrationType: String,
          sourceDevice: WifiP2pDevice
        ) {
          if (!VanguardRadioDiscovery.matchesServiceType(registrationType)) return
          val address = sourceDevice.deviceAddress ?: return
          wifiPeers[address] = sourceDevice
          wifiServiceNames[address] = instanceName
          emitWifiPeerIfVerified(address)
        }
      },
      object : WifiP2pManager.DnsSdTxtRecordListener {
        override fun onDnsSdTxtRecordAvailable(
          fullDomainName: String,
          txtRecord: Map<String, String>,
          sourceDevice: WifiP2pDevice
        ) {
          val address = sourceDevice.deviceAddress ?: return
          wifiPeers[address] = sourceDevice
          wifiServiceTxtRecords[address] = HashMap(txtRecord)
          emitWifiPeerIfVerified(address)
        }
      }
    )

    val existingRequest = synchronized(lock) { wifiServiceRequest }
    if (existingRequest != null) {
      discoverWifiServices(manager, channel, promise)
      return
    }
    synchronized(lock) {
      check(!wifiServiceRequestPending) { "Wi-Fi Direct service discovery is already being configured" }
      wifiServiceRequestPending = true
    }
    val request = WifiP2pDnsSdServiceRequest.newInstance(WIFI_SERVICE_TYPE)
    try {
      manager.addServiceRequest(channel, request, object : WifiP2pManager.ActionListener {
        override fun onSuccess() {
          synchronized(lock) {
            wifiServiceRequest = request
            wifiServiceRequestPending = false
          }
          discoverWifiServices(manager, channel, promise)
        }
        override fun onFailure(reason: Int) {
          synchronized(lock) { wifiServiceRequestPending = false }
          promise.reject("ERR_WIFI_DIRECT_DISCOVERY", "addServiceRequest failed: $reason", null)
        }
      })
    } catch (error: Exception) {
      synchronized(lock) { wifiServiceRequestPending = false }
      throw error
    }
  }

  private fun discoverWifiServices(
    manager: WifiP2pManager,
    channel: WifiP2pManager.Channel,
    promise: Promise
  ) {
    try {
      manager.discoverServices(channel, object : WifiP2pManager.ActionListener {
        override fun onSuccess() {
          sendEvent("onTransportStateChanged", mapOf("transport" to "wifi_direct", "state" to "discovering"))
          promise.resolve(null)
        }
        override fun onFailure(reason: Int) {
          promise.reject("ERR_WIFI_DIRECT_DISCOVERY", "discoverServices failed: $reason", null)
        }
      })
    } catch (error: Exception) {
      promise.reject("ERR_WIFI_DIRECT_DISCOVERY", error.message, error)
    }
  }

  private fun emitWifiPeerIfVerified(address: String) {
    val name = wifiServiceNames[address] ?: return
    val txt = wifiServiceTxtRecords[address] ?: return
    if (!VanguardRadioDiscovery.matchesTxtRecord(txt)) return
    if (wifiPeers[address] == null) return
    if (wifiAdvertisedPeers.add(address)) emitPeerFound("wifi_direct", address, name)
  }

  private fun connectWifiDirect(deviceAddress: String) {
    val (manager, channel) = wifi()
    require(deviceAddress.matches(Regex("(?i)^[0-9A-F]{2}(:[0-9A-F]{2}){5}$"))) { "Invalid Wi-Fi Direct device address" }
    require(deviceAddress in wifiAdvertisedPeers) { "Wi-Fi Direct peer does not advertise Vanguard service v1" }
    val peer = wifiPeers[deviceAddress] ?: error("Wi-Fi Direct peer is not in the current discovery results")
    val config = WifiP2pConfig().apply { this.deviceAddress = peer.deviceAddress }
    requestedWifiPeerId = "p2p:$deviceAddress"
    manager.connect(channel, config, object : WifiP2pManager.ActionListener {
      override fun onSuccess() {
        sendEvent("onConnectionStateChanged", mapOf("transport" to "wifi_direct", "peerId" to "p2p:$deviceAddress", "state" to "connecting"))
      }
      override fun onFailure(reason: Int) {
        requestedWifiPeerId = null
        emitError("wifi_direct_connect_failed", "WifiP2pManager reason=$reason")
      }
    })
  }

  private fun handleWifiConnectionInfo(info: WifiP2pInfo) {
    if (!info.groupFormed) {
      wifiGroupFormed = false
      closeWifiServer()
      connections.keys.filter { it.startsWith("p2p:") }.forEach { disconnect(it) }
      pending.entries.filter { it.value.transport == "wifi_direct" }.forEach { rejectConnection(it.key) }
      sendEvent("onTransportStateChanged", mapOf("transport" to "wifi_direct", "state" to "disconnected"))
      return
    }
    wifiGroupFormed = true
    if (info.isGroupOwner) {
      startWifiGroupOwnerServer()
    } else {
      val owner = info.groupOwnerAddress ?: run {
        emitError("wifi_direct_missing_group_owner", "Wi-Fi Direct group owner address is unavailable")
        return
      }
      io.execute {
        var lastError: Exception? = null
        repeat(20) { attempt ->
          var socket: Socket? = null
          try {
            if (closed) return@execute
            socket = Socket()
            socket.connect(InetSocketAddress(owner, WIFI_PORT), 2_000)
            val peerId = requestedWifiPeerId ?: "p2p:${owner.hostAddress}"
          attachConnection("wifi_direct", peerId, "Wi-Fi Direct group owner", socket)
          requestedWifiPeerId = null
            return@execute
          } catch (error: Exception) {
            lastError = error
            try { socket?.close() } catch (_: Exception) {}
            if (attempt < 19) Thread.sleep(500)
          }
        }
        emitError("wifi_direct_socket_connect_failed", lastError?.message)
      }
    }
  }

  private fun startWifiGroupOwnerServer() {
    val reservation = synchronized(lock) {
      if (wifiServer?.isClosed == false) return
      ServerSocket().also { wifiServer = it }
    }
    io.execute {
      var server: ServerSocket? = null
      try {
        server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress(WIFI_PORT))
        synchronized(lock) {
          if (wifiServer !== reservation || !wifiGroupFormed || closed) {
            server.close()
            return@execute
          }
          wifiServer = server
        }
        sendEvent("onTransportStateChanged", mapOf("transport" to "wifi_direct", "state" to "group_owner_listening"))
        while (!closed && wifiGroupFormed && wifiServer === server && !server.isClosed) {
          val socket = server.accept()
          val host = socket.inetAddress?.hostAddress ?: "unknown"
          holdIncoming("wifi_direct", host, "Wi-Fi Direct peer", socket)
        }
      } catch (error: Exception) {
        synchronized(lock) {
          if (wifiServer === reservation || wifiServer === server) {
            try { wifiServer?.close() } catch (_: Exception) {}
            wifiServer = null
          }
        }
        if (!closed && wifiGroupFormed) emitError("wifi_direct_accept_failed", error.message)
      } finally {
        synchronized(lock) {
          if (wifiServer === server) wifiServer = null
        }
        try { server?.close() } catch (_: Exception) {}
        try { reservation.close() } catch (_: Exception) {}
      }
    }
  }

  private fun closeWifiServer() {
    synchronized(lock) {
      try { wifiServer?.close() } catch (_: Exception) {}
      wifiServer = null
    }
  }

  private fun stopWifiDirect() {
    wifiGroupFormed = false
    closeWifiServer()
    val manager = wifiManager
    val channel = wifiChannel
    if (manager != null && channel != null) {
      try {
        manager.stopPeerDiscovery(channel, null)
        manager.clearServiceRequests(channel, null)
        manager.clearLocalServices(channel, null)
        manager.removeGroup(channel, null)
      } catch (_: Exception) {}
    }
    val receiver = synchronized(lock) {
      wifiReceiver.also {
        wifiReceiver = null
        wifiReceiverRegistered = false
        wifiServiceRequest = null
        wifiLocalService = null
        wifiServiceRequestPending = false
      }
    }
    receiver?.let {
      try { requireContext().unregisterReceiver(it) } catch (_: Exception) {}
    }
    wifiAdvertisedPeers.toList().forEach { address ->
      sendEvent("onPeerLost", mapOf("transport" to "wifi_direct", "peerId" to "p2p:$address"))
    }
    wifiAdvertisedPeers.clear()
    wifiServiceNames.clear()
    wifiServiceTxtRecords.clear()
    wifiPeers.clear()
    requestedWifiPeerId = null
    pending.entries.filter { it.value.transport == "wifi_direct" }.forEach { rejectConnection(it.key) }
    connections.keys.filter { it.startsWith("p2p:") }.forEach { disconnect(it) }
    sendEvent("onTransportStateChanged", mapOf("transport" to "wifi_direct", "state" to "stopped"))
  }

  private fun holdIncoming(transport: String, remoteAddress: String, name: String, socket: Any) {
    val peerId = if (transport == "bluetooth") "bt:$remoteAddress" else "p2p:$remoteAddress"
    val requestId = UUID.randomUUID().toString()
    val item = PendingConnection(transport, peerId, name, socket)
    val admitted = synchronized(lock) {
      if (closed || pending.size >= MAX_PENDING_CONNECTIONS ||
        (connections.size >= MAX_ACTIVE_CONNECTIONS && !connections.containsKey(peerId)) ||
        pending.values.any { it.peerId == peerId } || connections.containsKey(peerId)) {
        false
      } else {
        pending[requestId] = item
        true
      }
    }
    if (!admitted) {
      closeSocket(socket)
      emitError("radio_connection_capacity", "Incoming radio connection rejected by local capacity or duplicate-peer policy")
      return
    }
    sendEvent("onConnectionRequest", mapOf(
      "requestId" to requestId,
      "transport" to transport,
      "peerId" to peerId,
      "peerName" to name
    ))
    timer.schedule({
      pending.remove(requestId)?.let {
        closeSocket(it.socket)
        sendEvent("onConnectionStateChanged", mapOf("transport" to it.transport, "peerId" to it.peerId, "state" to "approval_timeout"))
      }
    }, APPROVAL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
  }

  private fun acceptConnection(requestId: String) {
    val item = pending.remove(requestId) ?: error("No pending radio connection request")
    attachConnection(item.transport, item.peerId, item.name, item.socket)
  }

  private fun rejectConnection(requestId: String) {
    val item = pending.remove(requestId) ?: return
    closeSocket(item.socket)
    sendEvent("onConnectionStateChanged", mapOf("transport" to item.transport, "peerId" to item.peerId, "state" to "rejected"))
  }

  private fun attachConnection(transport: String, peerId: String, name: String, socket: Any) {
    val connection = RadioConnection(transport, peerId, name, socket)
    val admitted = synchronized(lock) {
      if (closed || (connections.size >= MAX_ACTIVE_CONNECTIONS && !connections.containsKey(peerId))) {
        false
      } else {
        connections.put(peerId, connection)?.let { closeSocket(it.socket) }
        true
      }
    }
    if (!admitted) {
      closeSocket(socket)
      emitError("radio_connection_capacity", "Radio connection rejected by local active-connection limit")
      return
    }
    sendEvent("onConnectionStateChanged", mapOf("transport" to transport, "peerId" to peerId, "peerName" to name, "state" to "connected"))
    io.execute { readLoop(connection) }
  }

  private fun readLoop(connection: RadioConnection) {
    try {
      val input = when (val socket = connection.socket) {
        is BluetoothSocket -> DataInputStream(BufferedInputStream(socket.inputStream))
        is Socket -> DataInputStream(BufferedInputStream(socket.getInputStream()))
        else -> error("Unsupported radio socket")
      }
      while (!closed && connections[connection.peerId] === connection) {
        val payload = RadioFrameCodec.readFrame(input) ?: break
        try {
          sendEvent("onBytesReceived", mapOf(
            "transport" to connection.transport,
            "peerId" to connection.peerId,
            "payloadBase64Url" to encodeUrl(payload),
            "byteLength" to payload.size
          ))
        } finally {
          payload.fill(0)
        }
      }
    } catch (error: Exception) {
      if (!closed) emitError("radio_read_failed", error.message)
    } finally {
      if (connections[connection.peerId] === connection) disconnect(connection.peerId)
    }
  }

  private fun sendBytes(peerId: String, encoded: String): Map<String, Any> {
    val connection = connections[peerId] ?: error("Radio peer is not connected")
    val bytes = decodeUrl(encoded)
    val byteLength = bytes.size
    try {
      synchronized(connection.writeLock) {
        val output = when (val socket = connection.socket) {
          is BluetoothSocket -> DataOutputStream(BufferedOutputStream(socket.outputStream))
          is Socket -> DataOutputStream(BufferedOutputStream(socket.getOutputStream()))
          else -> error("Unsupported radio socket")
        }
        RadioFrameCodec.writeFrame(output, bytes)
      }
    } finally {
      bytes.fill(0)
    }
    return mapOf("queued" to true, "byteLength" to byteLength)
  }

  private fun disconnect(peerId: String) {
    val connection = connections.remove(peerId)
    if (connection != null) {
      closeSocket(connection.socket)
      sendEvent("onConnectionStateChanged", mapOf("transport" to connection.transport, "peerId" to peerId, "state" to "disconnected"))
    }
  }

  private fun closeSocket(socket: Any) {
    try {
      when (socket) {
        is BluetoothSocket -> socket.close()
        is Socket -> socket.close()
      }
    } catch (_: Exception) {}
  }

  private fun missingPermissions(context: Context, transport: String): List<String> {
    require(transport in setOf("all", "bluetooth", "bluetooth_advertise", "bluetooth_connect", "wifi_direct")) { "Unknown radio permission scope" }
    val required = buildList {
      val needsBluetoothScan = transport == "all" || transport == "bluetooth"
      val needsBluetoothConnect = transport in setOf("all", "bluetooth", "bluetooth_advertise", "bluetooth_connect")
      val needsBluetoothAdvertise = transport == "all" || transport == "bluetooth_advertise"
      if (Build.VERSION.SDK_INT >= 31) {
        if (needsBluetoothScan) add(Manifest.permission.BLUETOOTH_SCAN)
        if (needsBluetoothConnect) add(Manifest.permission.BLUETOOTH_CONNECT)
        if (needsBluetoothAdvertise) add(Manifest.permission.BLUETOOTH_ADVERTISE)
      } else if (needsBluetoothScan && Build.VERSION.SDK_INT >= 23) {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
      }
      if (transport == "all" || transport == "wifi_direct") {
        if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.NEARBY_WIFI_DEVICES)
        else if (Build.VERSION.SDK_INT >= 23) add(Manifest.permission.ACCESS_FINE_LOCATION)
      }
    }
    return required.distinct().filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
  }

  private fun emitPeerFound(transport: String, address: String, name: String) {
    val prefix = if (transport == "bluetooth") "bt:" else "p2p:"
    sendEvent("onPeerFound", mapOf("transport" to transport, "peerId" to "$prefix$address", "deviceAddress" to address, "name" to name))
  }

  private fun emitError(code: String, message: String?) {
    sendEvent("onTransportError", mapOf("code" to code, "message" to (message ?: code)))
  }

  private fun encodeUrl(bytes: ByteArray): String =
    Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

  private fun decodeUrl(value: String): ByteArray {
    val maxEncodedLength = ((RadioFrameCodec.MAX_FRAME_BYTES + 2) / 3) * 4
    require(value.isNotEmpty() && value.length <= maxEncodedLength && value.matches(Regex("^[A-Za-z0-9_-]+$"))) {
      "Invalid or oversized base64url payload"
    }
    val bytes = Base64.decode(value, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    if (bytes.size !in 1..RadioFrameCodec.MAX_FRAME_BYTES || encodeUrl(bytes) != value) {
      bytes.fill(0)
      throw IllegalArgumentException("Invalid or non-canonical base64url payload")
    }
    return bytes
  }

  private data class PendingConnection(
    val transport: String,
    val peerId: String,
    val name: String,
    val socket: Any
  )

  private class RadioConnection(
    val transport: String,
    val peerId: String,
    val name: String,
    val socket: Any
  ) {
    val writeLock = Any()
  }

  companion object {
    private const val SERVICE_NAME = "Vanguard Secure Radio"
    private val SERVICE_UUID: UUID = UUID.fromString("a12f5c30-6f2d-4e9b-9f72-5d8f6b2a1c40")
    private const val WIFI_PORT = VanguardRadioDiscovery.TCP_PORT
    private const val WIFI_SERVICE_TYPE = VanguardRadioDiscovery.SERVICE_TYPE
    private const val MAX_PACKET_BYTES = 24 * 1024
    private const val APPROVAL_TIMEOUT_MS = 30_000L
    private const val MAX_PENDING_CONNECTIONS = 16
    private const val MAX_ACTIVE_CONNECTIONS = 32
    private const val DISCOVERABILITY_REQUEST_CODE = 0x5647
  }
}
