package dev.vanguard.identity

import android.content.Context
import android.os.SystemClock
import android.os.Handler
import android.os.Looper
import android.util.Base64
import dev.vanguard.protocol.AuthenticatedSessionProtocol
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.SecureRandom

/**
 * Native owner of Vanguard's authenticated peer-session state machine.
 *
 * No trust decision, signer, private key, or traffic key is supplied by
 * JavaScript. The only externally visible values are opaque handshake handles
 * and bounded wire frames. Nearby transport integration is intentionally
 * separate and must report successful delivery of the final initiator
 * confirmation before markInitiatorConfirmationSent() is called.
 */
internal class NativePeerHandshakeManager(
  context: Context,
  campusId: String,
  maxRegistrySnapshotAgeMillis: Long
) : AutoCloseable {

  private val appContext = context.applicationContext
  private val clock = NativePersistentEpochClock(appContext)
  private val signer = AndroidProtocolIdentitySigner(appContext)
  private val verifier = AndroidProtocolIdentityVerifier
  private val authorTrust = NativeCampusAuthorTrustPolicy(
    context = appContext,
    campusId = campusId,
    maxSnapshotAgeMillis = maxRegistrySnapshotAgeMillis,
    nowEpochMillis = clock::nowEpochMillis
  )
  private val timePolicy = AuthenticatedSessionProtocol.HandshakeTimePolicy(
    epochMillis = clock::nowEpochMillis
  )
  private val replayGuard = NativeDurableHandshakeReplayGuard(
    context = appContext,
    nowEpochMillis = clock::nowEpochMillis,
    retentionMillis = timePolicy.minimumReplayRetentionMillis,
    capacity = REPLAY_CAPACITY
  )
  private val provider = BouncyCastleProvider()
  private val random = SecureRandom()
  private val entries = LinkedHashMap<String, Entry>()
  private val expiryHandler = Handler(Looper.getMainLooper())
  private val expiryCallbacks = HashMap<String, Runnable>()
  private var closed = false

  sealed class Entry(open val deadlineElapsedMillis: Long) {
    data class InitiatorPending(
      val pending: AuthenticatedSessionProtocol.PendingInitiatorHandshake,
      override val deadlineElapsedMillis: Long
    ) : Entry(deadlineElapsedMillis)

    data class InitiatorAwaitingResponderProof(
      val session: AuthenticatedSessionProtocol.SecurePeerSession,
      override val deadlineElapsedMillis: Long
    ) : Entry(deadlineElapsedMillis)

    data class InitiatorAwaitingConfirmationDelivery(
      val session: AuthenticatedSessionProtocol.SecurePeerSession,
      override val deadlineElapsedMillis: Long
    ) : Entry(deadlineElapsedMillis)

    data class ResponderAwaitingInitiatorProof(
      val session: AuthenticatedSessionProtocol.SecurePeerSession,
      override val deadlineElapsedMillis: Long
    ) : Entry(deadlineElapsedMillis)

    data class ResponderAwaitingInitiatorAck(
      val session: AuthenticatedSessionProtocol.SecurePeerSession,
      override val deadlineElapsedMillis: Long
    ) : Entry(deadlineElapsedMillis)

    data class Active(
      val session: AuthenticatedSessionProtocol.SecurePeerSession
    ) : Entry(Long.MAX_VALUE)
  }

  fun installAuthorRegistrySnapshot(snapshotJson: String): String = synchronized(this) {
    checkOpen()
    authorTrust.installSnapshot(snapshotJson).name
  }

  fun localIdentityPublicKey(): String = synchronized(this) {
    checkOpen()
    Base64.encodeToString(
      signer.publicKeySpki,
      Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
    )
  }

  fun begin(): Map<String, String> = synchronized(this) {
    checkOpen()
    pruneExpired()
    ensureCapacity()
    val pending = AuthenticatedSessionProtocol.begin(
      identity = signer,
      timePolicy = timePolicy,
      secureRandom = random,
      cryptoProvider = provider
    )
    val handle = newHandle()
    try {
      val frame = AuthenticatedSessionProtocol.encodeHelloFrame(pending.hello, provider)
      putPending(handle, Entry.InitiatorPending(pending, deadline()))
      mapOf("handle" to handle, "hello" to encode(frame))
    } catch (error: Throwable) {
      pending.close()
      throw error
    }
  }

  fun acceptHello(helloEncoded: String): Map<String, String> = synchronized(this) {
    checkOpen()
    pruneExpired()
    ensureCapacity()
    val helloFrame = decode(helloEncoded, AuthenticatedSessionProtocol.MAX_PACKET_BYTES)
    val hello = AuthenticatedSessionProtocol.decodeHelloFrame(helloFrame, provider)
    val accepted = AuthenticatedSessionProtocol.accept(
      candidateHello = hello,
      identity = signer,
      verifier = verifier,
      authorTrustPolicy = authorTrust,
      replayGuard = replayGuard,
      timePolicy = timePolicy,
      secureRandom = random,
      cryptoProvider = provider
    )
    val handle = newHandle()
    try {
      val responseFrame = AuthenticatedSessionProtocol.encodeResponseFrame(accepted.response, provider)
      putPending(handle, Entry.ResponderAwaitingInitiatorProof(accepted.session, deadline()))
      mapOf("handle" to handle, "response" to encode(responseFrame))
    } catch (error: Throwable) {
      accepted.session.close()
      throw error
    } finally {
      helloFrame.fill(0)
    }
  }

  fun completeInitiator(handle: String, responseEncoded: String): String = synchronized(this) {
    checkOpen()
    pruneExpired()
    val pending = requireEntry<Entry.InitiatorPending>(handle)
    val responseFrame = decode(responseEncoded, AuthenticatedSessionProtocol.MAX_PACKET_BYTES)
    try {
      val response = AuthenticatedSessionProtocol.decodeResponseFrame(responseFrame, provider)
      val session = pending.pending.complete(response, verifier, authorTrust)
      try {
        val proof = session.createInitiatorKeyConfirmation()
        try {
          putPending(handle, Entry.InitiatorAwaitingResponderProof(session, deadline()))
          encode(proof)
        } finally {
          proof.fill(0)
        }
      } catch (error: Throwable) {
        session.close()
        throw error
      }
    } catch (error: Throwable) {
      entries.remove(handle)
      pending.pending.close()
      throw error
    } finally {
      responseFrame.fill(0)
    }
  }

  fun acceptInitiatorConfirmation(handle: String, proofEncoded: String): String = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.ResponderAwaitingInitiatorProof>(handle)
    val proof = decode(proofEncoded, CONFIRMATION_BYTES)
    try {
      val response = entry.session.acceptInitiatorKeyConfirmation(proof)
      putPending(handle, Entry.ResponderAwaitingInitiatorAck(entry.session, deadline()))
      try {
        encode(response)
      } finally {
        response.fill(0)
      }
    } catch (error: Throwable) {
      entries.remove(handle)
      entry.session.close()
      throw error
    } finally {
      proof.fill(0)
    }
  }

  fun completeResponderConfirmation(handle: String, proofEncoded: String): String = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.InitiatorAwaitingResponderProof>(handle)
    val proof = decode(proofEncoded, CONFIRMATION_BYTES)
    try {
      val acknowledgement = entry.session.acceptResponderKeyConfirmation(proof)
      putPending(handle, Entry.InitiatorAwaitingConfirmationDelivery(entry.session, deadline()))
      try {
        encode(acknowledgement)
      } finally {
        acknowledgement.fill(0)
      }
    } catch (error: Throwable) {
      entries.remove(handle)
      entry.session.close()
      throw error
    } finally {
      proof.fill(0)
    }
  }

  /** Call only after Nearby reports successful delivery of the final ack frame. */
  fun markInitiatorConfirmationSent(handle: String) = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.InitiatorAwaitingConfirmationDelivery>(handle)
    check(entry.session.isConfirmed) { "Initiator session did not complete key confirmation" }
    putActive(handle, entry.session)
  }

  fun acceptInitiatorAck(handle: String, acknowledgementEncoded: String) = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.ResponderAwaitingInitiatorAck>(handle)
    val acknowledgement = decode(acknowledgementEncoded, CONFIRMATION_BYTES)
    try {
      entry.session.acceptInitiatorKeyConfirmationAck(acknowledgement)
      check(entry.session.isConfirmed) { "Responder session did not complete key confirmation" }
      putActive(handle, entry.session)
    } catch (error: Throwable) {
      entries.remove(handle)
      entry.session.close()
      throw error
    } finally {
      acknowledgement.fill(0)
    }
  }

  fun encrypt(handle: String, plaintextEncoded: String): String = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.Active>(handle)
    val plaintext = decode(plaintextEncoded, AuthenticatedSessionProtocol.MAX_PLAINTEXT_BYTES)
    try {
      encode(entry.session.encrypt(plaintext))
    } finally {
      plaintext.fill(0)
    }
  }

  fun decrypt(handle: String, packetEncoded: String): String = synchronized(this) {
    checkOpen()
    pruneExpired()
    val entry = requireEntry<Entry.Active>(handle)
    val packet = decode(packetEncoded, AuthenticatedSessionProtocol.MAX_PACKET_BYTES)
    val plaintext = try {
      entry.session.decrypt(packet)
    } finally {
      packet.fill(0)
    }
    try {
      encode(plaintext)
    } finally {
      plaintext.fill(0)
    }
  }

  fun cancel(handle: String): Boolean = synchronized(this) {
    checkOpen()
    expiryCallbacks.remove(handle)?.let(expiryHandler::removeCallbacks)
    val entry = entries.remove(handle) ?: return@synchronized false
    closeEntry(entry)
    true
  }

  private fun ensureCapacity() {
    val pending = entries.values.count { it !is Entry.Active }
    val active = entries.size - pending
    require(pending < MAX_PENDING_HANDSHAKES) { "Too many pending Vanguard handshakes" }
    require(active < MAX_ACTIVE_SESSIONS) { "Too many active Vanguard peer sessions" }
  }

  private fun putPending(handle: String, entry: Entry) {
    expiryCallbacks.remove(handle)?.let(expiryHandler::removeCallbacks)
    entries[handle] = entry
    val deadline = entry.deadlineElapsedMillis
    val callback = object : Runnable {
      override fun run() {
        synchronized(this@NativePeerHandshakeManager) {
          expiryCallbacks.remove(handle)
          val current = entries[handle] ?: return
          if (current is Entry.Active) return
          val now = SystemClock.elapsedRealtime()
          if (current.deadlineElapsedMillis <= now) {
            entries.remove(handle)
            closeEntry(current)
          } else {
            scheduleExpiry(handle, current.deadlineElapsedMillis)
          }
        }
      }
    }
    expiryCallbacks[handle] = callback
    expiryHandler.postDelayed(callback, (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1L))
  }

  private fun scheduleExpiry(handle: String, deadline: Long) {
    val callback = object : Runnable {
      override fun run() {
        synchronized(this@NativePeerHandshakeManager) {
          expiryCallbacks.remove(handle)
          val current = entries[handle] ?: return
          if (current is Entry.Active) return
          val now = SystemClock.elapsedRealtime()
          if (current.deadlineElapsedMillis <= now) {
            entries.remove(handle)
            closeEntry(current)
          } else {
            scheduleExpiry(handle, current.deadlineElapsedMillis)
          }
        }
      }
    }
    expiryCallbacks[handle] = callback
    expiryHandler.postDelayed(callback, (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1L))
  }

  private fun putActive(handle: String, session: AuthenticatedSessionProtocol.SecurePeerSession) {
    expiryCallbacks.remove(handle)?.let(expiryHandler::removeCallbacks)
    entries[handle] = Entry.Active(session)
  }

  private inline fun <reified T : Entry> requireEntry(handle: String): T {
    require(handle.matches(HANDLE_PATTERN)) { "Invalid peer-session handle" }
    val entry = entries[handle] ?: throw IllegalStateException("Unknown or expired peer-session handle")
    return entry as? T ?: throw IllegalStateException("Peer-session operation is invalid in the current state")
  }

  private fun pruneExpired() {
    val now = SystemClock.elapsedRealtime()
    val iterator = entries.entries.iterator()
    while (iterator.hasNext()) {
      val entry = iterator.next()
      if (entry.value !is Entry.Active && entry.value.deadlineElapsedMillis <= now) {
        expiryCallbacks.remove(entry.key)?.let(expiryHandler::removeCallbacks)
        closeEntry(entry.value)
        iterator.remove()
      }
    }
  }

  private fun closeEntry(entry: Entry) {
    when (entry) {
      is Entry.InitiatorPending -> entry.pending.close()
      is Entry.InitiatorAwaitingResponderProof -> entry.session.close()
      is Entry.InitiatorAwaitingConfirmationDelivery -> entry.session.close()
      is Entry.ResponderAwaitingInitiatorProof -> entry.session.close()
      is Entry.ResponderAwaitingInitiatorAck -> entry.session.close()
      is Entry.Active -> entry.session.close()
    }
  }

  private fun deadline(): Long {
    val now = SystemClock.elapsedRealtime()
    return if (Long.MAX_VALUE - now < HANDSHAKE_TIMEOUT_MILLIS) Long.MAX_VALUE
    else now + HANDSHAKE_TIMEOUT_MILLIS
  }

  private fun newHandle(): String {
    repeat(8) {
      val bytes = ByteArray(HANDLE_BYTES).also(random::nextBytes)
      val candidate = try {
        encode(bytes)
      } finally {
        bytes.fill(0)
      }
      if (!entries.containsKey(candidate)) return candidate
    }
    throw IllegalStateException("Unable to allocate a unique peer-session handle")
  }

  private fun decode(value: String, maximumBytes: Int): ByteArray {
    require(value.length in 0..((maximumBytes * 4 + 2) / 3)) { "Encoded peer-session frame exceeds its limit" }
    require(value.matches(BASE64URL_PATTERN)) { "Invalid base64url peer-session frame" }
    val decoded = Base64.decode(value, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    require(decoded.size <= maximumBytes) { "Peer-session frame exceeds its limit" }
    require(encode(decoded) == value) { "Non-canonical base64url peer-session frame" }
    return decoded
  }

  private fun encode(value: ByteArray): String =
    Base64.encodeToString(value, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

  private fun checkOpen() {
    check(!closed) { "Vanguard peer-session manager is closed" }
  }

  @Synchronized
  override fun close() {
    if (closed) return
    closed = true
    expiryCallbacks.values.forEach(expiryHandler::removeCallbacks)
    expiryCallbacks.clear()
    entries.values.forEach(::closeEntry)
    entries.clear()
  }

  companion object {
    private const val MAX_PENDING_HANDSHAKES = 64
    private const val MAX_ACTIVE_SESSIONS = 256
    private const val HANDSHAKE_TIMEOUT_MILLIS = 30_000L
    private const val REPLAY_CAPACITY = 8192
    private const val HANDLE_BYTES = 16
    private const val CONFIRMATION_BYTES = 32
    private val HANDLE_PATTERN = Regex("^[A-Za-z0-9_-]{22}$")
    private val BASE64URL_PATTERN = Regex("^[A-Za-z0-9_-]*$")
  }
}
