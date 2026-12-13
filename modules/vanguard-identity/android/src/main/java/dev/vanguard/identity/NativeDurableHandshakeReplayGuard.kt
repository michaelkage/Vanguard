package dev.vanguard.identity

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import dev.vanguard.protocol.AuthenticatedSessionProtocol
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted persistent replay claims for signed peer-session hellos.
 *
 * Claims expire against the caller's rollback-aware epoch clock, not a
 * process-local timer. The last accepted epoch is persisted and rollback
 * fails closed. This still cannot prove wall-clock correctness across reboot;
 * the app must provide a trustworthy clock policy.
 */
internal class NativeDurableHandshakeReplayGuard(
  context: Context,
  private val nowEpochMillis: () -> Long,
  override val retentionMillis: Long,
  private val capacity: Int = DEFAULT_CAPACITY
) : AuthenticatedSessionProtocol.ReplayGuard {

  private val lock = Any()
  private val file = AtomicFile(File(context.noBackupFilesDir, FILE_NAME))
  private val aad = AAD
  private var cached: ReplayState? = null

  init {
    require(retentionMillis in 1..MAX_RETENTION_MILLIS) { "Invalid replay retention" }
    require(capacity in 1..MAX_CAPACITY) { "Invalid replay capacity" }
  }

  override fun claim(sessionId: ByteArray, initiatorNonce: ByteArray): Boolean = synchronized(lock) {
    require(sessionId.size == SESSION_ID_BYTES) { "Invalid replay session ID" }
    require(initiatorNonce.size == NONCE_BYTES) { "Invalid replay initiator nonce" }
    val now = nowEpochMillis()
    require(now in 0..MAX_SAFE_INTEGER) { "Replay clock is outside the safe epoch range" }
    val state = cached ?: loadState().also { cached = it }
    require(state.lastNowEpochMillis == null || now >= state.lastNowEpochMillis) {
      "Replay clock moved backwards"
    }

    val entries = LinkedHashMap(state.entries)
    val iterator = entries.entries.iterator()
    while (iterator.hasNext()) {
      if (iterator.next().value <= now) iterator.remove()
    }
    val key = encodeHex(sessionId) + encodeHex(initiatorNonce)
    if (entries.containsKey(key)) return@synchronized false
    if (entries.size >= capacity) return@synchronized false
    require(now <= MAX_SAFE_INTEGER - retentionMillis) { "Replay retention would exceed the safe epoch range" }
    val expiresAt = now + retentionMillis
    entries[key] = expiresAt
    val next = ReplayState(now, entries)
    persist(next)
    cached = next
    true
  }

  private fun loadState(): ReplayState {
    if (!file.baseFile.exists()) return ReplayState(null, LinkedHashMap())
    val encrypted = file.openRead().use { input ->
      val output = ByteArrayOutputStream()
      val buffer = ByteArray(4096)
      var total = 0
      while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        total += count
        require(total <= MAX_STORE_BYTES) { "Replay store exceeds its size limit" }
        output.write(buffer, 0, count)
      }
      output.toByteArray()
    }
    return decodeState(decrypt(encrypted))
  }

  private fun persist(state: ReplayState) {
    val plaintext = encodeState(state)
    val encrypted = try {
      encrypt(plaintext)
    } finally {
      plaintext.fill(0)
    }
    val output = file.startWrite()
    try {
      output.write(encrypted)
      output.fd.sync()
      file.finishWrite(output)
    } catch (error: Throwable) {
      file.failWrite(output)
      throw error
    } finally {
      encrypted.fill(0)
    }
  }

  private fun encodeState(state: ReplayState): ByteArray =
    ByteArrayOutputStream().use { bytes ->
      DataOutputStream(bytes).use { output ->
        output.writeInt(MAGIC)
        output.writeInt(FORMAT_VERSION)
        output.writeLong(state.lastNowEpochMillis ?: NO_TIME)
        output.writeInt(state.entries.size)
        state.entries.forEach { (key, expiresAt) ->
          output.writeUTF(key)
          output.writeLong(expiresAt)
        }
      }
      bytes.toByteArray()
    }

  private fun decodeState(plaintext: ByteArray): ReplayState {
    try {
      DataInputStream(ByteArrayInputStream(plaintext)).use { input ->
        require(input.readInt() == MAGIC && input.readInt() == FORMAT_VERSION) {
          "Unsupported replay-store format"
        }
        val lastNow = input.readLong().let { if (it == NO_TIME) null else it }
        require(lastNow == null || lastNow in 0..MAX_SAFE_INTEGER) { "Corrupt replay clock state" }
        val count = input.readInt()
        require(count in 0..capacity) { "Corrupt replay entry count" }
        val entries = LinkedHashMap<String, Long>(count)
        repeat(count) {
          val key = input.readUTF()
          val expiresAt = input.readLong()
          require(key.matches(REPLAY_KEY) && expiresAt in 1..MAX_SAFE_INTEGER) {
            "Corrupt replay entry"
          }
          require(entries.put(key, expiresAt) == null) { "Duplicate replay entry" }
        }
        require(input.available() == 0) { "Trailing replay-store data" }
        return ReplayState(lastNow, entries)
      }
    } finally {
      plaintext.fill(0)
    }
  }

  private fun encrypt(plaintext: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    cipher.updateAAD(aad)
    val ciphertext = cipher.doFinal(plaintext)
    return ByteArrayOutputStream().use { output ->
      output.write(cipher.iv)
      output.write(ciphertext)
      output.toByteArray()
    }.also { ciphertext.fill(0) }
  }

  private fun decrypt(encrypted: ByteArray): ByteArray {
    require(encrypted.size in (IV_BYTES + TAG_BYTES)..MAX_STORE_BYTES) {
      "Invalid replay-store ciphertext size"
    }
    val iv = encrypted.copyOfRange(0, IV_BYTES)
    val ciphertext = encrypted.copyOfRange(IV_BYTES, encrypted.size)
    try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
      cipher.updateAAD(aad)
      return cipher.doFinal(ciphertext)
    } finally {
      encrypted.fill(0)
      iv.fill(0)
      ciphertext.fill(0)
    }
  }

  private fun getOrCreateKey(): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
    if (existing != null) return existing
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    generator.init(
      KeyGenParameterSpec.Builder(
        KEY_ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
      )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setRandomizedEncryptionRequired(true)
        .setKeySize(256)
        .build()
    )
    return generator.generateKey()
  }

  private fun encodeHex(value: ByteArray): String =
    value.joinToString("") { "%02x".format(it) }

  private data class ReplayState(
    val lastNowEpochMillis: Long?,
    val entries: LinkedHashMap<String, Long>
  )

  companion object {
    private const val FILE_NAME = "vanguard-handshake-replay-v1.bin"
    private const val KEY_ALIAS = "dev.vanguard.identity.handshake-replay.v1"
    private val AAD = "VANGUARD_HANDSHAKE_REPLAY_STORE_V1".toByteArray(Charsets.US_ASCII)
    private const val MAGIC = 0x56485231
    private const val FORMAT_VERSION = 1
    private const val NO_TIME = -1L
    private const val SESSION_ID_BYTES = 16
    private const val NONCE_BYTES = 32
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val TAG_BYTES = TAG_BITS / 8
    private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L
    private const val MAX_RETENTION_MILLIS = 86_400_000L
    private const val DEFAULT_CAPACITY = 4096
    private const val MAX_CAPACITY = 100_000
    private const val MAX_STORE_BYTES = 8 * 1024 * 1024
    private val REPLAY_KEY = Regex("^[0-9a-f]{96}$")
  }
}
