package dev.vanguard.identity

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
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
 * Encrypted, no-backup monotonic state for one campus author registry.
 *
 * AtomicFile prevents torn writes. Android Keystore protects confidentiality
 * and integrity; noBackupFilesDir avoids ordinary cloud backup restoration.
 * This is not rollback-proof against a privileged local attacker restoring
 * an older app-private file while retaining access to the device.
 */
internal class NativeAuthorRegistryStore(
  context: Context,
  private val campusId: String
) {
  enum class WriteResult { INSTALLED, UNCHANGED, STALE, CONFLICT }

  data class State(
    val sequence: Long,
    val conflictSequence: Long?,
    val snapshotJson: String
  )

  private val lock = Any()
  private val keyAlias = "dev.vanguard.identity.author-registry.v1"
  private val aad = ("VANGUARD_AUTHOR_REGISTRY_STORE_V1\n" + campusId)
    .toByteArray(Charsets.UTF_8)
  private val file = AtomicFile(
    File(context.noBackupFilesDir, "vanguard-author-registry-${sha256Hex(campusId.toByteArray(Charsets.UTF_8))}.bin")
  )

  init {
    require(campusId.matches(Regex("^[a-z0-9][a-z0-9._-]{0,63}$"))) { "Invalid campus ID" }
  }

  fun load(): State? = synchronized(lock) {
    if (!file.baseFile.exists()) return@synchronized null
    val encrypted = file.openRead().use { input ->
      val output = ByteArrayOutputStream()
      val buffer = ByteArray(8192)
      var total = 0
      while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        total += count
        require(total <= MAX_ENCRYPTED_BYTES) { "Stored author registry exceeds size limit" }
        output.write(buffer, 0, count)
      }
      output.toByteArray()
    }
    decodeState(decrypt(encrypted))
  }

  fun saveIfNewer(snapshot: NativeAuthorRegistryVerifier.VerifiedSnapshot, snapshotJson: String): WriteResult =
    synchronized(lock) {
      require(snapshotJson.toByteArray(Charsets.UTF_8).size <= MAX_SNAPSHOT_BYTES) {
        "Author registry snapshot exceeds 8 MiB"
      }
      val current = load()
      val digest = sha256(snapshotJson.toByteArray(Charsets.UTF_8))
      if (current != null) {
        val currentDigest = sha256(current.snapshotJson.toByteArray(Charsets.UTF_8))
        when {
          snapshot.sequence < current.sequence -> return@synchronized WriteResult.STALE
          snapshot.sequence == current.sequence -> {
            if (MessageDigest.isEqual(digest, currentDigest)) {
              return@synchronized WriteResult.UNCHANGED
            }
            val conflict = maxOf(current.conflictSequence ?: -1L, snapshot.sequence)
            persist(current.copy(conflictSequence = conflict))
            return@synchronized WriteResult.CONFLICT
          }
        }
      }
      val conflictSequence = current?.conflictSequence?.takeIf { snapshot.sequence <= it }
      if (current?.conflictSequence != null && snapshot.sequence <= current.conflictSequence) {
        return@synchronized WriteResult.STALE
      }
      persist(State(snapshot.sequence, conflictSequence, snapshotJson))
      WriteResult.INSTALLED
    }

  private fun persist(state: State) {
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

  private fun encodeState(state: State): ByteArray {
    val snapshot = state.snapshotJson.toByteArray(Charsets.UTF_8)
    return ByteArrayOutputStream().use { bytes ->
      DataOutputStream(bytes).use { data ->
        data.writeInt(MAGIC)
        data.writeInt(FORMAT_VERSION)
        data.writeLong(state.sequence)
        data.writeLong(state.conflictSequence ?: NO_CONFLICT)
        data.writeInt(snapshot.size)
        data.write(snapshot)
      }
      bytes.toByteArray()
    }.also { snapshot.fill(0) }
  }

  private fun decodeState(plaintext: ByteArray): State {
    try {
      DataInputStream(ByteArrayInputStream(plaintext)).use { input ->
        require(input.readInt() == MAGIC && input.readInt() == FORMAT_VERSION) {
          "Unsupported native author registry store format"
        }
        val sequence = input.readLong()
        val conflictRaw = input.readLong()
        val size = input.readInt()
        require(sequence in 1..MAX_SAFE_INTEGER && (conflictRaw == NO_CONFLICT || conflictRaw in 1..MAX_SAFE_INTEGER)) {
          "Corrupt native author registry sequence state"
        }
        require(size in 1..MAX_SNAPSHOT_BYTES && size <= input.available()) {
          "Corrupt native author registry snapshot length"
        }
        val snapshotBytes = ByteArray(size)
        input.readFully(snapshotBytes)
        require(input.available() == 0) { "Trailing native author registry state" }
        val snapshot = try {
          String(snapshotBytes, Charsets.UTF_8)
        } finally {
          snapshotBytes.fill(0)
        }
        return State(sequence, if (conflictRaw == NO_CONFLICT) null else conflictRaw, snapshot)
      }
    } finally {
      plaintext.fill(0)
    }
  }

  private fun encrypt(plaintext: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    cipher.updateAAD(aad)
    val encrypted = cipher.doFinal(plaintext)
    return ByteArrayOutputStream().use { output ->
      output.write(cipher.iv)
      output.write(encrypted)
      output.toByteArray()
    }.also { encrypted.fill(0) }
  }

  private fun decrypt(input: ByteArray): ByteArray {
    require(input.size in (GCM_IV_BYTES + GCM_TAG_BYTES / 8)..MAX_ENCRYPTED_BYTES) {
      "Corrupt native author registry ciphertext length"
    }
    val iv = input.copyOfRange(0, GCM_IV_BYTES)
    val ciphertext = input.copyOfRange(GCM_IV_BYTES, input.size)
    try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad)
      return cipher.doFinal(ciphertext)
    } finally {
      input.fill(0)
      iv.fill(0)
      ciphertext.fill(0)
    }
  }

  private fun getOrCreateKey(): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = keyStore.getKey(keyAlias, null) as? SecretKey
    if (existing != null) return existing
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    generator.init(
      KeyGenParameterSpec.Builder(
        keyAlias,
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

  private fun sha256(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)

  private fun sha256Hex(value: ByteArray): String =
    sha256(value).joinToString("") { "%02x".format(it) }

  companion object {
    private const val MAGIC = 0x56415231
    private const val FORMAT_VERSION = 1
    private const val NO_CONFLICT = -1L
    private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L
    private const val MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 128
    private const val MAX_ENCRYPTED_BYTES = MAX_SNAPSHOT_BYTES + 64
  }
}
