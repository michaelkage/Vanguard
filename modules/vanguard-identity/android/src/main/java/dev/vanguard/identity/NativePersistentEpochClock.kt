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
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Persists the greatest observed wall-clock epoch and rejects rollback,
 * including across ordinary process restarts and device reboots.
 *
 * This is a rollback detector, not a trusted time source: an attacker who
 * advances the device clock can force a fail-closed lockout. It cannot prove
 * UTC correctness or defend against privileged restoration of app data and
 * Keystore state together.
 */
internal class NativePersistentEpochClock(
  context: Context,
  private val wallClockEpochMillis: () -> Long = System::currentTimeMillis
) {
  private val lock = Any()
  private val file = AtomicFile(File(context.noBackupFilesDir, FILE_NAME))

  fun nowEpochMillis(): Long = synchronized(lock) {
    val observed = wallClockEpochMillis()
    require(observed in 0..MAX_SAFE_INTEGER) { "System clock is outside the safe epoch range" }
    val previous = readLastObserved()
    require(previous == null || observed >= previous) {
      "System clock moved backwards relative to persisted Vanguard time"
    }
    if (previous == null || observed > previous) persist(observed)
    observed
  }

  private fun readLastObserved(): Long? {
    if (!file.baseFile.exists()) return null
    val encrypted = file.openRead().use { input ->
      val output = ByteArrayOutputStream()
      val buffer = ByteArray(256)
      var total = 0
      while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        total += count
        require(total <= MAX_FILE_BYTES) { "Vanguard clock state exceeds its size limit" }
        output.write(buffer, 0, count)
      }
      output.toByteArray()
    }
    require(encrypted.size in (IV_BYTES + TAG_BYTES)..MAX_FILE_BYTES) {
      "Corrupt Vanguard clock state"
    }
    val iv = encrypted.copyOfRange(0, IV_BYTES)
    val ciphertext = encrypted.copyOfRange(IV_BYTES, encrypted.size)
    val plaintext = try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
      cipher.updateAAD(AAD)
      cipher.doFinal(ciphertext)
    } finally {
      encrypted.fill(0)
      iv.fill(0)
      ciphertext.fill(0)
    }
    return try {
      DataInputStream(ByteArrayInputStream(plaintext)).use { input ->
        require(input.readInt() == MAGIC) { "Unsupported Vanguard clock state" }
        val value = input.readLong()
        require(input.available() == 0 && value in 0..MAX_SAFE_INTEGER) {
          "Corrupt Vanguard clock value"
        }
        value
      }
    } finally {
      plaintext.fill(0)
    }
  }

  private fun persist(value: Long) {
    val plaintext = ByteArrayOutputStream().use { bytes ->
      DataOutputStream(bytes).use { output ->
        output.writeInt(MAGIC)
        output.writeLong(value)
      }
      bytes.toByteArray()
    }
    val encrypted = try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
      cipher.updateAAD(AAD)
      val ciphertext = cipher.doFinal(plaintext)
      ByteArrayOutputStream().use { output ->
        output.write(cipher.iv)
        output.write(ciphertext)
        output.toByteArray()
      }.also { ciphertext.fill(0) }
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

  companion object {
    private const val FILE_NAME = "vanguard-clock-v1.bin"
    private const val KEY_ALIAS = "dev.vanguard.identity.clock.v1"
    private val AAD = "VANGUARD_PERSISTENT_CLOCK_V1".toByteArray(Charsets.US_ASCII)
    private const val MAGIC = 0x56434C31
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val TAG_BYTES = TAG_BITS / 8
    private const val MAX_FILE_BYTES = 128
    private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L
  }
}
