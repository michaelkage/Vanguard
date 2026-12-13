package dev.vanguard.identity

import android.content.Context
import dev.vanguard.protocol.AuthenticatedSessionProtocol
import android.util.Base64

/**
 * Native fail-closed author policy for authenticated peer handshakes.
 *
 * Snapshot signature verification, monotonic persistence, and author lookup
 * happen entirely inside the Android module. JavaScript cannot supply a
 * trusted/untrusted decision.
 */
internal class NativeCampusAuthorTrustPolicy(
  context: Context,
  campusId: String,
  pinnedServerPublicKey: String = BuildConfig.VANGUARD_REGISTRY_SERVER_PUBLIC_KEY,
  maxSnapshotAgeMillis: Long,
  private val nowEpochMillis: () -> Long,
  allowedClockSkewMillis: Long = 5 * 60 * 1000L
) : AuthenticatedSessionProtocol.AuthorTrustPolicy {

  private val verifier = NativeAuthorRegistryVerifier(
    pinnedServerPublicKey = pinnedServerPublicKey,
    campusId = campusId,
    maxSnapshotAgeMillis = maxSnapshotAgeMillis,
    allowedClockSkewMillis = allowedClockSkewMillis
  )
  private val store = NativeAuthorRegistryStore(context, campusId)
  private val campusId = campusId
  private val allowedClockSkewMillis = allowedClockSkewMillis

  init {
    require(allowedClockSkewMillis >= 0) { "Clock skew must be non-negative" }
  }

  /**
   * Verifies before persistence. Same-sequence different signed content
   * permanently marks that sequence conflicted until a strictly newer
   * verified snapshot is installed.
   */
  fun installSnapshot(snapshotJson: String): NativeAuthorRegistryStore.WriteResult {
    val now = checkedNow()
    val verified = verifier.verify(snapshotJson, now)
    return store.saveIfNewer(verified, snapshotJson)
  }

  override fun isTrusted(publicKeySpki: ByteArray): Boolean {
    if (publicKeySpki.size != ED25519_SPKI_BYTES) return false
    val now = try {
      checkedNow()
    } catch (_: Exception) {
      return false
    }
    val publicKey = Base64.encodeToString(
      publicKeySpki,
      Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
    )
    if (!publicKey.matches(BASE64URL_59)) return false

    return try {
      val state = store.load() ?: return false
      if (state.conflictSequence != null && state.sequence <= state.conflictSequence) {
        return false
      }
      val verified = verifier.verify(state.snapshotJson, now)
      if (verified.sequence != state.sequence) return false
      verified.isActive(publicKey)
    } catch (_: Exception) {
      false
    }
  }

  private fun checkedNow(): Long {
    val now = nowEpochMillis()
    require(now in 0..MAX_SAFE_INTEGER) { "Registry clock must be a non-negative safe integer" }
    return now
  }

  companion object {
    private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L
    private const val ED25519_SPKI_BYTES = 44
    private val BASE64URL_59 = Regex("^[A-Za-z0-9_-]{59}$")
  }
}
