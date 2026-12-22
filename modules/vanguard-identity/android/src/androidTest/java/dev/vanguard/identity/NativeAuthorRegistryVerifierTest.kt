package dev.vanguard.identity

import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NativeAuthorRegistryVerifierTest {
  private val provider = BouncyCastleProvider()
  private val campusId = "vanguard-test-campus"
  private val now = 1_800_000_000_000L

  @Test
  fun verifiesSharedRustTypeScriptAndKotlinRegistryVector() {
    val context = InstrumentationRegistry.getInstrumentation().context
    val fixture = context.assets.open("author-registry-v1.json").bufferedReader().use { it.readText() }
    val root = org.json.JSONObject(fixture)
    val snapshot = root.getJSONObject("snapshot")
    val verifier = NativeAuthorRegistryVerifier(
      pinnedServerPublicKey = root.getString("serverPublicKey"),
      campusId = snapshot.getString("campusId"),
      maxSnapshotAgeMillis = root.getLong("maxSnapshotAgeMs"),
      allowedClockSkewMillis = root.getLong("allowedClockSkewMs")
    )
    val verified = verifier.verify(root.getString("snapshotCanonicalJson"), root.getLong("nowEpochMs"))
    assertEquals(7L, verified.sequence)
    assertTrue(verified.isActive("MCowBQYDK2VwAyEA0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"))
    assertFalse(verified.isActive("MCowBQYDK2VwAyEAoJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA"))
  }

  @Test
  fun verifiesCanonicalSnapshotAndReturnsOnlyActiveAuthorsAsTrusted() {
    val server = keyPair()
    val active = keyPair()
    val suspended = keyPair()
    val snapshot = signedSnapshot(
      server,
      sequence = 7,
      issuedAt = now - 1_000,
      expiresAt = now + 60_000,
      authors = listOf(active to "active", suspended to "suspended")
    )
    val result = verifier(server).verify(snapshot, now)
    assertEquals(7L, result.sequence)
    assertTrue(result.isActive(encode(active.public.encoded)))
    assertFalse(result.isActive(encode(suspended.public.encoded)))
    assertFalse(result.isActive(encode(keyPair().public.encoded)))
  }

  @Test
  fun rejectsTamperedCanonicalSnapshotAndWrongCampus() {
    val server = keyPair()
    val author = keyPair()
    val snapshot = signedSnapshot(server, 1, now - 1_000, now + 60_000, listOf(author to "active"))
    val verifier = verifier(server)
    val tampered = snapshot.replace("\"status\":\"active\"", "\"status\":\"revoked\"")
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(tampered, now) }
    val wrongCampus = snapshot.replace(campusId, "another-campus")
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(wrongCampus, now) }
  }

  @Test
  fun rejectsExpiredStaleFutureAndUnpinnedSnapshots() {
    val server = keyPair()
    val author = keyPair()
    val verifier = verifier(server, maxAge = 10_000)
    val expired = signedSnapshot(server, 1, now - 20_000, now, listOf(author to "active"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(expired, now) }
    val stale = signedSnapshot(server, 1, now - 20_000, now + 60_000, listOf(author to "active"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(stale, now) }
    val future = signedSnapshot(server, 1, now + 600_001, now + 700_000, listOf(author to "active"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(future, now) }
    val otherServer = keyPair()
    val otherSigned = signedSnapshot(otherServer, 1, now - 1_000, now + 60_000, listOf(author to "active"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(otherSigned, now) }
  }

  @Test
  fun rejectsNonCanonicalJsonAndUnsortedDuplicateAuthors() {
    val server = keyPair()
    val first = keyPair()
    val second = keyPair()
    val verifier = verifier(server)
    val valid = signedSnapshot(server, 1, now - 1_000, now + 60_000, listOf(first to "active", second to "active"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(" " + valid, now) }
    val malformed = signedSnapshot(server, 2, now - 1_000, now + 60_000, listOf(first to "active", first to "revoked"))
    assertThrows(IllegalArgumentException::class.java) { verifier.verify(malformed, now) }
  }

  private fun verifier(server: KeyPair, maxAge: Long = 120_000L) =
    NativeAuthorRegistryVerifier(
      pinnedServerPublicKey = encode(server.public.encoded),
      campusId = campusId,
      maxSnapshotAgeMillis = maxAge
    )

  private fun keyPair(): KeyPair =
    KeyPairGenerator.getInstance("Ed25519", provider).run {
      initialize(255)
      generateKeyPair()
    }

  private fun signedSnapshot(
    server: KeyPair,
    sequence: Long,
    issuedAt: Long,
    expiresAt: Long,
    authors: List<Pair<KeyPair, String>>
  ): String {
    val sorted = authors.map { encode(it.first.public.encoded) to it.second }.sortedBy { it.first }
    val canonicalAuthors = sorted.joinToString(",") { (key, status) ->
      "{\"publicKey\":\"$key\",\"status\":\"$status\"}"
    }
    val unsigned = "{\"authors\":[$canonicalAuthors],\"campusId\":\"$campusId\",\"expiresAtEpochMs\":$expiresAt,\"issuedAtEpochMs\":$issuedAt,\"sequence\":$sequence,\"version\":1}"
    val message = ("VANGUARD_AUTHOR_REGISTRY_V1\n" + unsigned).toByteArray(StandardCharsets.UTF_8)
    val signature = try {
      Signature.getInstance("Ed25519", provider).run {
        initSign(server.private)
        update(message)
        sign()
      }
    } finally {
      message.fill(0)
    }
    return "{\"authors\":[$canonicalAuthors],\"campusId\":\"$campusId\",\"expiresAtEpochMs\":$expiresAt,\"issuedAtEpochMs\":$issuedAt,\"sequence\":$sequence,\"signature\":\"${encode(signature)}\",\"version\":1}"
      .also { signature.fill(0) }
  }

  private fun encode(bytes: ByteArray): String =
    Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
