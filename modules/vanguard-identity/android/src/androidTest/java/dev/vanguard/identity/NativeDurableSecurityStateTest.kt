package dev.vanguard.identity

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.KeyStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NativeDurableSecurityStateTest {
  private lateinit var context: Context

  @Before
  fun resetPersistentState() {
    context = ApplicationProvider.getApplicationContext()
    listOf(
      "vanguard-clock-v1.bin",
      "vanguard-handshake-replay-v1.bin"
    ).forEach { name ->
      val base = File(context.noBackupFilesDir, name)
      listOf(base, File(base.path + ".bak"), File(base.path + ".new")).forEach(File::delete)
    }
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    listOf(
      "dev.vanguard.identity.clock.v1",
      "dev.vanguard.identity.handshake-replay.v1"
    ).forEach { alias ->
      if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }
  }

  @Test
  fun persistentClockSurvivesReconstructionAndRejectsRollback() {
    var epoch = 1_800_000_000_000L
    val firstProcessClock = NativePersistentEpochClock(context) { epoch }
    assertEquals(epoch, firstProcessClock.nowEpochMillis())

    epoch += 250L
    val reconstructedClock = NativePersistentEpochClock(context) { epoch }
    assertEquals(epoch, reconstructedClock.nowEpochMillis())

    epoch -= 1L
    val restartedAfterRollback = NativePersistentEpochClock(context) { epoch }
    assertThrows(IllegalArgumentException::class.java) {
      restartedAfterRollback.nowEpochMillis()
    }
  }

  @Test
  fun replayClaimsPersistAcrossGuardReconstructionAndExpireAtRetentionBoundary() {
    var epoch = 1_800_000_000_000L
    val retentionMillis = 10_000L
    val firstSessionId = ByteArray(16) { 1 }
    val firstNonce = ByteArray(32) { 2 }
    val secondSessionId = ByteArray(16) { 3 }
    val secondNonce = ByteArray(32) { 4 }

    val firstProcessGuard = NativeDurableHandshakeReplayGuard(
      context = context,
      nowEpochMillis = { epoch },
      retentionMillis = retentionMillis,
      capacity = 1
    )
    assertTrue(firstProcessGuard.claim(firstSessionId, firstNonce))

    val reconstructedGuard = NativeDurableHandshakeReplayGuard(
      context = context,
      nowEpochMillis = { epoch },
      retentionMillis = retentionMillis,
      capacity = 1
    )
    assertFalse(reconstructedGuard.claim(firstSessionId, firstNonce))
    assertFalse(reconstructedGuard.claim(secondSessionId, secondNonce))

    epoch += retentionMillis
    val atExpiryBoundary = NativeDurableHandshakeReplayGuard(
      context = context,
      nowEpochMillis = { epoch },
      retentionMillis = retentionMillis,
      capacity = 1
    )
    assertTrue(atExpiryBoundary.claim(secondSessionId, secondNonce))
  }

  @Test
  fun replayGuardFailsClosedWhenPersistedClockMovesBackwards() {
    var epoch = 1_800_000_000_000L
    val guard = NativeDurableHandshakeReplayGuard(
      context = context,
      nowEpochMillis = { epoch },
      retentionMillis = 10_000L,
      capacity = 4
    )
    assertTrue(guard.claim(ByteArray(16) { 5 }, ByteArray(32) { 6 }))

    epoch -= 1L
    val reconstructedGuard = NativeDurableHandshakeReplayGuard(
      context = context,
      nowEpochMillis = { epoch },
      retentionMillis = 10_000L,
      capacity = 4
    )
    assertThrows(IllegalArgumentException::class.java) {
      reconstructedGuard.claim(ByteArray(16) { 7 }, ByteArray(32) { 8 })
    }
  }
}
