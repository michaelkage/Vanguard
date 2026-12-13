package dev.vanguard.android.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface VanguardDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertEvent(event: StoredEvent): Long

    @Query("SELECT * FROM events WHERE id = :eventId LIMIT 1")
    suspend fun getEvent(eventId: String): StoredEvent?

    @Query("SELECT * FROM events ORDER BY createdAtEpochMs ASC")
    suspend fun getAllEvents(): List<StoredEvent>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun enqueueRelay(entry: RelayQueueEntry): Long

    @Query(
        """
        SELECT events.* FROM events
        INNER JOIN relay_queue ON relay_queue.eventId = events.id
        WHERE relay_queue.nextAttemptAtEpochMs <= :nowEpochMs
        ORDER BY relay_queue.enqueuedAtEpochMs ASC
        LIMIT :limit
        """
    )
    suspend fun getNextRelayBatch(nowEpochMs: Long, limit: Int): List<StoredEvent>

    @Query("DELETE FROM relay_queue WHERE eventId = :eventId")
    suspend fun acknowledgeRelay(eventId: String)

    @Query(
        """
        UPDATE relay_queue
        SET attempts = attempts + 1,
            nextAttemptAtEpochMs = :nextAttemptAtEpochMs,
            lastError = :error
        WHERE eventId = :eventId
        """
    )
    suspend fun deferRelay(
        eventId: String,
        nextAttemptAtEpochMs: Long,
        error: String?
    )

    @Query("SELECT COUNT(*) FROM relay_queue")
    suspend fun pendingRelayCount(): Int

    // Synchronous replay operations are invoked only from the protocol's
    // background handshake path and are grouped by RoomPeerHandshakeReplayStore
    // inside one database transaction.
    @Query("SELECT lastObservedEpochMs FROM peer_handshake_replay_clock WHERE id = 1")
    fun getLastReplayClockEpochMs(): Long?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    fun putReplayClock(clock: PeerHandshakeReplayClock)

    @Query("DELETE FROM peer_handshake_replay_claims WHERE expiresAtEpochMs <= :nowEpochMs")
    fun deleteExpiredReplayClaims(nowEpochMs: Long)

    @Query("SELECT COUNT(*) FROM peer_handshake_replay_claims")
    fun countReplayClaims(): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertReplayClaim(claim: PeerHandshakeReplayClaim): Long

    @Query("SELECT * FROM author_registry_snapshots WHERE campusId = :campusId LIMIT 1")
    fun getAuthorRegistrySnapshot(campusId: String): AuthorRegistrySnapshotEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertAuthorRegistrySnapshot(snapshot: AuthorRegistrySnapshotEntity): Long

    @Query(
        """
        UPDATE author_registry_snapshots
        SET sequence = :sequence,
            snapshotDigest = :snapshotDigest,
            snapshotJson = :snapshotJson,
            installedAtEpochMs = :installedAtEpochMs
        WHERE campusId = :campusId AND sequence < :sequence
        """
    )
    fun replaceAuthorRegistrySnapshotIfOlder(
        campusId: String,
        sequence: Long,
        snapshotDigest: String,
        snapshotJson: String,
        installedAtEpochMs: Long
    ): Int
}
