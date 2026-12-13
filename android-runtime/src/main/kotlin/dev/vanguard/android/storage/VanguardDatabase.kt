package dev.vanguard.android.storage

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        StoredEvent::class,
        RelayQueueEntry::class,
        PeerHandshakeReplayClaim::class,
        PeerHandshakeReplayClock::class,
        AuthorRegistrySnapshotEntity::class
    ],
    version = 3,
    exportSchema = true
)
abstract class VanguardDatabase : RoomDatabase() {
    abstract fun vanguardDao(): VanguardDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS peer_handshake_replay_claims (
                        claimId TEXT NOT NULL,
                        expiresAtEpochMs INTEGER NOT NULL,
                        PRIMARY KEY(claimId)
                    )
                    """.trimIndent()
                )
                database.execSQL(
                    """
                    CREATE INDEX IF NOT EXISTS index_peer_handshake_replay_claims_expiresAtEpochMs
                    ON peer_handshake_replay_claims(expiresAtEpochMs)
                    """.trimIndent()
                )
                database.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS peer_handshake_replay_clock (
                        id INTEGER NOT NULL,
                        lastObservedEpochMs INTEGER NOT NULL,
                        PRIMARY KEY(id)
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS author_registry_snapshots (
                        campusId TEXT NOT NULL,
                        sequence INTEGER NOT NULL CHECK(sequence > 0),
                        snapshotDigest TEXT NOT NULL,
                        snapshotJson TEXT NOT NULL,
                        installedAtEpochMs INTEGER NOT NULL CHECK(installedAtEpochMs >= 0),
                        PRIMARY KEY(campusId)
                    )
                    """.trimIndent()
                )
            }
        }
    }
}
