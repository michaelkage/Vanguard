package dev.vanguard.android.storage

import android.os.Looper
import dev.vanguard.protocol.RegistrySnapshotRecord
import dev.vanguard.protocol.RegistrySnapshotStore
import java.util.concurrent.Callable

/**
 * Room-backed durable registry sequence store.
 *
 * All compare-and-write operations share one Room transaction. Calls are
 * synchronous to satisfy the protocol-core transaction contract and therefore
 * must execute on a worker thread.
 */
class RoomAuthorRegistrySnapshotStore(
    private val database: VanguardDatabase
) : RegistrySnapshotStore {
    override fun <T> transaction(block: RegistrySnapshotStore.Transaction.() -> T): T {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "Author registry persistence must run off the Android main thread"
        }

        return database.runInTransaction(Callable {
            val dao = database.vanguardDao()
            val transaction = object : RegistrySnapshotStore.Transaction {
                override fun read(campusId: String): RegistrySnapshotRecord? =
                    dao.getAuthorRegistrySnapshot(campusId)?.toProtocolRecord()

                override fun insertIfAbsent(record: RegistrySnapshotRecord): Boolean =
                    dao.insertAuthorRegistrySnapshot(record.toEntity()) != -1L

                override fun replaceIfOlder(record: RegistrySnapshotRecord): Boolean =
                    dao.replaceAuthorRegistrySnapshotIfOlder(
                        campusId = record.campusId,
                        sequence = record.sequence,
                        snapshotDigest = record.snapshotDigest,
                        snapshotJson = record.snapshotJson,
                        installedAtEpochMs = record.installedAtEpochMs
                    ) == 1
            }
            transaction.block()
        })
    }

    private fun AuthorRegistrySnapshotEntity.toProtocolRecord() = RegistrySnapshotRecord(
        campusId = campusId,
        sequence = sequence,
        snapshotDigest = snapshotDigest,
        snapshotJson = snapshotJson,
        installedAtEpochMs = installedAtEpochMs
    )

    private fun RegistrySnapshotRecord.toEntity() = AuthorRegistrySnapshotEntity(
        campusId = campusId,
        sequence = sequence,
        snapshotDigest = snapshotDigest,
        snapshotJson = snapshotJson,
        installedAtEpochMs = installedAtEpochMs
    )
}
