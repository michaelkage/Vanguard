package dev.vanguard.android.storage

import android.content.Context
import dev.vanguard.protocol.DurableAuthorRegistry
import dev.vanguard.protocol.RegistrySnapshotWriteResult

/**
 * Native Android composition for durable author-registry sequence protection.
 *
 * The caller MUST verify the pinned server signature, exact snapshot schema,
 * campus binding, and freshness before calling installVerifiedSnapshot.
 */
class AndroidAuthorRegistry(context: Context) {
    private val registry = DurableAuthorRegistry(
        RoomAuthorRegistrySnapshotStore(VanguardStorage.open(context))
    )

    fun installVerifiedSnapshot(
        campusId: String,
        sequence: Long,
        canonicalSnapshotJson: String,
        installedAtEpochMs: Long
    ): RegistrySnapshotWriteResult = registry.install(
        campusId = campusId,
        sequence = sequence,
        canonicalSnapshotJson = canonicalSnapshotJson,
        installedAtEpochMs = installedAtEpochMs
    )
}
