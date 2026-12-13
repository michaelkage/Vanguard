package dev.vanguard.android.storage

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "author_registry_snapshots")
data class AuthorRegistrySnapshotEntity(
    @PrimaryKey val campusId: String,
    val sequence: Long,
    val snapshotDigest: String,
    val snapshotJson: String,
    val installedAtEpochMs: Long
)
