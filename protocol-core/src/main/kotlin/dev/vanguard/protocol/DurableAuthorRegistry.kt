package dev.vanguard.protocol

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

enum class RegistrySnapshotWriteResult {
    INSTALLED,
    UNCHANGED,
    STALE,
    EQUIVOCATION
}

data class RegistrySnapshotRecord(
    val campusId: String,
    val sequence: Long,
    val snapshotDigest: String,
    val snapshotJson: String,
    val installedAtEpochMs: Long
)

/**
 * Storage contract for monotonic registry snapshots.
 *
 * Implementations MUST serialize transactions across threads/processes and make
 * the read/insert/update callback atomic and durable before returning.
 */
interface RegistrySnapshotStore {
    fun <T> transaction(block: Transaction.() -> T): T

    interface Transaction {
        fun read(campusId: String): RegistrySnapshotRecord?
        fun insertIfAbsent(record: RegistrySnapshotRecord): Boolean
        fun replaceIfOlder(record: RegistrySnapshotRecord): Boolean
    }
}

/**
 * Enforces per-campus monotonic sequence and same-sequence equivocation rules.
 *
 * Call install only after the complete snapshot has passed native signature,
 * schema, campus, and freshness verification. This class does not confer trust
 * on an unverified snapshot.
 */
class DurableAuthorRegistry(
    private val store: RegistrySnapshotStore
) {
    /** Returns untrusted persisted bytes; callers must re-verify signature and freshness. */
    fun loadLatest(campusId: String): RegistrySnapshotRecord? {
        require(campusId.matches(Regex("^[a-z0-9][a-z0-9._-]{0,63}$"))) {
            "Invalid registry campus ID"
        }
        return store.transaction { read(campusId) }
    }

    fun install(
        campusId: String,
        sequence: Long,
        canonicalSnapshotJson: String,
        installedAtEpochMs: Long
    ): RegistrySnapshotWriteResult {
        require(campusId.matches(Regex("^[a-z0-9][a-z0-9._-]{0,63}$"))) {
            "Invalid registry campus ID"
        }
        require(sequence in 1..MAX_SAFE_INTEGER) { "Registry sequence must be a positive safe integer" }
        require(canonicalSnapshotJson.isNotEmpty() &&
            canonicalSnapshotJson.toByteArray(StandardCharsets.UTF_8).size <= MAX_SNAPSHOT_BYTES) {
            "Registry snapshot must be between 1 byte and 8 MiB"
        }
        require(installedAtEpochMs in 0..MAX_SAFE_INTEGER) { "Registry installation time must be a non-negative safe integer" }

        val digest = sha256Hex(canonicalSnapshotJson)
        val incoming = RegistrySnapshotRecord(
            campusId = campusId,
            sequence = sequence,
            snapshotDigest = digest,
            snapshotJson = canonicalSnapshotJson,
            installedAtEpochMs = installedAtEpochMs
        )

        return store.transaction {
            val current = read(campusId)
            when {
                current == null -> {
                    if (insertIfAbsent(incoming)) RegistrySnapshotWriteResult.INSTALLED
                    else classifyConcurrentWrite(read(campusId), incoming)
                }
                sequence < current.sequence -> RegistrySnapshotWriteResult.STALE
                sequence == current.sequence && digest == current.snapshotDigest ->
                    RegistrySnapshotWriteResult.UNCHANGED
                sequence == current.sequence -> RegistrySnapshotWriteResult.EQUIVOCATION
                replaceIfOlder(incoming) -> RegistrySnapshotWriteResult.INSTALLED
                else -> classifyConcurrentWrite(read(campusId), incoming)
            }
        }
    }

    private fun RegistrySnapshotStore.Transaction.classifyConcurrentWrite(
        current: RegistrySnapshotRecord?,
        incoming: RegistrySnapshotRecord
    ): RegistrySnapshotWriteResult = when {
        current == null -> throw IllegalStateException("Registry transaction lost an insert")
        incoming.sequence < current.sequence -> RegistrySnapshotWriteResult.STALE
        incoming.sequence == current.sequence &&
            incoming.snapshotDigest == current.snapshotDigest -> RegistrySnapshotWriteResult.UNCHANGED
        incoming.sequence == current.sequence -> RegistrySnapshotWriteResult.EQUIVOCATION
        else -> throw IllegalStateException("Registry sequence update was not committed")
    }

    private fun sha256Hex(value: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    companion object {
        const val MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
        private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L
    }
}
