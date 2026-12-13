package dev.vanguard.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class DurableAuthorRegistryTest {
    private class MemoryStore : RegistrySnapshotStore {
        private val records = mutableMapOf<String, RegistrySnapshotRecord>()

        @Synchronized
        override fun <T> transaction(block: RegistrySnapshotStore.Transaction.() -> T): T {
            val tx = object : RegistrySnapshotStore.Transaction {
                override fun read(campusId: String) = records[campusId]

                override fun insertIfAbsent(record: RegistrySnapshotRecord): Boolean {
                    if (records.containsKey(record.campusId)) return false
                    records[record.campusId] = record
                    return true
                }

                override fun replaceIfOlder(record: RegistrySnapshotRecord): Boolean {
                    val current = records[record.campusId] ?: return false
                    if (current.sequence >= record.sequence) return false
                    records[record.campusId] = record
                    return true
                }
            }
            return tx.block()
        }
    }

    @Test
    fun `installs first snapshot and accepts exact duplicate`() {
        val registry = DurableAuthorRegistry(MemoryStore())
        val json = """{"campusId":"unilag","sequence":1}"""
        assertEquals(
            RegistrySnapshotWriteResult.INSTALLED,
            registry.install("unilag", 1, json, 100)
        )
        assertEquals(
            RegistrySnapshotWriteResult.UNCHANGED,
            registry.install("unilag", 1, json, 101)
        )
    }

    @Test
    fun `rejects same sequence with different canonical content as equivocation`() {
        val registry = DurableAuthorRegistry(MemoryStore())
        assertEquals(
            RegistrySnapshotWriteResult.INSTALLED,
            registry.install("unilag", 7, """{"sequence":7,"authors":[]}""", 100)
        )
        assertEquals(
            RegistrySnapshotWriteResult.EQUIVOCATION,
            registry.install("unilag", 7, """{"sequence":7,"authors":[1]}""", 101)
        )
    }

    @Test
    fun `rejects rollback and accepts strictly newer sequence`() {
        val registry = DurableAuthorRegistry(MemoryStore())
        assertEquals(
            RegistrySnapshotWriteResult.INSTALLED,
            registry.install("unilag", 4, """{"sequence":4}""", 100)
        )
        assertEquals(
            RegistrySnapshotWriteResult.STALE,
            registry.install("unilag", 3, """{"sequence":3}""", 101)
        )
        assertEquals(
            RegistrySnapshotWriteResult.INSTALLED,
            registry.install("unilag", 5, """{"sequence":5}""", 102)
        )
    }

    @Test
    fun `validates storage boundary inputs`() {
        val registry = DurableAuthorRegistry(MemoryStore())
        assertFailsWith<IllegalArgumentException> {
            registry.install("../unilag", 1, """{}""", 1)
        }
        assertFailsWith<IllegalArgumentException> {
            registry.install("unilag", 0, """{}""", 1)
        }
        assertFailsWith<IllegalArgumentException> {
            registry.install("unilag", 1, "", 1)
        }
        assertFailsWith<IllegalArgumentException> {
            registry.install("unilag", 1, """{}""", -1)
        }
    }
}
