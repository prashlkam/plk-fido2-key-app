package dev.plk.fido2key.core

import dev.plk.fido2key.core.key.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

internal val FAST_KDF = KdfParams(64, 1, 1)
internal const val PASS = "correct horse battery"
internal fun slot() = DeviceSlot("test", ByteArray(12), ByteArray(48))
internal fun credential(n: Int, gen: Long) =
    Credential(ByteArray(32) { n.toByte() }, "example.com", null, byteArrayOf(n.toByte()), "u$n", null, true, n.toLong(), gen)

class KeyFileTest {
    @get:Rule val tmp = TemporaryFolder()

    private fun vaultWithKey(dir: File = tmp.root): Pair<KeyVault, ByteArray> {
        val v = KeyVault(dir, FAST_KDF)
        val k = v.generate(PASS.toCharArray())
        v.install(k, slot(), replace = false)
        return v to k.dek
    }

    @Test fun createReadUpdate() {
        val (v, dek) = vaultWithKey()
        v.update(dek) { p, g -> p.credentials += credential(1, g) }
        assertEquals(1L, v.header().generation)
        assertTrue(v.header().knows("example.com", ByteArray(32) { 1 }))
        assertFalse(v.header().knows("evil.com", ByteArray(32) { 1 }))
        assertEquals("u1", v.read(dek) { it.credentials.single().userName })
    }

    @Test fun payloadIsWipedAfterUse() {
        val (v, dek) = vaultWithKey()
        var leaked: ByteArray? = null
        v.read(dek) { leaked = it.master; assertTrue(it.master.any { b -> b != 0.toByte() }) }
        assertTrue(leaked!!.all { it == 0.toByte() })
    }

    @Test fun generateRefusedWhenKeyExists() {
        val (v, _) = vaultWithKey()
        val before = v.files().hash
        assertThrows(IllegalStateException::class.java) { v.install(v.generate(PASS.toCharArray()), slot(), replace = false) }
        assertEquals(before, v.files().hash)
    }

    @Test fun shortPassphraseRefused() {
        assertThrows(IllegalArgumentException::class.java) { KeyVault(tmp.root, FAST_KDF).generate("short".toCharArray()) }
    }

    @Test fun everyByteOfTheImageIsProtected() {
        val (v, dek) = vaultWithKey()
        v.update(dek) { p, g -> p.credentials += credential(1, g) }
        val f = File(tmp.root, KeyFileStore.IMAGE)
        val good = f.readBytes()
        for (i in good.indices) {
            f.writeBytes(good.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() })
            assertThrows("byte $i", DamagedKeyException::class.java) { v.read(dek) { } }
        }
        // An attacker who also fixes the checksum is still caught by AES-GCM or by the parser.
        val sha = File(tmp.root, KeyFileStore.CHECKSUM)
        for (i in good.indices) {
            val bad = KeyFiles.of(good.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() })
            f.writeBytes(bad.image); sha.writeBytes(bad.checksum)
            assertThrows("byte $i with matching checksum", DamagedKeyException::class.java) { v.read(dek) { } }
        }
    }

    @Test fun missingHalfIsDamagedNotAbsent() {
        val (v, _) = vaultWithKey()
        File(tmp.root, KeyFileStore.CHECKSUM).delete()
        assertTrue(v.exists())
        assertThrows(DamagedKeyException::class.java) { v.header() }
    }

    @Test fun interruptedWriteAlwaysLeavesOneWholeKey() {
        val steps = listOf("image written", "checksum written", "image staged", "committed", "image replaced")
        for (stop in steps) {
            val dir = tmp.newFolder()
            val old = KeyFiles.of(byteArrayOf(1, 2, 3))
            val new = KeyFiles.of(byteArrayOf(4, 5, 6))
            KeyFileStore(dir).write(old)
            val crashing = KeyFileStore(dir) { if (it == stop) throw InterruptedException(stop) }
            assertThrows(InterruptedException::class.java) { crashing.write(new) }
            val after = KeyFileStore(dir).read()
            val expected = if (stop == "committed" || stop == "image replaced") new else old
            assertArrayEquals(stop, expected.image, after.image)
            assertEquals(stop, 2, dir.list()!!.size)
        }
    }

    @Test fun restoreOnAnotherPhone() {
        val (v, dek) = vaultWithKey()
        v.update(dek) { p, g -> p.credentials += credential(1, g) }
        val other = KeyVault(tmp.newFolder(), FAST_KDF)
        val restored = other.openBackup(v.files(), PASS.toCharArray())
        other.install(restored, slot(), replace = true)
        assertEquals(1, other.read(restored.dek) { it.credentials.size })
    }

    @Test fun badRestoreLeavesCurrentKeyUntouched() {
        val (backup, _) = vaultWithKey(tmp.newFolder())
        val (current, _) = vaultWithKey(tmp.newFolder())
        val before = current.files().hash
        assertThrows(WrongPassphraseException::class.java) { current.openBackup(backup.files(), "not the passphrase".toCharArray()) }
        val f = backup.files()
        val damaged = KeyFiles(f.image.copyOf().also { it[40] = (it[40] + 1).toByte() }, f.checksum)
        assertThrows(DamagedKeyException::class.java) { current.openBackup(damaged, PASS.toCharArray()) }
        assertEquals(before, current.files().hash)
    }

    @Test fun imageDoesNotRevealSitesOrUsers() {
        val (v, dek) = vaultWithKey()
        v.update(dek) { p, g -> p.credentials += credential(1, g) }
        assertFalse(String(v.files().image, Charsets.ISO_8859_1).contains("example.com"))
    }

    @Test fun suggestedPassphraseIsLongEnough() = assertTrue(KeyVault.suggestPassphrase().length >= 25)
}
