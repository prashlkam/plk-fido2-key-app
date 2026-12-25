package dev.plk.fido2key.core.key

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** An image and its checksum file, exactly as stored and as backed up. */
class KeyFiles(val image: ByteArray, val checksum: ByteArray) {
    val hash: String get() = Crypto.sha256(image).hex()

    fun verify() {
        val expected = String(checksum, Charsets.US_ASCII).trim().substringBefore(' ').lowercase()
        if (expected.length != 64 || expected != hash) {
            throw DamagedKeyException("The key file doesn't match its SHA-256 checksum")
        }
    }

    companion object {
        fun of(image: ByteArray) =
            KeyFiles(image, "${Crypto.sha256(image).hex()}  ${KeyFileStore.IMAGE}\n".toByteArray(Charsets.US_ASCII))
    }
}

/**
 * Keeps the image and checksum in step. Two files can't be replaced in one atomic step, so an update
 * first completes a second pair (".new"); the update counts from the moment its checksum gets that name.
 * [recover] then either finishes or discards whatever an interruption left behind.
 */
internal class KeyFileStore(private val dir: File, private val step: (String) -> Unit = {}) {
    private val img = File(dir, IMAGE)
    private val sha = File(dir, CHECKSUM)
    private val imgNew = File(dir, "$IMAGE.new")
    private val shaNew = File(dir, "$CHECKSUM.new")
    private val imgTmp = File(dir, "$IMAGE.tmp")
    private val shaTmp = File(dir, "$CHECKSUM.tmp")

    init { dir.mkdirs(); recover() }

    fun exists() = img.exists() || sha.exists()

    fun read(): KeyFiles {
        if (!img.exists() || !sha.exists()) throw DamagedKeyException("Part of the key is missing")
        return KeyFiles(img.readBytes(), sha.readBytes()).also { it.verify() }
    }

    fun write(files: KeyFiles) {
        files.verify()
        recover()
        writeSynced(imgTmp, files.image); step("image written")
        writeSynced(shaTmp, files.checksum); step("checksum written")
        move(imgTmp, imgNew); syncDir(); step("image staged")
        move(shaTmp, shaNew); syncDir(); step("committed")
        finish()
    }

    private fun finish() {
        if (imgNew.exists()) { move(imgNew, img); syncDir(); step("image replaced") }
        move(shaNew, sha); syncDir()
    }

    fun recover() {
        imgTmp.delete(); shaTmp.delete()
        if (shaNew.exists()) {
            val candidate = if (imgNew.exists()) imgNew else img
            val good = candidate.exists() &&
                runCatching { KeyFiles(candidate.readBytes(), shaNew.readBytes()).verify() }.isSuccess
            if (good) return finish()
            shaNew.delete()
        }
        imgNew.delete()
    }

    private fun writeSynced(f: File, b: ByteArray) = FileOutputStream(f).use { it.write(b); it.fd.sync() }

    private fun move(a: File, b: File) {
        Files.move(a.toPath(), b.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    private fun syncDir() {
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // Some file systems can't sync a directory; the renames themselves are still atomic.
        }
    }

    companion object {
        const val IMAGE = "fido2key.img"
        const val CHECKSUM = "fido2key.img.sha256"
    }
}
