package dev.plk.fido2key.core.cloud

import dev.plk.fido2key.core.key.DamagedKeyException
import dev.plk.fido2key.core.key.Header
import dev.plk.fido2key.core.key.KeyFiles
import dev.plk.fido2key.core.key.hex

/** One complete backup: an image and its checksum file. */
class Backup internal constructor(val keyId: String, val generation: Long, val modified: Long, internal val image: CloudFile, internal val checksum: CloudFile)

/**
 * Each backup is a new pair of files, so a failed upload can't harm an earlier one:
 * fido2key-(key)-(generation)-(hash).img and the same name + .sha256.
 */
class Backups(private val store: CloudStore) {

    fun list(): List<Backup> {
        val files = store.list()
        return files.mapNotNull { img ->
            val m = NAME.matchEntire(img.name) ?: return@mapNotNull null
            val sha = files.firstOrNull { it.name == img.name + SUFFIX } ?: return@mapNotNull null
            Backup(m.groupValues[1], m.groupValues[2].toLong(), img.modified, img, sha)
        }.sortedByDescending { it.modified }
    }

    /** Uploads both files and returns only once fresh downloads of them match. */
    fun save(header: Header, files: KeyFiles) {
        files.verify()
        val keyId = header.keyId.hex().take(12)
        val name = "fido2key-$keyId-${header.generation}-${files.hash.take(12)}.img"
        store.list().filter { it.name == name || it.name == name + SUFFIX }.forEach(store::delete)
        store.upload(name, files.image)
        store.upload(name + SUFFIX, files.checksum)

        val saved = list().firstOrNull { it.image.name == name } ?: throw DamagedKeyException("The backup didn't arrive in the cloud")
        val copy = load(saved)
        if (copy.hash != files.hash || !copy.checksum.contentEquals(files.checksum)) {
            throw DamagedKeyException("The uploaded backup differs from the key on this phone")
        }
        // Tidying up is optional: the new backup is already verified.
        runCatching {
            list().filter { it.keyId == keyId && it.image.name != name }.drop(KEEP - 1).forEach {
                store.delete(it.image)
                store.delete(it.checksum)
            }
        }
    }

    /** Downloads a backup and checks it against its hash. */
    fun load(b: Backup): KeyFiles = KeyFiles(store.download(b.image), store.download(b.checksum)).also { it.verify() }

    private companion object {
        const val SUFFIX = ".sha256"
        const val KEEP = 3
        val NAME = Regex("fido2key-([0-9a-f]{12})-(\\d{1,18})-[0-9a-f]{12}\\.img")
    }
}
