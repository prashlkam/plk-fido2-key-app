package dev.plk.fido2key.core.key

import java.io.File
import java.security.GeneralSecurityException

/** A generated or restored key that isn't on this phone yet. [KeyVault.install] stores it. */
class PendingKey internal constructor(internal val header: Header, internal val payload: Payload, val dek: ByteArray) {
    val passkeyCount get() = payload.credentials.size
    val generation get() = header.generation
    fun wipe() { payload.wipe(); dek.wipe() }
}

/** All access to the key file. "dek" is the data key that unlocks it; callers wipe it after use. */
class KeyVault(dir: File, private val kdf: KdfParams = KdfParams.DEFAULT, private val clock: () -> Long = System::currentTimeMillis) {
    private val store = KeyFileStore(dir)

    /** True even for a damaged key: only Restore may replace it. */
    @Synchronized fun exists() = store.exists()

    /** Verifies the checksum and reads the unencrypted header. */
    @Synchronized fun header(): Header = KeyImage.parse(store.read().image).header

    /** The verified files, for backup. */
    @Synchronized fun files(): KeyFiles = store.read()

    /** Creates a key in memory. Slow on purpose: the passphrase is stretched. */
    fun generate(passphrase: CharArray): PendingKey {
        require(passphrase.size >= MIN_PASSPHRASE) { "The passphrase needs at least $MIN_PASSPHRASE characters" }
        val dek = Crypto.randomBytes(32)
        val keyId = Crypto.randomBytes(16)
        val salt = Crypto.randomBytes(16)
        val nonce = Crypto.randomBytes(12)
        val kek = Crypto.passphraseKey(passphrase, salt, kdf)
        val wrapped = Crypto.seal(kek, nonce, Header.recoveryAad(keyId, kdf, salt), dek)
        kek.wipe()
        val header = Header(keyId, 0, clock(), kdf, salt, nonce, wrapped, null, Crypto.randomBytes(16), emptyList())
        return PendingKey(header, Payload(Crypto.randomBytes(32), mutableListOf()), dek)
    }

    /** Checks and unlocks a backup in memory. The key on this phone isn't touched. */
    fun openBackup(files: KeyFiles, passphrase: CharArray): PendingKey {
        files.verify()
        val image = KeyImage.parse(files.image)
        val h = image.header
        val kek = Crypto.passphraseKey(passphrase, h.kdfSalt, h.kdf)
        val dek = try {
            Crypto.open(kek, h.recoveryNonce, h.recoveryAad(), h.recoveryWrapped)
        } catch (e: GeneralSecurityException) {
            throw WrongPassphraseException()
        } finally {
            kek.wipe()
        }
        try {
            return PendingKey(h, image.open(dek), dek)
        } catch (e: Exception) {
            dek.wipe()
            throw e
        }
    }

    /** Stores [key], locked to this phone by [slot]. A new key must never replace an existing one. */
    @Synchronized fun install(key: PendingKey, slot: DeviceSlot, replace: Boolean) {
        check(replace || !store.exists()) { "A key already exists" }
        val header = key.header.with(key.header.generation, slot, key.payload.credentials)
        store.write(KeyFiles.of(KeyImage.seal(header, key.payload, key.dek)))
    }

    /** Verifies the checksum, decrypts, runs [block], then clears the key from memory. */
    @Synchronized fun <T> read(dek: ByteArray, block: (Payload) -> T): T {
        val payload = KeyImage.parse(store.read().image).open(dek)
        try { return block(payload) } finally { payload.wipe() }
    }

    /** Like [read], then writes the changed key back. [block] also gets the new generation number. */
    @Synchronized fun <T> update(dek: ByteArray, block: (Payload, Long) -> T): T {
        val image = KeyImage.parse(store.read().image)
        val payload = image.open(dek)
        try {
            val generation = image.header.generation + 1
            val result = block(payload, generation)
            val header = image.header.with(generation, image.header.device, payload.credentials)
            store.write(KeyFiles.of(KeyImage.seal(header, payload, dek)))
            return result
        } finally {
            payload.wipe()
        }
    }

    fun now() = clock()

    companion object {
        const val MIN_PASSPHRASE = 12
        private const val ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

        /** 25 random characters, about 123 bits. */
        fun suggestPassphrase(): String =
            (1..5).joinToString("-") { (1..5).map { ALPHABET[Crypto.random.nextInt(ALPHABET.length)] }.joinToString("") }
    }
}
