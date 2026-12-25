package dev.plk.fido2key.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import dev.plk.fido2key.core.cloud.*
import dev.plk.fido2key.core.key.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.time.Instant

/** Runs both cloud clients against a small imitation of each service's REST interface. */
class CloudTest {
    @get:Rule val tmp = TemporaryFolder()
    private class Stored(val id: String, val name: String, var data: ByteArray, val time: Long)
    private val files = linkedMapOf<String, Stored>()
    private var n = 0
    private var corruptUploads = false
    private var failUploadsContaining: String? = null
    private var tokenLeaked = false
    private lateinit var server: HttpServer
    private val base get() = "http://127.0.0.1:${server.address.port}"

    private fun add(name: String, data: ByteArray) {
        val id = "id${n++}"
        files[id] = Stored(id, name, if (corruptUploads) data.copyOf().also { it[0] = (it[0] + 1).toByte() } else data, 1_700_000_000L + n)
    }

    private fun HttpExchange.reply(code: Int, body: ByteArray = ByteArray(0)) {
        sendResponseHeaders(code, if (body.isEmpty()) -1 else body.size.toLong())
        if (body.isNotEmpty()) responseBody.write(body)
        close()
    }

    @Before fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { x ->
            val body = x.requestBody.readBytes()
            val path = x.requestURI.path
            val auth = x.requestHeaders.getFirst("Authorization")
            if (path.startsWith("/blob/")) {
                if (auth != null) tokenLeaked = true
                return@createContext x.reply(200, files[path.removePrefix("/blob/")]!!.data)
            }
            if (path.endsWith("/token")) {
                val form = String(body)
                val good = "code=the-code" in form && "code_verifier=" in form && "client_secret" !in form
                return@createContext if (good) x.reply(200, """{"access_token":"T"}""".toByteArray())
                else x.reply(400, """{"error_description":"bad code"}""".toByteArray())
            }
            if (auth != "Bearer T") return@createContext x.reply(401, """{"error":{"message":"no access"}}""".toByteArray())
            val fail = failUploadsContaining
            when {
                // Google Drive
                path == "/drive/v3/files" -> x.reply(200, JSONObject().put("files", JSONArray(files.values.map {
                    JSONObject().put("id", it.id).put("name", it.name).put("modifiedTime", Instant.ofEpochSecond(it.time).toString())
                })).toString().toByteArray())
                path == "/upload/drive/v3/files" -> {
                    val text = String(body, Charsets.ISO_8859_1)
                    val boundary = "--" + x.requestHeaders.getFirst("Content-Type").substringAfter("boundary=")
                    val parts = text.split(boundary)
                    val meta = JSONObject(parts[1].substringAfter("\r\n\r\n"))
                    assertEquals("appDataFolder", meta.getJSONArray("parents").getString(0))
                    val data = parts[2].substringAfter("\r\n\r\n").removeSuffix("\r\n").toByteArray(Charsets.ISO_8859_1)
                    if (fail != null && fail in meta.getString("name")) x.reply(503) else { add(meta.getString("name"), data); x.reply(200, "{}".toByteArray()) }
                }
                path.startsWith("/drive/v3/files/") -> {
                    val id = path.substringAfterLast('/')
                    if (x.requestMethod == "DELETE") { files.remove(id); x.reply(204) } else x.reply(200, files[id]!!.data)
                }
                // OneDrive
                path == "/me/drive/special/approot/children" -> x.reply(200, JSONObject().put("value", JSONArray(files.values.map {
                    JSONObject().put("id", it.id).put("name", it.name).put("lastModifiedDateTime", Instant.ofEpochSecond(it.time).toString())
                })).toString().toByteArray())
                x.requestMethod == "PUT" -> {
                    val name = URLDecoder.decode(path.substringAfter("approot:/").removeSuffix(":/content"), "UTF-8")
                    if (fail != null && fail in name) x.reply(503) else { add(name, body); x.reply(201, "{}".toByteArray()) }
                }
                path.startsWith("/me/drive/items/") && x.requestMethod == "DELETE" -> { files.remove(path.substringAfterLast('/')); x.reply(204) }
                path.startsWith("/me/drive/items/") -> {
                    x.responseHeaders.add("Location", "$base/blob/" + path.removePrefix("/me/drive/items/").removeSuffix("/content"))
                    x.reply(302)
                }
                else -> x.reply(404)
            }
        }
        server.start()
    }

    @After fun stop() = server.stop(0)

    private fun stores() = listOf(GoogleDriveStore("T", base), OneDriveStore("T", base))

    private fun key(): Pair<KeyVault, ByteArray> {
        val v = KeyVault(tmp.newFolder(), FAST_KDF)
        val k = v.generate(PASS.toCharArray())
        v.install(k, slot(), false)
        return v to k.dek
    }

    @Test fun backupAndRestoreRoundTrip() = stores().forEach { s ->
        files.clear()
        val (v, _) = key()
        Backups(s).save(v.header(), v.files())
        val b = Backups(s).list().single()
        assertEquals(v.files().hash, Backups(s).load(b).hash)
        KeyVault(tmp.newFolder(), FAST_KDF).openBackup(Backups(s).load(b), PASS.toCharArray())
        assertFalse(tokenLeaked)
    }

    @Test fun corruptedUploadIsNotReportedAsSuccess() = stores().forEach { s ->
        files.clear(); corruptUploads = true
        val (v, _) = key()
        assertThrows(DamagedKeyException::class.java) { Backups(s).save(v.header(), v.files()) }
        corruptUploads = false
    }

    @Test fun interruptedUploadKeepsTheEarlierBackup() = stores().forEach { s ->
        files.clear()
        val (v, dek) = key()
        Backups(s).save(v.header(), v.files())
        val first = v.files().hash
        v.update(dek) { p, g -> p.credentials += credential(1, g) }
        failUploadsContaining = ".sha256"
        assertThrows(CloudException::class.java) { Backups(s).save(v.header(), v.files()) }
        failUploadsContaining = null
        assertEquals(first, Backups(s).load(Backups(s).list().single()).hash)
    }

    @Test fun keepsThreeBackupsPerKeyAndNeverTouchesAnotherKeys() = stores().forEach { s ->
        files.clear()
        val (other, _) = key()
        Backups(s).save(other.header(), other.files())
        val (v, dek) = key()
        repeat(5) { v.update(dek) { p, g -> p.credentials += credential(it, g) }; Backups(s).save(v.header(), v.files()) }
        val all = Backups(s).list()
        assertEquals(4, all.size)
        assertEquals(listOf(5L, 4L, 3L), all.filter { it.keyId == v.header().keyId.hex().take(12) }.map { it.generation })
    }

    @Test fun serviceErrorsAreReadable() {
        val e = assertThrows(CloudException::class.java) { GoogleDriveStore("wrong", base).list() }
        assertEquals("no access", e.message)
    }

    @Test fun microsoftSignIn() {
        val s = MicrosoftSignIn("client", "msauth://pkg/sig%3D", base)
        assertTrue("code_challenge_method=S256" in s.url && "msauth%3A%2F%2Fpkg%2Fsig%253D" in s.url)
        assertEquals("T", s.redeem("the-code"))
        assertThrows(CloudException::class.java) { s.redeem("nope") }
    }
}
