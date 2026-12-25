package dev.plk.fido2key.core.cloud

import org.json.JSONObject
import java.time.Instant

class CloudFile(val id: String, val name: String, val modified: Long)

/** A private app folder in somebody's cloud storage. */
interface CloudStore {
    fun list(): List<CloudFile>
    fun upload(name: String, data: ByteArray)
    fun download(file: CloudFile): ByteArray
    fun delete(file: CloudFile)
}

/** Google Drive's hidden app data folder. */
class GoogleDriveStore(token: String, private val base: String = "https://www.googleapis.com") : CloudStore {
    private val http = Http(token)

    override fun list(): List<CloudFile> {
        val out = mutableListOf<CloudFile>()
        var page = ""
        do {
            val r = http.json("GET", "$base/drive/v3/files?spaces=appDataFolder&pageSize=100&fields=${enc("nextPageToken,files(id,name,modifiedTime)")}$page")
            val files = r.getJSONArray("files")
            for (i in 0 until files.length()) files.getJSONObject(i).let {
                out += CloudFile(it.getString("id"), it.getString("name"), Instant.parse(it.getString("modifiedTime")).toEpochMilli())
            }
            page = r.optString("nextPageToken").let { if (it.isEmpty()) "" else "&pageToken=${enc(it)}" }
        } while (page.isNotEmpty())
        return out
    }

    override fun upload(name: String, data: ByteArray) {
        val boundary = "plk-fido2-" + java.util.UUID.randomUUID()
        val meta = JSONObject().put("name", name).put("parents", org.json.JSONArray().put("appDataFolder"))
        val head = "--$boundary\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n$meta\r\n" +
            "--$boundary\r\nContent-Type: application/octet-stream\r\n\r\n"
        val body = head.toByteArray(Charsets.UTF_8) + data + "\r\n--$boundary--\r\n".toByteArray(Charsets.UTF_8)
        http.json("POST", "$base/upload/drive/v3/files?uploadType=multipart&fields=id", body, "multipart/related; boundary=$boundary")
    }

    override fun download(file: CloudFile) = http.bytes("GET", "$base/drive/v3/files/${enc(file.id)}?alt=media")
    override fun delete(file: CloudFile) { http.bytes("DELETE", "$base/drive/v3/files/${enc(file.id)}") }
}

/** The app's own folder in a personal OneDrive. */
class OneDriveStore(token: String, private val base: String = "https://graph.microsoft.com/v1.0") : CloudStore {
    private val http = Http(token)

    override fun list(): List<CloudFile> {
        val out = mutableListOf<CloudFile>()
        var url = "$base/me/drive/special/approot/children?\$select=id,name,lastModifiedDateTime"
        while (url.isNotEmpty()) {
            val r = http.json("GET", url)
            val files = r.getJSONArray("value")
            for (i in 0 until files.length()) files.getJSONObject(i).let {
                out += CloudFile(it.getString("id"), it.getString("name"), Instant.parse(it.getString("lastModifiedDateTime")).toEpochMilli())
            }
            url = r.optString("@odata.nextLink")
            if (url.isNotEmpty() && !url.startsWith(base)) throw CloudException(0, "Unexpected address from OneDrive")
        }
        return out
    }

    override fun upload(name: String, data: ByteArray) {
        http.json("PUT", "$base/me/drive/special/approot:/${enc(name)}:/content", data)
    }

    override fun download(file: CloudFile) = http.bytes("GET", "$base/me/drive/items/${enc(file.id)}/content")
    override fun delete(file: CloudFile) { http.bytes("DELETE", "$base/me/drive/items/${enc(file.id)}") }
}
