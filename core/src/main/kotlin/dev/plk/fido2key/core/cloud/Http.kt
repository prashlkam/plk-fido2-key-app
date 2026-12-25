package dev.plk.fido2key.core.cloud

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

class CloudException(val status: Int, message: String) : IOException(message)

internal fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

/** A minimal HTTPS client that never forwards the access token to a redirect target. */
internal class Http(private val token: String) {
    fun json(method: String, url: String, body: ByteArray? = null, type: String? = null): JSONObject {
        val r = bytes(method, url, body, type)
        return if (r.isEmpty()) JSONObject() else JSONObject(String(r, Charsets.UTF_8))
    }

    fun bytes(method: String, url: String, body: ByteArray? = null, type: String? = null): ByteArray {
        var target = URL(url)
        var authorize = true
        repeat(4) {
            val c = target.openConnection() as HttpURLConnection
            try {
                c.instanceFollowRedirects = false
                c.connectTimeout = 20_000
                c.readTimeout = 60_000
                c.requestMethod = method
                if (authorize) c.setRequestProperty("Authorization", "Bearer $token")
                if (body != null) {
                    c.doOutput = true
                    c.setRequestProperty("Content-Type", type ?: "application/octet-stream")
                    c.setFixedLengthStreamingMode(body.size)
                    c.outputStream.use { it.write(body) }
                }
                val status = c.responseCode
                if (status in 300..399 && method == "GET") {
                    val next = URL(target, c.getHeaderField("Location") ?: throw CloudException(status, "Bad redirect"))
                    if (target.protocol == "https" && next.protocol != "https") throw CloudException(status, "Insecure redirect")
                    target = next
                    authorize = false
                    return@repeat
                }
                if (status !in 200..299) {
                    val detail = c.errorStream?.use { it.readBytes() }?.let { String(it, Charsets.UTF_8) }.orEmpty()
                    val message = runCatching { JSONObject(detail).getJSONObject("error").getString("message") }.getOrNull()
                    throw CloudException(status, message ?: "The cloud service answered with error $status")
                }
                return c.inputStream.use { it.readBytes() }
            } finally {
                c.disconnect()
            }
        }
        throw CloudException(0, "Too many redirects")
    }
}
