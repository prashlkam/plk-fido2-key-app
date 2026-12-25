package dev.plk.fido2key.core.cloud

import dev.plk.fido2key.core.key.Crypto
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64

/** One browser sign-in for OneDrive: OAuth 2.0 authorization code with PKCE. No token is ever stored. */
class MicrosoftSignIn(private val clientId: String, private val redirectUri: String, private val base: String = "https://login.microsoftonline.com") {
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val verifier = b64.encodeToString(Crypto.randomBytes(32))
    val state: String = b64.encodeToString(Crypto.randomBytes(16))

    val url: String = "$base/consumers/oauth2/v2.0/authorize?client_id=${enc(clientId)}&response_type=code" +
        "&redirect_uri=${enc(redirectUri)}&response_mode=query&scope=${enc(SCOPE)}&state=$state&prompt=select_account" +
        "&code_challenge=${b64.encodeToString(Crypto.sha256(verifier.toByteArray()))}&code_challenge_method=S256"

    fun redeem(code: String): String {
        val form = "client_id=${enc(clientId)}&grant_type=authorization_code&code=${enc(code)}" +
            "&redirect_uri=${enc(redirectUri)}&code_verifier=$verifier&scope=${enc(SCOPE)}"
        val c = URL("$base/consumers/oauth2/v2.0/token").openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 20_000
            c.readTimeout = 30_000
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            c.outputStream.use { it.write(form.toByteArray()) }
            val ok = c.responseCode in 200..299
            val text = (if (ok) c.inputStream else c.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
            if (!ok) {
                val reason = runCatching { JSONObject(text).getString("error_description").lineSequence().first() }.getOrNull()
                throw CloudException(c.responseCode, reason ?: "Microsoft sign-in failed")
            }
            return JSONObject(text).getString("access_token")
        } finally {
            c.disconnect()
        }
    }

    private companion object { const val SCOPE = "Files.ReadWrite.AppFolder" }
}
