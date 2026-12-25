package dev.plk.fido2key

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import dev.plk.fido2key.core.cloud.CloudStore
import dev.plk.fido2key.core.cloud.GoogleDriveStore
import dev.plk.fido2key.core.cloud.MicrosoftSignIn
import dev.plk.fido2key.core.cloud.OneDriveStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.MessageDigest
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

enum class Cloud(val label: String) { GOOGLE_DRIVE("Google Drive"), ONEDRIVE("OneDrive") }

/** Gets short-lived access to the app's own cloud folder. Must be created before the activity starts. */
class CloudSignIn(private val activity: ComponentActivity) {
    private var consent: CompletableDeferred<ActivityResult>? = null
    private var redirect: CompletableDeferred<Uri>? = null
    private var microsoft: MicrosoftSignIn? = null

    private val launcher = activity.registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) {
        consent?.complete(it)
    }

    suspend fun open(cloud: Cloud): CloudStore = when (cloud) {
        Cloud.GOOGLE_DRIVE -> google()
        Cloud.ONEDRIVE -> oneDrive()
    }

    private suspend fun google(): CloudStore {
        val request = AuthorizationRequest.builder()
            .setRequestedScopes(listOf(Scope("https://www.googleapis.com/auth/drive.appdata"))).build()
        val client = Identity.getAuthorizationClient(activity)
        try {
            var result: AuthorizationResult = suspendCancellableCoroutine { c ->
                client.authorize(request).addOnSuccessListener { c.resume(it) }.addOnFailureListener { c.resumeWithException(it) }
            }
            if (result.hasResolution()) {
                val answer = CompletableDeferred<ActivityResult>().also { consent = it }
                launcher.launch(IntentSenderRequest.Builder(result.pendingIntent!!.intentSender).build())
                result = client.getAuthorizationResultFromIntent(answer.await().data)
            }
            return GoogleDriveStore(result.accessToken ?: throw IOException("Google didn't grant access to the backup folder"))
        } catch (e: ApiException) {
            throw IOException(
                when (e.statusCode) {
                    CommonStatusCodes.CANCELED -> "Google sign-in was cancelled"
                    CommonStatusCodes.DEVELOPER_ERROR -> "Google Drive isn't set up for this build yet. See docs/SETUP.md."
                    else -> "Google sign-in failed (${CommonStatusCodes.getStatusCodeString(e.statusCode)})"
                }, e,
            )
        }
    }

    private suspend fun oneDrive(): CloudStore {
        val clientId = BuildConfig.ONEDRIVE_CLIENT_ID.ifEmpty { throw IOException("OneDrive isn't set up for this build yet. See docs/SETUP.md.") }
        val signIn = MicrosoftSignIn(clientId, redirectUri(activity)).also { microsoft = it }
        redirect?.cancel()
        val answer = CompletableDeferred<Uri>().also { redirect = it }
        try {
            activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(signIn.url)))
        } catch (e: ActivityNotFoundException) {
            throw IOException("Signing in to OneDrive needs a web browser", e)
        }
        val uri = answer.await()
        val code = uri.getQueryParameter("code")
            ?: throw IOException(if (uri.getQueryParameter("error") == "access_denied") "OneDrive sign-in was cancelled" else "OneDrive sign-in failed")
        return OneDriveStore(withContext(Dispatchers.IO) { signIn.redeem(code) })
    }

    /** Takes the browser's return from Microsoft; ignores anything that doesn't belong to the current sign-in. */
    fun onNewIntent(intent: Intent) {
        val uri = intent.data?.takeIf { it.scheme == "msauth" && it.isHierarchical } ?: return
        if (uri.getQueryParameter("state") == microsoft?.state) redirect?.complete(uri)
    }

    /** Lets the user give up on a browser sign-in that never came back. */
    fun abandon() { redirect?.completeExceptionally(IOException("Sign-in was cancelled")) }

    companion object {
        /** The redirect address Microsoft defines for Android apps: msauth://(package)/(URL-encoded signature hash). */
        @SuppressLint("PackageManagerGetSignatures")
        fun redirectUri(context: Context): String {
            val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val cert = info.signingInfo!!.apkContentsSigners.first().toByteArray()
            val hash = Base64.encodeToString(MessageDigest.getInstance("SHA-1").digest(cert), Base64.NO_WRAP)
            return "msauth://${context.packageName}/${Uri.encode(hash)}"
        }
    }
}
