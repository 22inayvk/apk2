package com.noir22.ecosystem

import android.content.Context
import android.os.Build
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Compatible wire-protocol client for pairing an Android phone or tablet
 * to the canonical NOIR22 owner identity without creating a second owner account.
 */
class Noir22PairingClient(
    private val context: Context,
    private val baseUrl: String,
    private val keystore: Noir22CryptoKeystore
) {
    companion object {
        const val ENROLLMENT_GREETING = "Welcome to NOIR22. Verify the Owner to Connect This Device."
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    }

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    fun startFreshIsolatedEnrollment(deviceName: String): JSONObject {
        val pubSign = keystore.ensureDeviceSigningKey()
        val body = JSONObject().apply {
            put("device_name", deviceName)
            put("device_type", "android_mobile")
            put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("os_name", "Android")
            put("os_version", Build.VERSION.RELEASE ?: "15")
            put("public_sign_key_b64", pubSign)
        }
        val req = Request.Builder()
            .url("$baseUrl/api/enrollment/start")
            .post(body.toString().toRequestBody(JSON_MEDIA))
            .build()
        client.newCall(req).execute().use { resp ->
            val text = resp.body?.string() ?: "{}"
            return JSONObject(text)
        }
    }

    fun submitOwnerPasswordFactor(challengeId: String, password: String): JSONObject {
        val body = JSONObject().apply {
            put("challenge_id", challengeId)
            put("password", password)
        }
        val req = Request.Builder()
            .url("$baseUrl/api/enrollment/verify-password")
            .post(body.toString().toRequestBody(JSON_MEDIA))
            .build()
        client.newCall(req).execute().use { resp ->
            return JSONObject(resp.body?.string() ?: "{}")
        }
    }

    fun purgeLocalNoir22VaultOnly() {
        // Strictly wipes only NOIR22's app-private directory, never user photos/files or OS files
        context.filesDir.resolve("noir22_vault").deleteRecursively()
    }
}
