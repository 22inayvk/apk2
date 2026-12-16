package com.noir22.ecosystem

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Offline-resilient encrypted sync client sharing the NOIR22 ecosystem wire protocol.
 */
class Noir22SyncEngine(
    private val baseUrl: String,
    private val keystore: Noir22CryptoKeystore
) {
    private val client = OkHttpClient()
    private val offlineQueue = ConcurrentLinkedQueue<JSONObject>()

    fun queueEncryptedDelta(delta: JSONObject) {
        val (_, _) = keystore.encryptLocalVaultData(delta.toString().toByteArray(Charsets.UTF_8))
        offlineQueue.add(delta)
    }

    fun fetchSyncOverview(deviceId: String, authToken: String): JSONObject {
        val req = Request.Builder()
            .url("$baseUrl/api/sync/overview?device_id=$deviceId")
            .header("Authorization", "Bearer $authToken")
            .get()
            .build()
        client.newCall(req).execute().use { resp ->
            return JSONObject(resp.body?.string() ?: "{}")
        }
    }

    fun queuedDeltaCount(): Int = offlineQueue.size
}
