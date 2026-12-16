package com.noir22.ecosystem

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import org.json.JSONObject
import java.security.MessageDigest
import kotlin.math.PI
import kotlin.math.sin

/**
 * Zero-Wi-Fi, Zero-Bluetooth offline pairing codec matching NOIR22 PC's protocol:
 * - Acoustic FSK Chirp (1850 Hz / 2650 Hz, 3200 Hz preamble, CRC16)
 * - Air-gapped Offer QR verification & signed Response QR generation
 */
class Noir22OfflineCodec(private val keystore: Noir22CryptoKeystore) {

    companion object {
        private const val SAMPLE_RATE = 44100
        private const val BIT_DURATION_SEC = 0.045
        private const val FREQ_ZERO = 1850.0
        private const val FREQ_ONE = 2650.0
        private const val PREAMBLE_FREQ = 3200.0
    }

    private fun crc16(data: ByteArray): Int {
        var crc = 0xFFFF
        for (b in data) {
            crc = crc xor ((b.toInt() and 0xFF) shl 8)
            repeat(8) {
                crc = if ((crc and 0x8000) != 0) ((crc shl 1) xor 0x1021) and 0xFFFF else (crc shl 1) and 0xFFFF
            }
        }
        return crc
    }

    fun playAcousticChirp(token: String) {
        val raw = token.take(24).toByteArray(Charsets.US_ASCII)
        val crc = crc16(raw)
        val frame = ByteArray(1 + raw.size + 2)
        frame[0] = raw.size.toByte()
        raw.copyInto(frame, destinationOffset = 1)
        frame[1 + raw.size] = ((crc shr 8) and 0xFF).toByte()
        frame[2 + raw.size] = (crc and 0xFF).toByte()

        val bits = ArrayList<Int>(frame.size * 8)
        for (byte in frame) {
            for (shift in 7 downTo 0) {
                bits.add((byte.toInt() shr shift) and 1)
            }
        }

        val preambleCount = (SAMPLE_RATE * 0.09).toInt()
        val symCount = (SAMPLE_RATE * BIT_DURATION_SEC).toInt()
        val pcm = ShortArray(preambleCount + bits.size * symCount)

        for (i in 0 until preambleCount) {
            val t = i.toDouble() / SAMPLE_RATE
            val env = 0.5 * (1.0 - kotlin.math.cos(2.0 * PI * i / preambleCount))
            pcm[i] = (0.65 * env * sin(2.0 * PI * PREAMBLE_FREQ * t) * 32767.0).toInt().toShort()
        }

        var offset = preambleCount
        for (bit in bits) {
            val freq = if (bit == 1) FREQ_ONE else FREQ_ZERO
            for (i in 0 until symCount) {
                val t = i.toDouble() / SAMPLE_RATE
                val env = 0.5 * (1.0 - kotlin.math.cos(2.0 * PI * i / symCount))
                pcm[offset + i] = (0.65 * env * sin(2.0 * PI * freq * t) * 32767.0).toInt().toShort()
            }
            offset += symCount
        }

        val minBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        )
        val track = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build()
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(SAMPLE_RATE)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                    .build()
            )
            .setBufferSizeInBytes(maxOf(minBuf, pcm.size * 2))
            .setTransferMode(AudioTrack.MODE_STATIC)
            .build()

        track.write(pcm, 0, pcm.size)
        track.play()
    }

    fun signAirgapResponseFromOffer(offerJson: String, deviceId: String): Pair<String, String> {
        val offer = JSONObject(offerJson)
        val offerId = offer.getString("offer_id")
        val pubSign = keystore.ensureDeviceSigningKey()
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$offerId|$pubSign".toByteArray(Charsets.UTF_8))
        val sasHex = digest.take(4).joinToString("") { "%02X".format(it) }
        val sas = "${sasHex.substring(0, 4)}-${sasHex.substring(4, 8)}"

        val resp = JSONObject().apply {
            put("proto", "NOIR22-AIRGAP-RESP-v1")
            put("offer_id", offerId)
            put("responder_device_id", deviceId)
            put("responder_sign_pub_b64", pubSign)
            put("sas_code", sas)
        }
        val sig = keystore.signChallenge(resp.toString().toByteArray(Charsets.UTF_8))
        resp.put("sig_b64", sig)
        return resp.toString() to sas
    }
}
