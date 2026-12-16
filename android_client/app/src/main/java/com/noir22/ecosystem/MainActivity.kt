package com.noir22.ecosystem

import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val keystore = Noir22CryptoKeystore()
        val devicePubKey = keystore.ensureDeviceSigningKey()
        val offlineCodec = Noir22OfflineCodec(keystore)

        setContent {
            Noir22AndroidScreen(
                deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
                androidVersion = Build.VERSION.RELEASE ?: "15",
                devicePubKey = devicePubKey,
                offlineCodec = offlineCodec
            )
        }
    }
}

@Composable
fun Noir22AndroidScreen(
    deviceModel: String,
    androidVersion: String,
    devicePubKey: String,
    offlineCodec: Noir22OfflineCodec
) {
    val bg = Color(0xFF06080C)
    val card = Color(0xFF0D131D)
    val cyan = Color(0xFF00E5FF)
    val muted = Color(0xFF8EA4BE)
    val scope = rememberCoroutineScope()

    var activeTab by remember { mutableIntStateOf(0) }
    var offerInput by remember { mutableStateOf("") }
    var responseOutput by remember { mutableStateOf("") }
    var sasCode by remember { mutableStateOf("Pending") }
    var chirpToken by remember { mutableStateOf("NOIR22-OFFLINE-424242") }
    var statusMessage by remember { mutableStateOf("Isolated State: LEVEL 0 - UNKNOWN") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(bg)
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("NOIR22 // MOBILE DEVICE ENGINE", color = cyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        Text(
            Noir22PairingClient.ENROLLMENT_GREETING,
            color = Color.White,
            fontSize = 20.sp,
            fontWeight = FontWeight.SemiBold
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("Identity", "Zero-Radio Offline", "Device Info").forEachIndexed { idx, label ->
                Button(
                    onClick = { activeTab = idx },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (activeTab == idx) cyan else Color(0xFF132033),
                        contentColor = if (activeTab == idx) Color(0xFF041018) else Color.White
                    )
                ) {
                    Text(label, fontSize = 12.sp)
                }
            }
        }

        if (activeTab == 0) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(card, RoundedCornerShape(12.dp))
                    .border(1.dp, cyan.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("ISOLATED INSTALLATION (LEVEL 0 - UNKNOWN)", color = cyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    Text(
                        "Private NOIR22 memory, credentials, and owner profile remain locked until canonical owner verification succeeds.",
                        color = muted,
                        fontSize = 13.sp
                    )
                    Text("Status: $statusMessage", color = Color.White, fontSize = 13.sp)
                }
            }
        } else if (activeTab == 1) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(card, RoundedCornerShape(12.dp))
                    .border(1.dp, cyan.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("ZERO-RADIO AIR-GAPPED PAIRING (NO WI-FI / NO BLUETOOTH)", color = cyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = chirpToken,
                        onValueChange = { chirpToken = it },
                        label = { Text("Acoustic Chirp Token (<= 24 chars)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            scope.launch(Dispatchers.Default) {
                                offlineCodec.playAcousticChirp(chirpToken)
                            }
                            statusMessage = "Emitted 1850/2650 Hz FSK Acoustic Chirp"
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = cyan, contentColor = Color(0xFF041018))
                    ) {
                        Text("Emit Acoustic Pairing Chirp (Speaker)")
                    }
                    OutlinedTextField(
                        value = offerInput,
                        onValueChange = { offerInput = it },
                        label = { Text("Paste PC Offer QR JSON (NOIR22-AIRGAP-OFFER-v1)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            try {
                                val (respJson, sas) = offlineCodec.signAirgapResponseFromOffer(offerInput, "android-mobile")
                                responseOutput = respJson
                                sasCode = sas
                                statusMessage = "Signed Offline Response QR (SAS $sas)"
                            } catch (e: Exception) {
                                statusMessage = "Invalid Offer QR: ${e.message}"
                            }
                        }
                    ) {
                        Text("Sign Offline Response (Android Keystore)")
                    }
                    Text("SAS Verification Code: $sasCode", color = cyan, fontWeight = FontWeight.Bold)
                    if (responseOutput.isNotEmpty()) {
                        Text(responseOutput, color = muted, fontSize = 11.sp)
                    }
                }
            }
        } else {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(card, RoundedCornerShape(12.dp))
                    .border(1.dp, cyan.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                    .padding(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("HARDWARE-BOUND IDENTITY", color = cyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    Text("Device: $deviceModel (Android $androidVersion)", color = Color.White, fontSize = 13.sp)
                    Text("Keystore EC Public Key: ${devicePubKey.take(40)}...", color = muted, fontSize = 12.sp)
                }
            }
        }
    }
}
