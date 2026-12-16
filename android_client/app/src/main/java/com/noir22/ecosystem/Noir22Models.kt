package com.noir22.ecosystem

enum class TrustLevel(val level: Int, val label: String) {
    UNKNOWN(0, "LEVEL 0 - UNKNOWN (ISOLATED)"),
    VERIFIED(1, "LEVEL 1 - VERIFIED"),
    TRUSTED(2, "LEVEL 2 - TRUSTED"),
    PRIMARY(3, "LEVEL 3 - PRIMARY")
}

data class Noir22DeviceIdentity(
    val deviceId: String,
    val deviceName: String,
    val model: String,
    val osVersion: String,
    val signPublicKeyB64: String,
    val dhPublicKeyB64: String,
    val trustLevel: TrustLevel = TrustLevel.UNKNOWN,
    val canonicalOwnerId: String? = null,
    val grantedPermissions: Set<String> = emptySet(),
    val revoked: Boolean = false
)

data class PairingChallengePayload(
    val proto: String = "NOIR22-PAIR-v1",
    val challengeId: String,
    val deviceId: String,
    val pairingCode: String,
    val nonceB64: String,
    val expiresAt: String
)
