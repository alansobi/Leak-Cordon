package com.example.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

enum class BlockReason {
    HOST_BLOCK,
    REGEX_AD_PATTERN,
    CNAME_CLOAK,
    IP_AD_RANGE,
    DOH_LEAK,
    OEM_TELEMETRY,
    TRACKER_BLOCK,
    PHISHING_BLOCK,
    WEBRTC_STUN,
    QUARANTINE,
    NETWORK_POLICY,
    APP_FIREWALL,
    CUSTOM_RULE,
    WHITELISTED,
    ALLOWED
}

@Entity(
    tableName = "traffic_logs",
    indices = [Index(value = ["timestamp"]), Index(value = ["isBlocked"])]
)
data class TrafficLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val appName: String,
    val packageName: String,
    val domain: String,
    val queryType: String = "A",
    val isBlocked: Boolean,
    val blockReason: String,
    val companyName: String? = null,
    val trackerCategory: String? = null
)
