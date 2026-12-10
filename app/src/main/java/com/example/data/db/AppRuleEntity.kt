package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

enum class AppFirewallMode {
    MONITOR,
    BLOCKED,
    BYPASS
}

@Entity(tableName = "app_rules")
data class AppRuleEntity(
    @PrimaryKey val packageName: String,
    val appName: String,
    val isBankingApp: Boolean,
    val firewallMode: String = if (isBankingApp) AppFirewallMode.BYPASS.name else AppFirewallMode.MONITOR.name,
    val blockedCount: Int = 0,
    val lastUpdatedAt: Long = System.currentTimeMillis()
)
