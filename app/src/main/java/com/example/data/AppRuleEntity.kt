package com.example.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "app_rules")
data class AppRuleEntity(
    @PrimaryKey val packageName: String,
    val appName: String,
    val isBypassedForBanking: Boolean = false,
    val isInternetBlocked: Boolean = false,
    val isAdBlockEnabled: Boolean = true,
    val allowWifi: Boolean = true,
    val allowMobileData: Boolean = true,
    val blockWhenScreenOff: Boolean = false,
    val isQuarantined: Boolean = false,
    val blockedCount: Int = 0,
    val lastUpdatedAt: Long = System.currentTimeMillis()
)
