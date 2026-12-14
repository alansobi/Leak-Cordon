package com.example.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "filter_lists")
data class FilterListEntity(
    @PrimaryKey val id: String,
    val name: String,
    val url: String,
    val isEnabled: Boolean = false,
    val ruleCount: Int = 0,
    val lastSyncedAt: Long = 0L,
    val lastStatus: String = "Not synced",
    val isBuiltIn: Boolean = false
) {
    companion object {
        fun defaultBuiltIns(): List<FilterListEntity> = listOf(
            FilterListEntity(
                id = "hagezi_pro",
                name = "HaGeZi Multi PRO",
                url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
                isEnabled = true,
                ruleCount = 0,
                lastSyncedAt = 0L,
                lastStatus = "Ready (Wi-Fi sync)",
                isBuiltIn = true
            ),
            FilterListEntity(
                id = "oisd_big",
                name = "OISD Big",
                url = "https://big.oisd.nl/",
                isEnabled = false,
                ruleCount = 0,
                lastSyncedAt = 0L,
                lastStatus = "Disabled",
                isBuiltIn = true
            ),
            FilterListEntity(
                id = "stevenblack_unified",
                name = "StevenBlack Unified",
                url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                isEnabled = false,
                ruleCount = 0,
                lastSyncedAt = 0L,
                lastStatus = "Disabled",
                isBuiltIn = true
            )
        )
    }
}
