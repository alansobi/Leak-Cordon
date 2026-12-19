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
        const val HAGEZI_PRO_ID = "hagezi_pro"
        const val HAGEZI_PRIMARY_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt"
        const val HAGEZI_FALLBACK_URL = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/pro.txt"

        fun candidateUrlsFor(list: FilterListEntity): List<String> {
            return if (list.id == HAGEZI_PRO_ID || isLegacyHageziUrl(list.url)) {
                listOf(HAGEZI_PRIMARY_URL, HAGEZI_FALLBACK_URL)
            } else {
                listOf(list.url.trim())
            }
        }

        fun isLegacyHageziUrl(url: String): Boolean {
            return url.contains("cdn.jsdelivr.net", ignoreCase = true) &&
                url.contains("hagezi", ignoreCase = true)
        }

        fun defaultBuiltIns(): List<FilterListEntity> = listOf(
            FilterListEntity(
                id = HAGEZI_PRO_ID,
                name = "HaGeZi Multi PRO",
                url = HAGEZI_PRIMARY_URL,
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
