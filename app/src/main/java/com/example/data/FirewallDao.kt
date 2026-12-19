package com.example.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface FirewallDao {

    companion object {
        const val MAX_TRAFFIC_LOGS = 2500
    }

    // === App Rules ===
    @Query("SELECT * FROM app_rules ORDER BY isQuarantined DESC, isBypassedForBanking DESC, appName ASC")
    fun observeAppRules(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules WHERE isQuarantined = 1 ORDER BY appName ASC")
    fun observeQuarantinedApps(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules")
    suspend fun getAllAppRulesOnce(): List<AppRuleEntity>

    @Query("SELECT * FROM app_rules WHERE packageName = :packageName LIMIT 1")
    suspend fun getAppRule(packageName: String): AppRuleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAppRule(rule: AppRuleEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAppRulesIfMissing(rules: List<AppRuleEntity>)

    @Query("UPDATE app_rules SET isBypassedForBanking = :bypassed, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateBypassForBanking(
        packageName: String,
        bypassed: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET isInternetBlocked = :blocked, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateInternetBlocked(
        packageName: String,
        blocked: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET isAdBlockEnabled = :enabled, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateAdBlockEnabled(
        packageName: String,
        enabled: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET allowWifi = :allowWifi, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateAllowWifi(
        packageName: String,
        allowWifi: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET allowMobileData = :allowMobileData, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateAllowMobileData(
        packageName: String,
        allowMobileData: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET blockWhenScreenOff = :blockWhenScreenOff, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateBlockWhenScreenOff(
        packageName: String,
        blockWhenScreenOff: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET isQuarantined = :quarantined, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateQuarantined(
        packageName: String,
        quarantined: Boolean,
        timestamp: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET blockedCount = blockedCount + 1, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun incrementAppBlockedCount(packageName: String, timestamp: Long = System.currentTimeMillis())

    @Query("DELETE FROM app_rules WHERE packageName = :packageName")
    suspend fun deleteAppRule(packageName: String)

    // === Traffic Logs (Rolling 2,500-entry window) ===
    @Query("SELECT * FROM traffic_logs ORDER BY timestamp DESC, id DESC LIMIT 250")
    fun observeRecentTrafficLogs(): Flow<List<TrafficLogEntity>>

    @Query("SELECT * FROM traffic_logs ORDER BY timestamp DESC, id DESC LIMIT :limit")
    suspend fun getLatestTrafficLogsOnce(limit: Int = MAX_TRAFFIC_LOGS): List<TrafficLogEntity>

    @Query("SELECT COUNT(*) FROM traffic_logs WHERE isBlocked = 1")
    fun observeBlockedTrafficCount(): Flow<Int>

    @Query(
        "SELECT COUNT(*) FROM traffic_logs WHERE isBlocked = 1 AND " +
            "blockReason IN ('HOST_BLOCK', 'REGEX_AD_PATTERN', 'IP_AD_RANGE')"
    )
    fun observeAdsBlockedCount(): Flow<Int>

    @Query(
        "SELECT COUNT(*) FROM traffic_logs WHERE isBlocked = 1 AND " +
            "blockReason IN ('CNAME_CLOAK', 'DOH_LEAK', 'OEM_TELEMETRY', 'TRACKER_BLOCK', 'PHISHING_BLOCK', 'QUARANTINE', 'NETWORK_POLICY', 'APP_FIREWALL', 'CUSTOM_RULE')"
    )
    fun observeLeaksStoppedCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM traffic_logs")
    fun observeTotalTrafficCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertTrafficLog(log: TrafficLogEntity): Long

    @Query(
        "DELETE FROM traffic_logs WHERE id NOT IN (" +
            "SELECT id FROM traffic_logs ORDER BY timestamp DESC, id DESC LIMIT :maxRows" +
            ")"
    )
    suspend fun trimTrafficLogsToLatest(maxRows: Int = MAX_TRAFFIC_LOGS)

    @Transaction
    suspend fun insertTrafficLogWithRollingCleanup(
        log: TrafficLogEntity,
        maxRows: Int = MAX_TRAFFIC_LOGS
    ) {
        insertTrafficLog(log)
        trimTrafficLogsToLatest(maxRows)
    }

    @Query("DELETE FROM traffic_logs")
    suspend fun clearTrafficLogs()

    // === Custom Domain Rules ===
    @Query("SELECT * FROM custom_domain_rules ORDER BY createdAt DESC")
    fun observeCustomDomainRules(): Flow<List<CustomDomainRuleEntity>>

    @Query("SELECT * FROM custom_domain_rules")
    suspend fun getCustomDomainRulesOnce(): List<CustomDomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertCustomDomainRule(rule: CustomDomainRuleEntity)

    @Query("DELETE FROM custom_domain_rules WHERE domain = :domain")
    suspend fun deleteCustomDomainRule(domain: String)

    // === Sanitized Links ===
    @Query("SELECT * FROM sanitized_links ORDER BY timestamp DESC LIMIT 100")
    fun observeSanitizedLinks(): Flow<List<SanitizedLinkEntity>>

    @Query("SELECT COALESCE(SUM(strippedCount), 0) FROM sanitized_links")
    fun observeTotalStrippedParams(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSanitizedLink(link: SanitizedLinkEntity)

    @Query("DELETE FROM sanitized_links")
    suspend fun clearSanitizedLinks()

    // === Remote Filter Lists ===
    @Query("SELECT * FROM filter_lists ORDER BY isBuiltIn DESC, name ASC")
    fun observeFilterLists(): Flow<List<FilterListEntity>>

    @Query("SELECT * FROM filter_lists ORDER BY isBuiltIn DESC, name ASC")
    suspend fun getFilterListsOnce(): List<FilterListEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFilterList(filterList: FilterListEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFilterLists(filterLists: List<FilterListEntity>)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertFilterListsIfMissing(filterLists: List<FilterListEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAppRules(rules: List<AppRuleEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertCustomDomainRules(rules: List<CustomDomainRuleEntity>)

    @Query("DELETE FROM custom_domain_rules")
    suspend fun clearCustomDomainRules()

    @Query("UPDATE filter_lists SET isEnabled = :enabled WHERE id = :id")
    suspend fun updateFilterListEnabled(id: String, enabled: Boolean)

    @Query("UPDATE filter_lists SET url = :url WHERE id = :id")
    suspend fun updateFilterListUrl(id: String, url: String)

    @Query(
        "UPDATE filter_lists SET ruleCount = :ruleCount, lastSyncedAt = :lastSyncedAt, lastStatus = :lastStatus WHERE id = :id"
    )
    suspend fun updateFilterListSyncStatus(
        id: String,
        ruleCount: Int,
        lastSyncedAt: Long,
        lastStatus: String
    )

    @Query("DELETE FROM filter_lists WHERE id = :id AND isBuiltIn = 0")
    suspend fun deleteCustomFilterList(id: String)
}
