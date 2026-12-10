package com.example.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface LeakCordonDao {

    @Query("SELECT * FROM app_rules ORDER BY isBankingApp DESC, appName ASC")
    fun observeAppRules(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules")
    suspend fun getAllAppRulesOnce(): List<AppRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAppRule(rule: AppRuleEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAppRulesIfMissing(rules: List<AppRuleEntity>)

    @Query("UPDATE app_rules SET firewallMode = :mode, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateAppFirewallMode(packageName: String, mode: String, timestamp: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockedCount = blockedCount + 1, lastUpdatedAt = :timestamp WHERE packageName = :packageName")
    suspend fun incrementAppBlockedCount(packageName: String, timestamp: Long = System.currentTimeMillis())

    @Query("SELECT * FROM dns_logs ORDER BY timestamp DESC LIMIT 200")
    fun observeRecentDnsLogs(): Flow<List<DnsLogEntity>>

    @Query("SELECT COUNT(*) FROM dns_logs WHERE action = 'BLOCKED'")
    fun observeBlockedDnsCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM dns_logs")
    fun observeTotalDnsCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertDnsLog(log: DnsLogEntity)

    @Query("DELETE FROM dns_logs")
    suspend fun clearDnsLogs()

    @Query("SELECT * FROM custom_domain_rules ORDER BY createdAt DESC")
    fun observeCustomDomainRules(): Flow<List<CustomDomainRuleEntity>>

    @Query("SELECT * FROM custom_domain_rules")
    suspend fun getCustomDomainRulesOnce(): List<CustomDomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertCustomDomainRule(rule: CustomDomainRuleEntity)

    @Query("DELETE FROM custom_domain_rules WHERE domain = :domain")
    suspend fun deleteCustomDomainRule(domain: String)

    @Query("SELECT * FROM sanitized_links ORDER BY timestamp DESC LIMIT 100")
    fun observeSanitizedLinks(): Flow<List<SanitizedLinkEntity>>

    @Query("SELECT COALESCE(SUM(strippedCount), 0) FROM sanitized_links")
    fun observeTotalStrippedParams(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSanitizedLink(link: SanitizedLinkEntity)

    @Query("DELETE FROM sanitized_links")
    suspend fun clearSanitizedLinks()
}
