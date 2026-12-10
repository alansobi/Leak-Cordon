package com.example.data.repository

import android.content.Context
import com.example.data.db.AppFirewallMode
import com.example.data.db.AppRuleEntity
import com.example.data.db.CustomDomainRuleEntity
import com.example.data.db.DnsLogEntity
import com.example.data.db.LeakCordonDao
import com.example.data.db.LeakCordonDatabase
import com.example.data.db.SanitizedLinkEntity
import com.example.data.prefs.FirewallPreferences
import com.example.data.prefs.FirewallSettings
import com.example.engine.BankingAppDetector
import com.example.engine.DnsPacketParser
import com.example.engine.DomainVerdict
import com.example.engine.LinkSanitizerEngine
import com.example.engine.SanitizeResult
import com.example.engine.TrackerBlocklistEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class LeakCordonRepository(
    private val context: Context,
    private val dao: LeakCordonDao = LeakCordonDatabase.getInstance(context).leakCordonDao(),
    val preferences: FirewallPreferences = FirewallPreferences(context)
) {

    val settingsFlow: Flow<FirewallSettings> = preferences.settingsFlow
    val appRulesFlow: Flow<List<AppRuleEntity>> = dao.observeAppRules()
    val recentDnsLogsFlow: Flow<List<DnsLogEntity>> = dao.observeRecentDnsLogs()
    val blockedDnsCountFlow: Flow<Int> = dao.observeBlockedDnsCount()
    val totalDnsCountFlow: Flow<Int> = dao.observeTotalDnsCount()
    val customDomainRulesFlow: Flow<List<CustomDomainRuleEntity>> = dao.observeCustomDomainRules()
    val sanitizedLinksFlow: Flow<List<SanitizedLinkEntity>> = dao.observeSanitizedLinks()
    val totalStrippedParamsFlow: Flow<Int> = dao.observeTotalStrippedParams()

    suspend fun syncInstalledApps() = withContext(Dispatchers.IO) {
        val scanned = BankingAppDetector.scanInstalledApps(context)
        dao.insertAppRulesIfMissing(scanned)
    }

    suspend fun setAppFirewallMode(packageName: String, mode: AppFirewallMode) =
        withContext(Dispatchers.IO) {
            dao.updateAppFirewallMode(packageName, mode.name)
        }

    suspend fun getAllAppRulesOnce(): List<AppRuleEntity> = withContext(Dispatchers.IO) {
        dao.getAllAppRulesOnce()
    }

    suspend fun getCustomDomainRulesOnce(): List<CustomDomainRuleEntity> = withContext(Dispatchers.IO) {
        dao.getCustomDomainRulesOnce()
    }

    suspend fun addCustomDomainRule(domain: String, ruleType: String, category: String = "Custom") =
        withContext(Dispatchers.IO) {
            val clean = domain.trim().trimEnd('.').lowercase()
            if (clean.isNotEmpty()) {
                dao.upsertCustomDomainRule(
                    CustomDomainRuleEntity(
                        domain = clean,
                        ruleType = ruleType,
                        category = category
                    )
                )
            }
        }

    suspend fun removeCustomDomainRule(domain: String) = withContext(Dispatchers.IO) {
        dao.deleteCustomDomainRule(domain)
    }

    suspend fun logDnsInspection(
        domain: String,
        category: String,
        action: String,
        packageName: String,
        queryType: String
    ) = withContext(Dispatchers.IO) {
        dao.insertDnsLog(
            DnsLogEntity(
                domain = domain,
                category = category,
                action = action,
                packageName = packageName,
                queryType = queryType
            )
        )
        if (action == "BLOCKED" && packageName != "system") {
            dao.incrementAppBlockedCount(packageName)
        }
        preferences.incrementPacketsInspected(1L)
    }

    suspend fun clearDnsLogs() = withContext(Dispatchers.IO) {
        dao.clearDnsLogs()
    }

    /**
     * Runs a real wire-format IPv4/UDP DNS query through DnsPacketParser + TrackerBlocklistEngine
     * and records the inspection in Room.
     */
    suspend fun probeDomainLocally(domainInput: String, packageName: String = "local.probe"): DomainVerdict =
        withContext(Dispatchers.IO) {
            val settings = preferences.getSnapshot()
            val customRules = dao.getCustomDomainRulesOnce()
            val wirePacket = DnsPacketParser.buildTestIpv4UdpDnsQuery(domainInput.trim())
            val parsed = DnsPacketParser.parseIpv4UdpDnsQuery(wirePacket, wirePacket.size)
            val targetDomain = parsed?.domain ?: domainInput.trim().lowercase()
            val verdict = TrackerBlocklistEngine.evaluateDomain(
                rawDomain = targetDomain,
                customRules = customRules,
                strictMode = settings.strictTrackerBlocking
            )
            if (verdict.blocked && parsed != null) {
                // Generate RFC 1035 NXDOMAIN sinkhole frame locally to validate response builder
                DnsPacketParser.buildSinkholeDnsResponse(parsed)
            }
            dao.insertDnsLog(
                DnsLogEntity(
                    domain = verdict.domain,
                    category = verdict.category,
                    action = if (verdict.blocked) "BLOCKED" else "ALLOWED",
                    packageName = packageName,
                    queryType = parsed?.qTypeName ?: "A"
                )
            )
            preferences.incrementPacketsInspected(1L)
            verdict
        }

    suspend fun sanitizeAndSaveLink(rawInput: String): SanitizeResult? = withContext(Dispatchers.IO) {
        val result = LinkSanitizerEngine.sanitizeTextOrUrl(rawInput) ?: return@withContext null
        dao.insertSanitizedLink(
            SanitizedLinkEntity(
                originalUrl = result.originalUrl,
                cleanUrl = result.cleanUrl,
                strippedParams = result.strippedParams.joinToString(", "),
                strippedCount = result.strippedParams.size
            )
        )
        result
    }

    suspend fun clearSanitizedLinks() = withContext(Dispatchers.IO) {
        dao.clearSanitizedLinks()
    }
}
