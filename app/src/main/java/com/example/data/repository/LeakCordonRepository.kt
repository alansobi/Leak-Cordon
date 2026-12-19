package com.example.data.repository

import android.content.Context
import android.net.Uri
import com.example.FirewallApplication
import com.example.data.AppDatabase
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.ConfigBackupManager
import com.example.data.CustomDomainRuleEntity
import com.example.data.ExportedFileInfo
import com.example.data.FilterListEntity
import com.example.data.FirewallDao
import com.example.data.LeakCordonBackupConfig
import com.example.data.SanitizedLinkEntity
import com.example.data.TrafficLogEntity
import com.example.data.TrafficLogExporter
import com.example.data.prefs.FilterListStatePrefs
import com.example.data.prefs.FirewallPreferences
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode
import com.example.engine.BankingBypassManager
import com.example.engine.CidrRange
import com.example.engine.DnsPacketParser
import com.example.engine.DomainVerdict
import com.example.engine.LinkSanitizerEngine
import com.example.engine.LocalRuleBundle
import com.example.engine.RuleEngine
import com.example.engine.SanitizeResult
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.util.UUID

class LeakCordonRepository(
    private val context: Context,
    private val dao: FirewallDao = AppDatabase.getInstance(context).firewallDao(),
    val preferences: FirewallPreferences = FirewallPreferences(context),
    val filterListPrefs: FilterListStatePrefs = FilterListStatePrefs(context)
) {

    val settingsFlow: Flow<FirewallSettings> = preferences.settingsFlow
    val appRulesFlow: Flow<List<AppRuleEntity>> = dao.observeAppRules()
    val quarantinedAppsFlow: Flow<List<AppRuleEntity>> = dao.observeQuarantinedApps()
    val recentTrafficLogsFlow: Flow<List<TrafficLogEntity>> = dao.observeRecentTrafficLogs()
    val blockedTrafficCountFlow: Flow<Int> = dao.observeBlockedTrafficCount()
    val adsBlockedCountFlow: Flow<Int> = dao.observeAdsBlockedCount()
    val leaksStoppedCountFlow: Flow<Int> = dao.observeLeaksStoppedCount()
    val totalTrafficCountFlow: Flow<Int> = dao.observeTotalTrafficCount()
    val customDomainRulesFlow: Flow<List<CustomDomainRuleEntity>> = dao.observeCustomDomainRules()
    val sanitizedLinksFlow: Flow<List<SanitizedLinkEntity>> = dao.observeSanitizedLinks()
    val totalStrippedParamsFlow: Flow<Int> = dao.observeTotalStrippedParams()
    val filterListsFlow: Flow<List<FilterListEntity>> = dao.observeFilterLists()

    fun getLocalRuleBundle(): LocalRuleBundle = FirewallApplication.getRuleBundle(context)

    fun createRuleEngine(): RuleEngine = FirewallApplication.getRuleEngine(context)

    val compiledRemoteDomainCountFlow: StateFlow<Int> =
        FirewallApplication.getMappedDomainStore(context).compiledCountFlow

    fun getCompiledRemoteDomainCount(): Int =
        FirewallApplication.getMappedDomainStore(context).domainCount

    suspend fun ensureFilterListsSeeded() = withContext(Dispatchers.IO) {
        dao.insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())
        val lists = dao.getFilterListsOnce()
        for (item in lists) {
            if (item.id == FilterListEntity.HAGEZI_PRO_ID && FilterListEntity.isLegacyHageziUrl(item.url)) {
                dao.updateFilterListUrl(item.id, FilterListEntity.HAGEZI_PRIMARY_URL)
            }
            if (filterListPrefs.hasEnabledState(item.id)) {
                val persistedEnabled = filterListPrefs.isEnabled(item.id, item.isEnabled)
                if (persistedEnabled != item.isEnabled) {
                    dao.updateFilterListEnabled(item.id, persistedEnabled)
                }
            } else {
                filterListPrefs.setEnabled(item.id, item.isEnabled)
            }
        }
    }

    suspend fun recompileEnabledListsNow(): Int = withContext(Dispatchers.IO) {
        val store = FirewallApplication.getMappedDomainStore(context)
        val lists = dao.getFilterListsOnce()
        val enabledFiles = lists
            .filter { filterListPrefs.isEnabled(it.id, it.isEnabled) }
            .map { store.cacheFileForList(it.id) }
            .filter { it.isFile && it.length() > 0L }
        val count = store.compileFromFiles(enabledFiles)
        FirewallApplication.refreshRuleEngineFilterStore(context)
        LocalFirewallVpnService.hotReloadRulesIfActive()
        count
    }

    suspend fun toggleFilterList(id: String, enabled: Boolean) = withContext(Dispatchers.IO) {
        filterListPrefs.setEnabled(id, enabled)
        dao.updateFilterListEnabled(id, enabled)
        recompileEnabledListsNow()
    }

    suspend fun addCustomFilterList(name: String, rawUrl: String): Result<FilterListEntity> =
        withContext(Dispatchers.IO) {
            runCatching {
                val cleanUrl = rawUrl.trim()
                val parsed = java.net.URL(cleanUrl)
                require(parsed.protocol.equals("https", ignoreCase = true) && parsed.host.isNotBlank()) {
                    "Enter a valid https:// filter list URL"
                }
                val cleanName = name.trim().ifEmpty { parsed.host }
                val entity = FilterListEntity(
                    id = "custom_${UUID.randomUUID().toString().take(8)}",
                    name = cleanName,
                    url = cleanUrl,
                    isEnabled = true,
                    ruleCount = 0,
                    lastSyncedAt = 0L,
                    lastStatus = "Pending sync",
                    isBuiltIn = false
                )
                filterListPrefs.setEnabled(entity.id, true)
                dao.upsertFilterList(entity)
                entity
            }
        }

    suspend fun removeCustomFilterList(id: String) = withContext(Dispatchers.IO) {
        filterListPrefs.remove(id)
        dao.deleteCustomFilterList(id)
        FirewallApplication.getMappedDomainStore(context).deleteListCache(id)
        recompileEnabledListsNow()
    }

    suspend fun syncInstalledApps() = withContext(Dispatchers.IO) {
        val scanned = BankingBypassManager.scanInstalledApps(context)
        dao.insertAppRulesIfMissing(scanned)
    }

    suspend fun setBypassForBanking(packageName: String, bypassed: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateBypassForBanking(packageName, bypassed)
        }

    suspend fun setInternetBlocked(packageName: String, blocked: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateInternetBlocked(packageName, blocked)
        }

    suspend fun setAdBlockEnabled(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateAdBlockEnabled(packageName, enabled)
        }

    suspend fun setAllowWifi(packageName: String, allowWifi: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateAllowWifi(packageName, allowWifi)
        }

    suspend fun setAllowMobileData(packageName: String, allowMobileData: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateAllowMobileData(packageName, allowMobileData)
        }

    suspend fun setBlockWhenScreenOff(packageName: String, blockWhenScreenOff: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateBlockWhenScreenOff(packageName, blockWhenScreenOff)
        }

    suspend fun setQuarantined(packageName: String, quarantined: Boolean) =
        withContext(Dispatchers.IO) {
            dao.updateQuarantined(packageName, quarantined)
        }

    suspend fun removeAppRule(packageName: String) = withContext(Dispatchers.IO) {
        dao.deleteAppRule(packageName)
    }

    suspend fun getAllAppRulesOnce(): List<AppRuleEntity> = withContext(Dispatchers.IO) {
        dao.getAllAppRulesOnce()
    }

    suspend fun getCustomDomainRulesOnce(): List<CustomDomainRuleEntity> = withContext(Dispatchers.IO) {
        dao.getCustomDomainRulesOnce()
    }

    suspend fun addCustomDomainRule(domain: String, ruleType: String, category: String = "Custom") =
        withContext(Dispatchers.IO) {
            val trimmed = domain.trim()
            val clean = if (trimmed.startsWith("regex:", ignoreCase = true)) {
                "regex:" + trimmed.substringAfter(':').trim()
            } else {
                val stripped = trimmed
                    .removePrefix("https://")
                    .removePrefix("http://")
                    .substringBefore('/')
                    .substringBefore(':')
                    .trimEnd('.')
                    .lowercase()
                if (stripped.startsWith("*.") && stripped.length > 2) {
                    "*.${stripped.removePrefix("*.").trimStart('.')}"
                } else {
                    stripped.trimStart('.')
                }
            }
            if (clean.isNotEmpty() && clean != "regex:") {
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

    @Volatile
    private var logsSinceTrim = 0

    suspend fun logTrafficEvent(
        appName: String,
        packageName: String,
        domain: String,
        queryType: String,
        isBlocked: Boolean,
        blockReason: BlockReason,
        companyName: String? = null,
        trackerCategory: String? = null
    ) = withContext(Dispatchers.IO) {
        val attribution = createRuleEngine().lookupCompanyInfo(domain)
        val fallbackCategory = when (blockReason) {
            BlockReason.OEM_TELEMETRY -> "OEM Telemetry"
            BlockReason.TRACKER_BLOCK -> "Analytics & Telemetry"
            BlockReason.PHISHING_BLOCK -> "Phishing & Abuse"
            BlockReason.CNAME_CLOAK -> "CNAME Tracker"
            BlockReason.DOH_LEAK -> "Encrypted DNS Bypass"
            BlockReason.WEBRTC_STUN -> "WebRTC STUN Leak"
            BlockReason.QUARANTINE -> "Quarantined App"
            BlockReason.NETWORK_POLICY -> "Network / Mode Policy"
            else -> attribution?.category
        }
        val entity = TrafficLogEntity(
            appName = appName,
            packageName = packageName,
            domain = domain,
            queryType = queryType,
            isBlocked = isBlocked,
            blockReason = blockReason.name,
            companyName = companyName ?: attribution?.company,
            trackerCategory = trackerCategory ?: attribution?.category ?: fallbackCategory
        )
        logsSinceTrim++
        if (logsSinceTrim >= 50) {
            logsSinceTrim = 0
            dao.insertTrafficLogWithRollingCleanup(entity)
        } else {
            dao.insertTrafficLog(entity)
        }
        if (isBlocked && packageName != "system") {
            dao.incrementAppBlockedCount(packageName)
        }
        preferences.incrementTrafficCounters(blocked = isBlocked)
    }

    suspend fun clearTrafficLogs() = withContext(Dispatchers.IO) {
        dao.clearTrafficLogs()
    }

    suspend fun exportLogsAsCsv(): Result<ExportedFileInfo> = withContext(Dispatchers.IO) {
        val logs = dao.getLatestTrafficLogsOnce()
        TrafficLogExporter.exportCsvToDownloads(context, logs)
    }

    suspend fun exportLogsAsPcap(): Result<ExportedFileInfo> = withContext(Dispatchers.IO) {
        val logs = dao.getLatestTrafficLogsOnce()
        TrafficLogExporter.exportPcapToDownloads(context, logs)
    }

    /**
     * Runs a real wire-format IPv4/UDP DNS query (or raw IPv4 CIDR probe) through
     * RuleEngine + DnsPacketParser and logs the verdict into Room with 2,500-entry rolling retention.
     */
    suspend fun probeDomainLocally(
        domainOrIpInput: String,
        appName: String = "Local Wire Probe",
        packageName: String = "com.leakcordon.probe"
    ): DomainVerdict = withContext(Dispatchers.IO) {
        val settings = preferences.getSnapshot()
        val bundle = getLocalRuleBundle()
        val ruleEngine = createRuleEngine()
        val customRules = dao.getCustomDomainRulesOnce()
        val trimmed = domainOrIpInput.trim()
        val paymentSafe = settings.isPaymentSafeModeCurrentlyActive()
        val strictMode = settings.strictTrackerBlocking ||
            settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
            settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD
        val oemEnabled = settings.oemTelemetryBlockingEnabled ||
            settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN

        val isIpv4Literal = CidrRange.ipv4StringToInt(trimmed) != null
        val ipVerdict = if (isIpv4Literal) {
            runCatching {
                ruleEngine.evaluateDestinationIp(
                    destIpBytes = InetAddress.getByName(trimmed).address,
                    destIpString = trimmed,
                    destPort = 443,
                    blockPublicDnsBypass = settings.blockDoHBypassEnabled && !paymentSafe
                )
            }.getOrNull()
        } else {
            null
        }

        val wirePacket = DnsPacketParser.buildTestIpv4UdpDnsQuery(trimmed)
        val parsed = DnsPacketParser.parseDnsQuery(wirePacket, wirePacket.size)
        val targetDomain = parsed?.domain ?: trimmed.lowercase()

        val verdict = ipVerdict ?: ruleEngine.evaluateDomain(
            rawDomain = targetDomain,
            customRules = customRules,
            strictMode = strictMode,
            paymentSafeMode = paymentSafe,
            oemTelemetryOverride = oemEnabled
        )
        if (verdict.blocked && parsed != null && !isIpv4Literal) {
            DnsPacketParser.buildSinkholeDnsResponse(parsed, zeroIpAnswer = true)
        }

        val attribution = bundle.lookupAttribution(verdict.domain)
        dao.insertTrafficLogWithRollingCleanup(
            TrafficLogEntity(
                appName = appName,
                packageName = packageName,
                domain = verdict.domain,
                queryType = if (isIpv4Literal || verdict.blockReason == BlockReason.IP_AD_RANGE) "RAW_IP" else (parsed?.qTypeName ?: "A"),
                isBlocked = verdict.blocked,
                blockReason = verdict.blockReason.name,
                companyName = verdict.companyName ?: attribution?.company,
                trackerCategory = verdict.trackerCategory ?: attribution?.category
            )
        )
        preferences.incrementTrafficCounters(blocked = verdict.blocked)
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

    suspend fun exportConfigJson(destinationUri: Uri): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            dao.insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())
            val payload = LeakCordonBackupConfig(
                settings = preferences.getSnapshot(),
                customDomainRules = dao.getCustomDomainRulesOnce(),
                filterLists = dao.getFilterListsOnce(),
                appRules = dao.getAllAppRulesOnce()
            )
            val json = ConfigBackupManager.serializeConfigJson(payload)
            ConfigBackupManager.writeJsonToUri(context, destinationUri, json).getOrThrow()
            "Backed up ${payload.customDomainRules.size} rules, ${payload.filterLists.size} lists & ${payload.appRules.size} app policies"
        }
    }

    suspend fun importConfigJson(sourceUri: Uri): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val rawJson = ConfigBackupManager.readJsonFromUri(context, sourceUri).getOrThrow()
            val backup = ConfigBackupManager.parseConfigJson(rawJson).getOrThrow()

            preferences.applyBackupSettings(backup.settings)
            FirewallApplication.setOemTelemetryEnabled(context, backup.settings.oemTelemetryBlockingEnabled)

            dao.clearCustomDomainRules()
            if (backup.customDomainRules.isNotEmpty()) {
                dao.upsertCustomDomainRules(backup.customDomainRules)
            }

            dao.insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())
            if (backup.filterLists.isNotEmpty()) {
                val existingLists = dao.getFilterListsOnce().associateBy { it.id }
                val mergedLists = backup.filterLists.map { restored ->
                    val prev = existingLists[restored.id]
                    val resolvedUrl = if (restored.id == FilterListEntity.HAGEZI_PRO_ID &&
                        FilterListEntity.isLegacyHageziUrl(restored.url)
                    ) {
                        FilterListEntity.HAGEZI_PRIMARY_URL
                    } else if (prev != null && prev.isBuiltIn) {
                        prev.url
                    } else {
                        restored.url
                    }
                    filterListPrefs.setEnabled(restored.id, restored.isEnabled)
                    if (prev != null) {
                        prev.copy(
                            name = restored.name.ifEmpty { prev.name },
                            url = resolvedUrl,
                            isEnabled = restored.isEnabled
                        )
                    } else {
                        restored.copy(url = resolvedUrl)
                    }
                }
                dao.upsertFilterLists(mergedLists)
            }

            if (backup.appRules.isNotEmpty()) {
                val existingApps = dao.getAllAppRulesOnce().associateBy { it.packageName }
                val mergedApps = backup.appRules.map { restored ->
                    val prev = existingApps[restored.packageName]
                    restored.copy(
                        blockedCount = prev?.blockedCount ?: 0,
                        lastUpdatedAt = System.currentTimeMillis()
                    )
                }
                dao.upsertAppRules(mergedApps)
            }

            recompileEnabledListsNow()
            "Restored ${backup.customDomainRules.size} rules, ${backup.filterLists.size} lists & ${backup.appRules.size} app policies"
        }
    }
}
