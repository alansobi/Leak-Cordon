package com.example.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.ExportedFileInfo
import com.example.data.FilterListEntity
import com.example.data.SanitizedLinkEntity
import com.example.data.TrafficLogEntity
import com.example.FirewallApplication
import com.example.data.prefs.DnsUpstreamMode
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.BankingBypassManager
import com.example.engine.DomainVerdict
import com.example.engine.LocalRuleBundle
import com.example.engine.SanitizeResult
import com.example.engine.ScreenGuardDetector
import com.example.engine.ScreenGuardStatus
import com.example.engine.SystemDnsSnapshot
import com.example.ui.util.AppIconCache
import com.example.vpn.LocalFirewallVpnService
import com.example.worker.FilterListSyncWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class AppFilterTab(val label: String) {
    ALL("All Apps"),
    QUARANTINED("Quarantined"),
    BANKING("Banking & UPI"),
    BLOCKED("Internet Blocked")
}

enum class TelemetryFilterTab(val label: String) {
    ALL("All"),
    ADS("Blocked Ads"),
    LEAKS("Trackers & OEM"),
    ALLOWED("Allowed")
}

enum class LogBadgeTone {
    PRIMARY,
    TERTIARY,
    ERROR
}

data class InspectorLogUiItem(
    val log: TrafficLogEntity,
    val statusTag: String,
    val badgeTone: LogBadgeTone,
    val timeText: String,
    val reasonTag: String
)

data class ExportOutcome(
    val message: String,
    val fileInfo: ExportedFileInfo? = null
)

data class MainUiState(
    val settings: FirewallSettings = FirewallSettings(),
    val appRules: List<AppRuleEntity> = emptyList(),
    val filteredAppRules: List<AppRuleEntity> = emptyList(),
    val autoDetectedBankingPackages: Set<String> = emptySet(),
    val quarantinedCount: Int = 0,
    val trafficLogs: List<TrafficLogEntity> = emptyList(),
    val filteredTrafficLogs: List<InspectorLogUiItem> = emptyList(),
    val customDomainRules: List<CustomDomainRuleEntity> = emptyList(),
    val sanitizedLinks: List<SanitizedLinkEntity> = emptyList(),
    val adsBlockedCount: Int = 0,
    val leaksStoppedCount: Int = 0,
    val totalTrafficCount: Int = 0,
    val totalStrippedParams: Int = 0,
    val ruleBundle: LocalRuleBundle = LocalRuleBundle(),
    val screenGuardStatus: ScreenGuardStatus = ScreenGuardStatus(),
    val appSearchQuery: String = "",
    val appFilterTab: AppFilterTab = AppFilterTab.ALL,
    val telemetryFilterTab: TelemetryFilterTab = TelemetryFilterTab.ALL,
    val lastProbeVerdict: DomainVerdict? = null,
    val lastSanitizeResult: SanitizeResult? = null,
    val exportOutcome: ExportOutcome? = null,
    val isScanningApps: Boolean = false,
    val filterLists: List<FilterListEntity> = emptyList(),
    val compiledRemoteDomainCount: Int = 0,
    val isSyncingFilterLists: Boolean = false,
    val systemDnsSnapshot: SystemDnsSnapshot = SystemDnsSnapshot()
)

private data class FilterAndResults(
    val searchQuery: String,
    val appFilter: AppFilterTab,
    val telemetryFilter: TelemetryFilterTab,
    val lastProbe: DomainVerdict?,
    val lastSanitize: SanitizeResult?,
    val exportOutcome: ExportOutcome?,
    val isScanning: Boolean,
    val screenGuard: ScreenGuardStatus,
    val systemDns: SystemDnsSnapshot
)

private data class CounterBundle(
    val adsBlocked: Int,
    val leaksStopped: Int,
    val totalTraffic: Int,
    val strippedParams: Int
)

private data class RemoteFilterBundle(
    val lists: List<FilterListEntity>,
    val compiledCount: Int,
    val isSyncing: Boolean
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = LeakCordonRepository(application.applicationContext)
    private val loadedRuleBundle = MutableStateFlow(LocalRuleBundle())
    private val screenGuardDetector = ScreenGuardDetector(application.applicationContext)
    private val systemDnsDetector = FirewallApplication.getSystemDnsDetector(application.applicationContext)

    private val _isStartupReady = MutableStateFlow(false)
    val isStartupReady: StateFlow<Boolean> = _isStartupReady.asStateFlow()

    private val appSearchQuery = MutableStateFlow("")
    private val appFilterTab = MutableStateFlow(AppFilterTab.ALL)
    private val telemetryFilterTab = MutableStateFlow(TelemetryFilterTab.ALL)
    private val lastProbeVerdict = MutableStateFlow<DomainVerdict?>(null)
    private val lastSanitizeResult = MutableStateFlow<SanitizeResult?>(null)
    private val exportOutcome = MutableStateFlow<ExportOutcome?>(null)
    private val isScanningApps = MutableStateFlow(false)
    private val isSyncingFilterLists = MutableStateFlow(false)
    private var activeManualSyncJob: kotlinx.coroutines.Job? = null

    private val filterFlow = combine(
        appSearchQuery,
        appFilterTab,
        telemetryFilterTab,
        lastProbeVerdict,
        lastSanitizeResult,
        exportOutcome,
        isScanningApps,
        screenGuardDetector.status,
        systemDnsDetector.snapshot
    ) { values ->
        FilterAndResults(
            searchQuery = values[0] as String,
            appFilter = values[1] as AppFilterTab,
            telemetryFilter = values[2] as TelemetryFilterTab,
            lastProbe = values[3] as DomainVerdict?,
            lastSanitize = values[4] as SanitizeResult?,
            exportOutcome = values[5] as ExportOutcome?,
            isScanning = values[6] as Boolean,
            screenGuard = values[7] as ScreenGuardStatus,
            systemDns = values[8] as SystemDnsSnapshot
        )
    }

    private val dbFlow = combine(
        repository.settingsFlow,
        repository.appRulesFlow,
        repository.recentTrafficLogsFlow,
        repository.customDomainRulesFlow,
        repository.sanitizedLinksFlow
    ) { settings, apps, logs, customRules, links ->
        DatabaseBundle(settings, apps, logs, customRules, links)
    }

    private val countersFlow = combine(
        repository.adsBlockedCountFlow,
        repository.leaksStoppedCountFlow,
        repository.totalTrafficCountFlow,
        repository.totalStrippedParamsFlow
    ) { ads, leaks, total, stripped ->
        CounterBundle(ads, leaks, total, stripped)
    }

    private val remoteListsFlow = combine(
        repository.filterListsFlow,
        repository.compiledRemoteDomainCountFlow,
        isSyncingFilterLists
    ) { lists, compiledCount, syncing ->
        RemoteFilterBundle(lists, compiledCount, syncing)
    }

    val uiState: StateFlow<MainUiState> = combine(
        dbFlow,
        countersFlow,
        filterFlow,
        loadedRuleBundle,
        remoteListsFlow
    ) { db, counters, filters, ruleBundle, remote ->
        val quarantinedCount = db.apps.count { it.isQuarantined }
        val autoBankingSet = db.apps.mapNotNullTo(HashSet()) { app ->
            val isBank = BankingBypassManager.isBankingOrGovernmentApp(
                packageName = app.packageName,
                appLabel = app.appName,
                allowlist = ruleBundle.bankingPackages
            )
            if (isBank) app.packageName else null
        }

        val query = filters.searchQuery.trim().lowercase()
        val filteredApps = db.apps.filter { app ->
            val matchesQuery = query.isEmpty() ||
                app.appName.lowercase().contains(query) ||
                app.packageName.lowercase().contains(query)
            val matchesTab = when (filters.appFilter) {
                AppFilterTab.ALL -> true
                AppFilterTab.QUARANTINED -> app.isQuarantined
                AppFilterTab.BANKING -> app.isBypassedForBanking || app.packageName in autoBankingSet
                AppFilterTab.BLOCKED -> app.isInternetBlocked || (!app.allowWifi && !app.allowMobileData)
            }
            matchesQuery && matchesTab
        }

        val matchingRawLogs = when (filters.telemetryFilter) {
            TelemetryFilterTab.ALL -> db.logs
            TelemetryFilterTab.ADS -> db.logs.filter { it.isBlocked && it.blockReason in AD_BLOCK_REASONS }
            TelemetryFilterTab.LEAKS -> db.logs.filter { it.isBlocked && it.blockReason !in AD_BLOCK_REASONS }
            TelemetryFilterTab.ALLOWED -> db.logs.filter { !it.isBlocked }
        }
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        val formattedLogs = matchingRawLogs.map { log ->
            val (tag, tone) = when {
                !log.isBlocked -> "OK" to LogBadgeTone.PRIMARY
                log.blockReason == BlockReason.CNAME_CLOAK.name -> "BLOCK (CNAME)" to LogBadgeTone.ERROR
                log.blockReason == BlockReason.PHISHING_BLOCK.name -> "PHISH" to LogBadgeTone.ERROR
                log.blockReason == BlockReason.WEBRTC_STUN.name -> "STUN" to LogBadgeTone.ERROR
                log.blockReason == BlockReason.OEM_TELEMETRY.name -> "OEM" to LogBadgeTone.ERROR
                log.blockReason in AD_BLOCK_REASONS -> "AD" to LogBadgeTone.TERTIARY
                else -> "BLOCK" to LogBadgeTone.ERROR
            }
            val reasonTag = log.companyName?.takeIf { it.isNotBlank() } ?: log.blockReason
            InspectorLogUiItem(
                log = log,
                statusTag = tag,
                badgeTone = tone,
                timeText = sdf.format(Date(log.timestamp)),
                reasonTag = reasonTag
            )
        }

        MainUiState(
            settings = db.settings,
            appRules = db.apps,
            filteredAppRules = filteredApps,
            autoDetectedBankingPackages = autoBankingSet,
            quarantinedCount = quarantinedCount,
            trafficLogs = db.logs,
            filteredTrafficLogs = formattedLogs,
            customDomainRules = db.customRules,
            sanitizedLinks = db.links,
            adsBlockedCount = counters.adsBlocked,
            leaksStoppedCount = counters.leaksStopped,
            totalTrafficCount = counters.totalTraffic,
            totalStrippedParams = counters.strippedParams,
            ruleBundle = ruleBundle,
            screenGuardStatus = filters.screenGuard,
            appSearchQuery = filters.searchQuery,
            appFilterTab = filters.appFilter,
            telemetryFilterTab = filters.telemetryFilter,
            lastProbeVerdict = filters.lastProbe,
            lastSanitizeResult = filters.lastSanitize,
            exportOutcome = filters.exportOutcome,
            isScanningApps = filters.isScanning,
            filterLists = remote.lists,
            compiledRemoteDomainCount = remote.compiledCount,
            isSyncingFilterLists = remote.isSyncing,
            systemDnsSnapshot = filters.systemDns
        )
    }
        .flowOn(Dispatchers.Default)
        .distinctUntilChanged()
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = MainUiState()
        )

    init {
        screenGuardDetector.startMonitoring()
        systemDnsDetector.startMonitoring()
        val warmUpJob = viewModelScope.launch(Dispatchers.IO) {
            runCatching { repository.ensureFilterListsSeeded() }
            runCatching { repository.getLocalRuleBundle() }.onSuccess { bundle ->
                loadedRuleBundle.value = bundle
            }
            val existingApps = runCatching { repository.getAllAppRulesOnce() }.getOrDefault(emptyList())
            if (existingApps.isNotEmpty()) {
                AppIconCache.prewarm(getApplication(), existingApps.map { it.packageName })
            }
            if (!LocalFirewallVpnService.isTunnelActive) {
                val snap = runCatching { repository.preferences.getSnapshot() }.getOrNull()
                if (snap?.vpnCurrentlyRunning == true) {
                    repository.preferences.setVpnRunning(false)
                }
            }
        }
        viewModelScope.launch {
            runCatching {
                WorkManager.getInstance(application)
                    .getWorkInfosForUniqueWorkFlow(FilterListSyncWorker.ONE_TIME_WORK_NAME)
                    .collect { infos ->
                        val isRunning = infos.any { it.state == WorkInfo.State.RUNNING }
                        if (isRunning) {
                            isSyncingFilterLists.value = true
                        } else if (activeManualSyncJob?.isActive != true) {
                            isSyncingFilterLists.value = false
                        }
                        if (!isRunning && infos.any { it.state.isFinished }) {
                            runCatching { repository.getLocalRuleBundle() }.onSuccess { bundle ->
                                loadedRuleBundle.value = bundle
                            }
                        }
                    }
            }.onFailure {
                isSyncingFilterLists.value = false
            }
        }
        refreshInstalledApps()
        viewModelScope.launch {
            val startMs = SystemClock.elapsedRealtime()
            warmUpJob.join()
            val remaining = STARTUP_SPLASH_MIN_MS - (SystemClock.elapsedRealtime() - startMs)
            if (remaining > 0L) {
                delay(remaining)
            }
            _isStartupReady.value = true
        }
    }

    override fun onCleared() {
        screenGuardDetector.stopMonitoring()
        systemDnsDetector.stopMonitoring()
        super.onCleared()
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            isScanningApps.value = true
            runCatching {
                repository.syncInstalledApps()
                val apps = repository.getAllAppRulesOnce()
                AppIconCache.prewarm(getApplication(), apps.map { it.packageName })
            }
            isScanningApps.value = false
        }
    }

    fun startVpnService() {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, LocalFirewallVpnService::class.java).apply {
            action = LocalFirewallVpnService.ACTION_START
        }
        runCatching {
            androidx.core.content.ContextCompat.startForegroundService(ctx, intent)
        }.onFailure { err ->
            exportOutcome.value = ExportOutcome(
                message = "Unable to start local shield: ${err.message ?: "foreground service restricted"}"
            )
        }
    }

    fun stopVpnService() {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, LocalFirewallVpnService::class.java).apply {
            action = LocalFirewallVpnService.ACTION_STOP
        }
        runCatching { ctx.startService(intent) }
    }

    private fun reloadVpnIfRunning() {
        val ctx = getApplication<Application>()
        if (uiState.value.settings.vpnCurrentlyRunning || uiState.value.settings.vpnDesiredEnabled) {
            val intent = Intent(ctx, LocalFirewallVpnService::class.java).apply {
                action = LocalFirewallVpnService.ACTION_RELOAD
            }
            runCatching { androidx.core.content.ContextCompat.startForegroundService(ctx, intent) }
        }
    }

    fun setBypassForBanking(packageName: String, bypassed: Boolean) {
        viewModelScope.launch {
            repository.setBypassForBanking(packageName, bypassed)
            reloadVpnIfRunning()
        }
    }

    fun setInternetBlocked(packageName: String, blocked: Boolean) {
        viewModelScope.launch {
            repository.setInternetBlocked(packageName, blocked)
            reloadVpnIfRunning()
        }
    }

    fun setAllowWifi(packageName: String, allowWifi: Boolean) {
        viewModelScope.launch {
            repository.setAllowWifi(packageName, allowWifi)
            reloadVpnIfRunning()
        }
    }

    fun setAllowMobileData(packageName: String, allowMobileData: Boolean) {
        viewModelScope.launch {
            repository.setAllowMobileData(packageName, allowMobileData)
            reloadVpnIfRunning()
        }
    }

    fun setBlockWhenScreenOff(packageName: String, blockWhenScreenOff: Boolean) {
        viewModelScope.launch {
            repository.setBlockWhenScreenOff(packageName, blockWhenScreenOff)
            reloadVpnIfRunning()
        }
    }

    fun setQuarantined(packageName: String, quarantined: Boolean) {
        viewModelScope.launch {
            repository.setQuarantined(packageName, quarantined)
            if (!quarantined) {
                repository.setAllowWifi(packageName, true)
                repository.setAllowMobileData(packageName, true)
                repository.setInternetBlocked(packageName, false)
            }
            reloadVpnIfRunning()
        }
    }

    fun toggleBankingAutoBypass(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setBankingAutoBypass(enabled)
            reloadVpnIfRunning()
        }
    }

    fun togglePaymentBypass(active: Boolean) {
        viewModelScope.launch {
            repository.preferences.setPaymentBypassActive(active)
            reloadVpnIfRunning()
        }
    }

    fun toggleStrictBlocking(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setStrictTrackerBlocking(enabled)
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun toggleScreenOffLockdown(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setScreenOffLockdownEnabled(enabled)
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun toggleBlockDoHBypass(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setBlockDoHBypassEnabled(enabled)
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun toggleWebRtcStun(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setBlockWebRtcStunEnabled(enabled)
            val snap = runCatching { repository.preferences.getSnapshot() }.getOrNull()
            val safeActive = snap?.isPaymentSafeModeCurrentlyActive() == true
            com.example.vpn.NativeEpollBridge.updateRuntimeFlags(
                stunBlock = enabled && !safeActive,
                clearConntrack = false
            )
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun updateSocks5Config(enabled: Boolean, host: String, port: Int) {
        viewModelScope.launch {
            repository.preferences.setSocks5ProxyConfig(enabled, host, port)
            reloadVpnIfRunning()
        }
    }

    fun updateDnsUpstreamConfig(mode: DnsUpstreamMode, customHostname: String) {
        viewModelScope.launch {
            repository.preferences.setDnsUpstreamConfig(mode, customHostname)
            if (mode == DnsUpstreamMode.CUSTOM_DOT && customHostname.isNotBlank()) {
                launch(Dispatchers.IO) {
                    systemDnsDetector.resolveDotTargetIps(customHostname)
                }
            }
        }
    }

    fun toggleStartOnBoot(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setStartOnBoot(enabled)
        }
    }

    fun toggleOemTelemetryBlocking(enabled: Boolean) {
        viewModelScope.launch {
            com.example.FirewallApplication.setOemTelemetryEnabled(getApplication(), enabled)
            repository.preferences.setOemTelemetryBlockingEnabled(enabled)
        }
    }

    fun setProtectionMode(mode: com.example.data.prefs.ProtectionMode) {
        viewModelScope.launch {
            repository.preferences.setProtectionMode(mode)
            if (mode == com.example.data.prefs.ProtectionMode.STRICT_LOCKDOWN) {
                com.example.FirewallApplication.setOemTelemetryEnabled(getApplication(), true)
                repository.preferences.setOemTelemetryBlockingEnabled(true)
            }
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun updateAppSearchQuery(query: String) {
        appSearchQuery.value = query
    }

    fun selectAppFilter(tab: AppFilterTab) {
        appFilterTab.value = tab
    }

    fun selectTelemetryFilter(tab: TelemetryFilterTab) {
        telemetryFilterTab.value = tab
    }

    fun probeDomain(domainInput: String) {
        if (domainInput.isBlank()) return
        viewModelScope.launch {
            lastProbeVerdict.value = repository.probeDomainLocally(domainInput)
        }
    }

    fun addCustomDomainRule(domain: String, ruleType: String) {
        viewModelScope.launch {
            repository.addCustomDomainRule(domain, ruleType)
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun removeCustomDomainRule(domain: String) {
        viewModelScope.launch {
            repository.removeCustomDomainRule(domain)
            LocalFirewallVpnService.hotReloadRulesIfActive()
        }
    }

    fun clearTrafficLogs() {
        viewModelScope.launch {
            repository.clearTrafficLogs()
        }
    }

    fun exportLogsCsv() {
        viewModelScope.launch {
            val res = repository.exportLogsAsCsv()
            exportOutcome.value = res.fold(
                onSuccess = {
                    ExportOutcome(
                        message = "Exported ${it.exportedCount} logs to ${it.displayLocation}",
                        fileInfo = it
                    )
                },
                onFailure = { ExportOutcome("CSV export failed: ${it.message ?: "unknown error"}") }
            )
        }
    }

    fun exportLogsPcap() {
        viewModelScope.launch {
            val res = repository.exportLogsAsPcap()
            exportOutcome.value = res.fold(
                onSuccess = {
                    ExportOutcome(
                        message = "Exported ${it.exportedCount} packets to ${it.displayLocation}",
                        fileInfo = it
                    )
                },
                onFailure = { ExportOutcome("PCAP export failed: ${it.message ?: "unknown error"}") }
            )
        }
    }

    fun dismissExportMessage() {
        exportOutcome.value = null
    }

    fun sanitizeLink(input: String) {
        if (input.isBlank()) return
        viewModelScope.launch {
            lastSanitizeResult.value = repository.sanitizeAndSaveLink(input)
        }
    }

    fun clearSanitizedLinks() {
        viewModelScope.launch {
            repository.clearSanitizedLinks()
        }
    }

    fun toggleFilterList(id: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.toggleFilterList(id, enabled)
        }
    }

    fun addCustomFilterList(name: String, url: String) {
        viewModelScope.launch {
            val res = repository.addCustomFilterList(name, url)
            res.onSuccess {
                syncFilterListsNow()
            }.onFailure { err ->
                exportOutcome.value = ExportOutcome(
                    message = err.message ?: "Invalid filter list URL"
                )
            }
        }
    }

    fun removeCustomFilterList(id: String) {
        viewModelScope.launch {
            repository.removeCustomFilterList(id)
        }
    }

    fun syncFilterListsNow() {
        activeManualSyncJob?.cancel()
        activeManualSyncJob = viewModelScope.launch {
            isSyncingFilterLists.value = true
            try {
                val workId = FilterListSyncWorker.triggerSyncNow(getApplication())
                val wm = WorkManager.getInstance(getApplication())
                wm.getWorkInfoByIdFlow(workId).collect { info ->
                    if (info == null) return@collect
                    if (info.state.isFinished || info.state == WorkInfo.State.BLOCKED) {
                        if (info.state == WorkInfo.State.FAILED) {
                            exportOutcome.value = ExportOutcome(
                                message = "Filter list sync failed — check connection or list URLs"
                            )
                        }
                        throw kotlinx.coroutines.CancellationException("Sync finished")
                    }
                    if (info.state == WorkInfo.State.ENQUEUED && info.runAttemptCount > 0) {
                        throw kotlinx.coroutines.CancellationException("Sync entering retry backoff")
                    }
                }
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (err: Throwable) {
                exportOutcome.value = ExportOutcome(
                    message = "Filter list sync error: ${err.message ?: "unknown error"}"
                )
            } finally {
                isSyncingFilterLists.value = false
            }
        }
    }

    fun exportConfigJson(destinationUri: Uri) {
        viewModelScope.launch {
            val res = repository.exportConfigJson(destinationUri)
            exportOutcome.value = res.fold(
                onSuccess = { msg -> ExportOutcome(message = msg) },
                onFailure = { err -> ExportOutcome("Backup export failed: ${err.message ?: "unknown error"}") }
            )
        }
    }

    fun importConfigJson(sourceUri: Uri) {
        viewModelScope.launch {
            val res = repository.importConfigJson(sourceUri)
            res.onSuccess { msg ->
                exportOutcome.value = ExportOutcome(message = msg)
                reloadVpnIfRunning()
            }.onFailure { err ->
                exportOutcome.value = ExportOutcome("Backup restore failed: ${err.message ?: "invalid JSON"}")
            }
        }
    }

    private data class DatabaseBundle(
        val settings: FirewallSettings,
        val apps: List<AppRuleEntity>,
        val logs: List<TrafficLogEntity>,
        val customRules: List<CustomDomainRuleEntity>,
        val links: List<SanitizedLinkEntity>
    )

    companion object {
        private const val STARTUP_SPLASH_MIN_MS = 1500L
        private val AD_BLOCK_REASONS = setOf(
            BlockReason.HOST_BLOCK.name,
            BlockReason.REGEX_AD_PATTERN.name,
            BlockReason.IP_AD_RANGE.name
        )
    }
}
