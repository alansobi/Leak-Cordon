package com.example.ui

import android.app.Application
import android.content.Intent
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.AppRuleEntity
import com.example.data.CustomDomainRuleEntity
import com.example.data.ExportedFileInfo
import com.example.data.SanitizedLinkEntity
import com.example.data.TrafficLogEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.DomainVerdict
import com.example.engine.LocalRuleBundle
import com.example.engine.SanitizeResult
import com.example.engine.ScreenGuardDetector
import com.example.engine.ScreenGuardStatus
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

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

data class ExportOutcome(
    val message: String,
    val fileInfo: ExportedFileInfo? = null
)

data class MainUiState(
    val settings: FirewallSettings = FirewallSettings(),
    val appRules: List<AppRuleEntity> = emptyList(),
    val trafficLogs: List<TrafficLogEntity> = emptyList(),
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
    val isScanningApps: Boolean = false
)

private data class FilterAndResults(
    val searchQuery: String,
    val appFilter: AppFilterTab,
    val telemetryFilter: TelemetryFilterTab,
    val lastProbe: DomainVerdict?,
    val lastSanitize: SanitizeResult?,
    val exportOutcome: ExportOutcome?,
    val isScanning: Boolean,
    val screenGuard: ScreenGuardStatus
)

private data class CounterBundle(
    val adsBlocked: Int,
    val leaksStopped: Int,
    val totalTraffic: Int,
    val strippedParams: Int
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = LeakCordonRepository(application.applicationContext)
    private val loadedRuleBundle = MutableStateFlow(LocalRuleBundle())
    private val screenGuardDetector = ScreenGuardDetector(application.applicationContext)

    private val _isStartupReady = MutableStateFlow(false)
    val isStartupReady: StateFlow<Boolean> = _isStartupReady.asStateFlow()

    private val appSearchQuery = MutableStateFlow("")
    private val appFilterTab = MutableStateFlow(AppFilterTab.ALL)
    private val telemetryFilterTab = MutableStateFlow(TelemetryFilterTab.ALL)
    private val lastProbeVerdict = MutableStateFlow<DomainVerdict?>(null)
    private val lastSanitizeResult = MutableStateFlow<SanitizeResult?>(null)
    private val exportOutcome = MutableStateFlow<ExportOutcome?>(null)
    private val isScanningApps = MutableStateFlow(false)

    private val filterFlow = combine(
        appSearchQuery,
        appFilterTab,
        telemetryFilterTab,
        lastProbeVerdict,
        lastSanitizeResult,
        exportOutcome,
        isScanningApps,
        screenGuardDetector.status
    ) { values ->
        FilterAndResults(
            searchQuery = values[0] as String,
            appFilter = values[1] as AppFilterTab,
            telemetryFilter = values[2] as TelemetryFilterTab,
            lastProbe = values[3] as DomainVerdict?,
            lastSanitize = values[4] as SanitizeResult?,
            exportOutcome = values[5] as ExportOutcome?,
            isScanning = values[6] as Boolean,
            screenGuard = values[7] as ScreenGuardStatus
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

    val uiState: StateFlow<MainUiState> = combine(
        dbFlow,
        countersFlow,
        filterFlow,
        loadedRuleBundle
    ) { db, counters, filters, ruleBundle ->
        MainUiState(
            settings = db.settings,
            appRules = db.apps,
            trafficLogs = db.logs,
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
            isScanningApps = filters.isScanning
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = MainUiState()
    )

    init {
        screenGuardDetector.startMonitoring()
        val warmUpJob = viewModelScope.launch(Dispatchers.IO) {
            runCatching { repository.getLocalRuleBundle() }.onSuccess { bundle ->
                loadedRuleBundle.value = bundle
            }
            if (!LocalFirewallVpnService.isTunnelActive) {
                val snap = runCatching { repository.preferences.getSnapshot() }.getOrNull()
                if (snap?.vpnCurrentlyRunning == true) {
                    repository.preferences.setVpnRunning(false)
                }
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
        super.onCleared()
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            isScanningApps.value = true
            runCatching { repository.syncInstalledApps() }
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
            reloadVpnIfRunning()
        }
    }

    fun toggleScreenOffLockdown(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setScreenOffLockdownEnabled(enabled)
            reloadVpnIfRunning()
        }
    }

    fun toggleBlockDoHBypass(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setBlockDoHBypassEnabled(enabled)
            reloadVpnIfRunning()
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
            reloadVpnIfRunning()
        }
    }

    fun updateSocks5Config(enabled: Boolean, host: String, port: Int) {
        viewModelScope.launch {
            repository.preferences.setSocks5ProxyConfig(enabled, host, port)
            reloadVpnIfRunning()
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
            reloadVpnIfRunning()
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
            reloadVpnIfRunning()
        }
    }

    fun removeCustomDomainRule(domain: String) {
        viewModelScope.launch {
            repository.removeCustomDomainRule(domain)
            reloadVpnIfRunning()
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

    private data class DatabaseBundle(
        val settings: FirewallSettings,
        val apps: List<AppRuleEntity>,
        val logs: List<TrafficLogEntity>,
        val customRules: List<CustomDomainRuleEntity>,
        val links: List<SanitizedLinkEntity>
    )

    companion object {
        private const val STARTUP_SPLASH_MIN_MS = 1500L
    }
}
