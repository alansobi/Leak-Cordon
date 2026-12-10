package com.example.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.db.AppFirewallMode
import com.example.data.db.AppRuleEntity
import com.example.data.db.CustomDomainRuleEntity
import com.example.data.db.DnsLogEntity
import com.example.data.db.SanitizedLinkEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.DomainVerdict
import com.example.engine.SanitizeResult
import com.example.engine.TrackerBlocklistEngine
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class AppFilterTab(val label: String) {
    ALL("All Apps"),
    BANKING("Banking Bypass"),
    MONITORED("DNS Filtered"),
    BLOCKED("Blocked")
}

enum class TelemetryFilterTab(val label: String) {
    ALL("All"),
    BLOCKED("Blocked"),
    ALLOWED("Allowed")
}

data class MainUiState(
    val settings: FirewallSettings = FirewallSettings(),
    val appRules: List<AppRuleEntity> = emptyList(),
    val dnsLogs: List<DnsLogEntity> = emptyList(),
    val customDomainRules: List<CustomDomainRuleEntity> = emptyList(),
    val sanitizedLinks: List<SanitizedLinkEntity> = emptyList(),
    val blockedDnsCount: Int = 0,
    val totalDnsCount: Int = 0,
    val totalStrippedParams: Int = 0,
    val builtInRulesCount: Int = TrackerBlocklistEngine.builtInRuleCount,
    val appSearchQuery: String = "",
    val appFilterTab: AppFilterTab = AppFilterTab.ALL,
    val telemetryFilterTab: TelemetryFilterTab = TelemetryFilterTab.ALL,
    val lastProbeVerdict: DomainVerdict? = null,
    val lastSanitizeResult: SanitizeResult? = null,
    val isScanningApps: Boolean = false
)

private data class FilterAndResults(
    val searchQuery: String,
    val appFilter: AppFilterTab,
    val telemetryFilter: TelemetryFilterTab,
    val lastProbe: DomainVerdict?,
    val lastSanitize: SanitizeResult?,
    val isScanning: Boolean
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = LeakCordonRepository(application.applicationContext)

    private val appSearchQuery = MutableStateFlow("")
    private val appFilterTab = MutableStateFlow(AppFilterTab.ALL)
    private val telemetryFilterTab = MutableStateFlow(TelemetryFilterTab.ALL)
    private val lastProbeVerdict = MutableStateFlow<DomainVerdict?>(null)
    private val lastSanitizeResult = MutableStateFlow<SanitizeResult?>(null)
    private val isScanningApps = MutableStateFlow(false)

    private val filterFlow = combine(
        appSearchQuery,
        appFilterTab,
        telemetryFilterTab,
        lastProbeVerdict,
        lastSanitizeResult,
        isScanningApps
    ) { values ->
        FilterAndResults(
            searchQuery = values[0] as String,
            appFilter = values[1] as AppFilterTab,
            telemetryFilter = values[2] as TelemetryFilterTab,
            lastProbe = values[3] as DomainVerdict?,
            lastSanitize = values[4] as SanitizeResult?,
            isScanning = values[5] as Boolean
        )
    }

    private val dbFlow = combine(
        repository.settingsFlow,
        repository.appRulesFlow,
        repository.recentDnsLogsFlow,
        repository.customDomainRulesFlow,
        repository.sanitizedLinksFlow
    ) { settings, apps, logs, customRules, links ->
        DatabaseBundle(settings, apps, logs, customRules, links)
    }

    private val countersFlow = combine(
        repository.blockedDnsCountFlow,
        repository.totalDnsCountFlow,
        repository.totalStrippedParamsFlow
    ) { blocked, total, stripped ->
        Triple(blocked, total, stripped)
    }

    val uiState: StateFlow<MainUiState> = combine(
        dbFlow,
        countersFlow,
        filterFlow
    ) { db, counters, filters ->
        MainUiState(
            settings = db.settings,
            appRules = db.apps,
            dnsLogs = db.logs,
            customDomainRules = db.customRules,
            sanitizedLinks = db.links,
            blockedDnsCount = counters.first,
            totalDnsCount = counters.second,
            totalStrippedParams = counters.third,
            appSearchQuery = filters.searchQuery,
            appFilterTab = filters.appFilter,
            telemetryFilterTab = filters.telemetryFilter,
            lastProbeVerdict = filters.lastProbe,
            lastSanitizeResult = filters.lastSanitize,
            isScanningApps = filters.isScanning
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = MainUiState()
    )

    init {
        refreshInstalledApps()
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
        ctx.startForegroundService(intent)
    }

    fun stopVpnService() {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, LocalFirewallVpnService::class.java).apply {
            action = LocalFirewallVpnService.ACTION_STOP
        }
        ctx.startService(intent)
    }

    private fun reloadVpnIfRunning() {
        val ctx = getApplication<Application>()
        if (uiState.value.settings.vpnCurrentlyRunning || uiState.value.settings.vpnDesiredEnabled) {
            val intent = Intent(ctx, LocalFirewallVpnService::class.java).apply {
                action = LocalFirewallVpnService.ACTION_RELOAD
            }
            ctx.startService(intent)
        }
    }

    fun setAppFirewallMode(packageName: String, mode: AppFirewallMode) {
        viewModelScope.launch {
            repository.setAppFirewallMode(packageName, mode)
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

    fun toggleStartOnBoot(enabled: Boolean) {
        viewModelScope.launch {
            repository.preferences.setStartOnBoot(enabled)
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

    fun clearDnsLogs() {
        viewModelScope.launch {
            repository.clearDnsLogs()
        }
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
        val logs: List<DnsLogEntity>,
        val customRules: List<CustomDomainRuleEntity>,
        val links: List<SanitizedLinkEntity>
    )
}
