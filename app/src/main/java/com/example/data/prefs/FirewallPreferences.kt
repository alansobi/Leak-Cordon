package com.example.data.prefs

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.firewallDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "leak_cordon_prefs"
)

enum class ProtectionMode(val label: String) {
    BALANCED("Balanced"),
    STRICT_LOCKDOWN("Strict Lockdown"),
    PUBLIC_WIFI_GUARD("Public Wi-Fi Guard");

    companion object {
        fun fromStored(raw: String?): ProtectionMode =
            entries.firstOrNull { it.name == raw } ?: BALANCED
    }
}

enum class DnsUpstreamMode(val label: String, val shortTag: String) {
    AUTO_SYSTEM("Auto (Sync System DNS)", "AUTO"),
    CLOUDFLARE("Cloudflare DoT (1.1.1.1)", "1.1.1.1"),
    QUAD9("Quad9 DoT (9.9.9.9)", "9.9.9.9"),
    GOOGLE("Google DoT (8.8.8.8)", "8.8.8.8"),
    CUSTOM_DOT("Custom DoT Hostname", "CUSTOM");

    companion object {
        fun fromStored(raw: String?): DnsUpstreamMode =
            entries.firstOrNull { it.name == raw } ?: AUTO_SYSTEM
    }
}

data class FirewallSettings(
    val vpnDesiredEnabled: Boolean = false,
    val vpnCurrentlyRunning: Boolean = false,
    val bankingAutoBypass: Boolean = true,
    val paymentBypassActive: Boolean = false,
    val paymentBypassExpiresAt: Long = 0L,
    val strictTrackerBlocking: Boolean = true,
    val screenOffLockdownEnabled: Boolean = true,
    val blockDoHBypassEnabled: Boolean = true,
    val blockWebRtcStunEnabled: Boolean = true,
    val startOnBoot: Boolean = true,
    val oemTelemetryBlockingEnabled: Boolean = true,
    val socks5ProxyEnabled: Boolean = false,
    val socks5Host: String = "127.0.0.1",
    val socks5Port: Int = 9050,
    val protectionMode: ProtectionMode = ProtectionMode.BALANCED,
    val dnsUpstreamMode: DnsUpstreamMode = DnsUpstreamMode.AUTO_SYSTEM,
    val customDotHostname: String = "",
    val currentNetworkTransport: String = "WIFI",
    val packetsInspectedTotal: Long = 0L,
    val sessionBlockedCount: Long = 0L
) {
    fun isPaymentSafeModeCurrentlyActive(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (!paymentBypassActive) return false
        return paymentBypassExpiresAt == 0L || nowMs < paymentBypassExpiresAt
    }

    fun isSocks5ActiveValid(): Boolean {
        return socks5ProxyEnabled && socks5Host.isNotBlank() && socks5Port in 1..65535
    }
}

class FirewallPreferences(private val context: Context) {

    private object Keys {
        val VPN_DESIRED = booleanPreferencesKey("vpn_desired")
        val VPN_RUNNING = booleanPreferencesKey("vpn_running")
        val BANKING_AUTO_BYPASS = booleanPreferencesKey("banking_auto_bypass")
        val PAYMENT_BYPASS_ACTIVE = booleanPreferencesKey("payment_bypass_active")
        val PAYMENT_BYPASS_EXPIRES_AT = longPreferencesKey("payment_bypass_expires_at")
        val STRICT_TRACKER_BLOCKING = booleanPreferencesKey("strict_tracker_blocking")
        val SCREEN_OFF_LOCKDOWN = booleanPreferencesKey("screen_off_lockdown")
        val BLOCK_DOH_BYPASS = booleanPreferencesKey("block_doh_bypass")
        val BLOCK_WEBRTC_STUN = booleanPreferencesKey("block_webrtc_stun")
        val START_ON_BOOT = booleanPreferencesKey("start_on_boot")
        val OEM_TELEMETRY_BLOCKING = booleanPreferencesKey("oem_telemetry_blocking")
        val SOCKS5_PROXY_ENABLED = booleanPreferencesKey("socks5_proxy_enabled")
        val SOCKS5_HOST = stringPreferencesKey("socks5_host")
        val SOCKS5_PORT = intPreferencesKey("socks5_port")
        val PROTECTION_MODE = stringPreferencesKey("protection_mode")
        val DNS_UPSTREAM_MODE = stringPreferencesKey("dns_upstream_mode")
        val CUSTOM_DOT_HOSTNAME = stringPreferencesKey("custom_dot_hostname")
        val CURRENT_NETWORK_TRANSPORT = stringPreferencesKey("current_network_transport")
        val PACKETS_INSPECTED_TOTAL = longPreferencesKey("packets_inspected_total")
        val SESSION_BLOCKED_COUNT = longPreferencesKey("session_blocked_count")
    }

    val settingsFlow: Flow<FirewallSettings> = context.firewallDataStore.data.map { prefs ->
        FirewallSettings(
            vpnDesiredEnabled = prefs[Keys.VPN_DESIRED] ?: false,
            vpnCurrentlyRunning = prefs[Keys.VPN_RUNNING] ?: false,
            bankingAutoBypass = prefs[Keys.BANKING_AUTO_BYPASS] ?: true,
            paymentBypassActive = prefs[Keys.PAYMENT_BYPASS_ACTIVE] ?: false,
            paymentBypassExpiresAt = prefs[Keys.PAYMENT_BYPASS_EXPIRES_AT] ?: 0L,
            strictTrackerBlocking = prefs[Keys.STRICT_TRACKER_BLOCKING] ?: true,
            screenOffLockdownEnabled = prefs[Keys.SCREEN_OFF_LOCKDOWN] ?: true,
            blockDoHBypassEnabled = prefs[Keys.BLOCK_DOH_BYPASS] ?: true,
            blockWebRtcStunEnabled = prefs[Keys.BLOCK_WEBRTC_STUN] ?: true,
            startOnBoot = prefs[Keys.START_ON_BOOT] ?: true,
            oemTelemetryBlockingEnabled = prefs[Keys.OEM_TELEMETRY_BLOCKING] ?: true,
            socks5ProxyEnabled = prefs[Keys.SOCKS5_PROXY_ENABLED] ?: false,
            socks5Host = prefs[Keys.SOCKS5_HOST]?.takeIf { it.isNotBlank() } ?: "127.0.0.1",
            socks5Port = (prefs[Keys.SOCKS5_PORT] ?: 9050).coerceIn(1, 65535),
            protectionMode = ProtectionMode.fromStored(prefs[Keys.PROTECTION_MODE]),
            dnsUpstreamMode = DnsUpstreamMode.fromStored(prefs[Keys.DNS_UPSTREAM_MODE]),
            customDotHostname = prefs[Keys.CUSTOM_DOT_HOSTNAME]?.trim().orEmpty(),
            currentNetworkTransport = prefs[Keys.CURRENT_NETWORK_TRANSPORT] ?: "WIFI",
            packetsInspectedTotal = prefs[Keys.PACKETS_INSPECTED_TOTAL] ?: 0L,
            sessionBlockedCount = prefs[Keys.SESSION_BLOCKED_COUNT] ?: 0L
        )
    }

    suspend fun getSnapshot(): FirewallSettings = settingsFlow.first()

    suspend fun setVpnDesiredEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.VPN_DESIRED] = enabled }
    }

    suspend fun setVpnRunning(running: Boolean) {
        context.firewallDataStore.edit {
            it[Keys.VPN_RUNNING] = running
            if (!running) {
                it[Keys.SESSION_BLOCKED_COUNT] = 0L
            }
        }
    }

    suspend fun setBankingAutoBypass(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.BANKING_AUTO_BYPASS] = enabled }
    }

    suspend fun setPaymentBypassActive(active: Boolean, durationMs: Long = 3 * 60 * 1000L) {
        context.firewallDataStore.edit {
            it[Keys.PAYMENT_BYPASS_ACTIVE] = active
            it[Keys.PAYMENT_BYPASS_EXPIRES_AT] = if (active) System.currentTimeMillis() + durationMs else 0L
        }
    }

    suspend fun setStrictTrackerBlocking(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.STRICT_TRACKER_BLOCKING] = enabled }
    }

    suspend fun setScreenOffLockdownEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.SCREEN_OFF_LOCKDOWN] = enabled }
    }

    suspend fun setBlockDoHBypassEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.BLOCK_DOH_BYPASS] = enabled }
    }

    suspend fun setBlockWebRtcStunEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.BLOCK_WEBRTC_STUN] = enabled }
    }

    suspend fun setStartOnBoot(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.START_ON_BOOT] = enabled }
    }

    suspend fun setOemTelemetryBlockingEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.OEM_TELEMETRY_BLOCKING] = enabled }
    }

    suspend fun setSocks5ProxyConfig(enabled: Boolean, host: String, port: Int) {
        val cleanHost = host.trim().ifEmpty { "127.0.0.1" }
        val cleanPort = port.coerceIn(1, 65535)
        context.firewallDataStore.edit {
            it[Keys.SOCKS5_PROXY_ENABLED] = enabled
            it[Keys.SOCKS5_HOST] = cleanHost
            it[Keys.SOCKS5_PORT] = cleanPort
        }
    }

    suspend fun setProtectionMode(mode: ProtectionMode) {
        context.firewallDataStore.edit { it[Keys.PROTECTION_MODE] = mode.name }
    }

    suspend fun setDnsUpstreamConfig(mode: DnsUpstreamMode, customHostname: String) {
        val cleanHost = sanitizeDotHostname(customHostname)
        context.firewallDataStore.edit {
            it[Keys.DNS_UPSTREAM_MODE] = mode.name
            it[Keys.CUSTOM_DOT_HOSTNAME] = cleanHost
        }
    }

    suspend fun setCurrentNetworkTransport(transport: String) {
        context.firewallDataStore.edit { it[Keys.CURRENT_NETWORK_TRANSPORT] = transport }
    }

    suspend fun applyBackupSettings(settings: FirewallSettings) {
        val cleanHost = settings.socks5Host.trim().ifEmpty { "127.0.0.1" }
        val cleanPort = settings.socks5Port.coerceIn(1, 65535)
        val cleanDotHost = sanitizeDotHostname(settings.customDotHostname)
        context.firewallDataStore.edit { prefs ->
            prefs[Keys.BANKING_AUTO_BYPASS] = settings.bankingAutoBypass
            prefs[Keys.STRICT_TRACKER_BLOCKING] = settings.strictTrackerBlocking
            prefs[Keys.SCREEN_OFF_LOCKDOWN] = settings.screenOffLockdownEnabled
            prefs[Keys.BLOCK_DOH_BYPASS] = settings.blockDoHBypassEnabled
            prefs[Keys.BLOCK_WEBRTC_STUN] = settings.blockWebRtcStunEnabled
            prefs[Keys.START_ON_BOOT] = settings.startOnBoot
            prefs[Keys.OEM_TELEMETRY_BLOCKING] = settings.oemTelemetryBlockingEnabled
            prefs[Keys.SOCKS5_PROXY_ENABLED] = settings.socks5ProxyEnabled
            prefs[Keys.SOCKS5_HOST] = cleanHost
            prefs[Keys.SOCKS5_PORT] = cleanPort
            prefs[Keys.PROTECTION_MODE] = settings.protectionMode.name
            prefs[Keys.DNS_UPSTREAM_MODE] = settings.dnsUpstreamMode.name
            prefs[Keys.CUSTOM_DOT_HOSTNAME] = cleanDotHost
        }
    }

    companion object {
        fun sanitizeDotHostname(raw: String): String {
            return raw.trim()
                .removePrefix("tls://")
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore('/')
                .substringBefore(':')
                .trimEnd('.')
                .lowercase()
        }
    }

    suspend fun incrementTrafficCounters(blocked: Boolean) {
        context.firewallDataStore.edit { prefs ->
            prefs[Keys.PACKETS_INSPECTED_TOTAL] = (prefs[Keys.PACKETS_INSPECTED_TOTAL] ?: 0L) + 1L
            if (blocked) {
                prefs[Keys.SESSION_BLOCKED_COUNT] = (prefs[Keys.SESSION_BLOCKED_COUNT] ?: 0L) + 1L
            }
        }
    }
}
