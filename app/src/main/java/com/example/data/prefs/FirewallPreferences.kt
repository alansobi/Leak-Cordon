package com.example.data.prefs

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.firewallDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "leak_cordon_prefs"
)

data class FirewallSettings(
    val vpnDesiredEnabled: Boolean = false,
    val vpnCurrentlyRunning: Boolean = false,
    val bankingAutoBypass: Boolean = true,
    val paymentBypassActive: Boolean = false,
    val strictTrackerBlocking: Boolean = true,
    val startOnBoot: Boolean = true,
    val packetsInspectedTotal: Long = 0L
)

class FirewallPreferences(private val context: Context) {

    private object Keys {
        val VPN_DESIRED = booleanPreferencesKey("vpn_desired")
        val VPN_RUNNING = booleanPreferencesKey("vpn_running")
        val BANKING_AUTO_BYPASS = booleanPreferencesKey("banking_auto_bypass")
        val PAYMENT_BYPASS_ACTIVE = booleanPreferencesKey("payment_bypass_active")
        val STRICT_TRACKER_BLOCKING = booleanPreferencesKey("strict_tracker_blocking")
        val START_ON_BOOT = booleanPreferencesKey("start_on_boot")
        val PACKETS_INSPECTED_TOTAL = longPreferencesKey("packets_inspected_total")
    }

    val settingsFlow: Flow<FirewallSettings> = context.firewallDataStore.data.map { prefs ->
        FirewallSettings(
            vpnDesiredEnabled = prefs[Keys.VPN_DESIRED] ?: false,
            vpnCurrentlyRunning = prefs[Keys.VPN_RUNNING] ?: false,
            bankingAutoBypass = prefs[Keys.BANKING_AUTO_BYPASS] ?: true,
            paymentBypassActive = prefs[Keys.PAYMENT_BYPASS_ACTIVE] ?: false,
            strictTrackerBlocking = prefs[Keys.STRICT_TRACKER_BLOCKING] ?: true,
            startOnBoot = prefs[Keys.START_ON_BOOT] ?: true,
            packetsInspectedTotal = prefs[Keys.PACKETS_INSPECTED_TOTAL] ?: 0L
        )
    }

    suspend fun getSnapshot(): FirewallSettings = settingsFlow.first()

    suspend fun setVpnDesiredEnabled(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.VPN_DESIRED] = enabled }
    }

    suspend fun setVpnRunning(running: Boolean) {
        context.firewallDataStore.edit { it[Keys.VPN_RUNNING] = running }
    }

    suspend fun setBankingAutoBypass(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.BANKING_AUTO_BYPASS] = enabled }
    }

    suspend fun setPaymentBypassActive(active: Boolean) {
        context.firewallDataStore.edit { it[Keys.PAYMENT_BYPASS_ACTIVE] = active }
    }

    suspend fun setStrictTrackerBlocking(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.STRICT_TRACKER_BLOCKING] = enabled }
    }

    suspend fun setStartOnBoot(enabled: Boolean) {
        context.firewallDataStore.edit { it[Keys.START_ON_BOOT] = enabled }
    }

    suspend fun incrementPacketsInspected(delta: Long = 1L) {
        context.firewallDataStore.edit { prefs ->
            val current = prefs[Keys.PACKETS_INSPECTED_TOTAL] ?: 0L
            prefs[Keys.PACKETS_INSPECTED_TOTAL] = current + delta
        }
    }
}
