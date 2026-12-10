package com.example.tile

import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.example.R
import com.example.data.prefs.FirewallPreferences
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class PaymentTileService : TileService() {

    companion object {
        const val SAFE_MODE_DURATION_MS = 3 * 60 * 1000L
    }

    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var autoRestoreJob: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val snapshot = prefs.getSnapshot()
            val active = snapshot.isPaymentSafeModeCurrentlyActive()
            if (snapshot.paymentBypassActive && !active) {
                prefs.setPaymentBypassActive(false)
                reloadVpnIfRunning(snapshot.vpnCurrentlyRunning || snapshot.vpnDesiredEnabled)
            }
            applyTileState(active, snapshot.paymentBypassExpiresAt)
        }
    }

    override fun onClick() {
        super.onClick()
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val current = prefs.getSnapshot()
            val nextSafeMode = !current.isPaymentSafeModeCurrentlyActive()
            prefs.setPaymentBypassActive(nextSafeMode, SAFE_MODE_DURATION_MS)
            val updated = prefs.getSnapshot()
            applyTileState(nextSafeMode, updated.paymentBypassExpiresAt)

            reloadVpnIfRunning(current.vpnCurrentlyRunning || current.vpnDesiredEnabled)

            autoRestoreJob?.cancel()
            if (nextSafeMode) {
                autoRestoreJob = tileScope.launch {
                    delay(SAFE_MODE_DURATION_MS)
                    prefs.setPaymentBypassActive(false)
                    applyTileState(false, 0L)
                    val latest = prefs.getSnapshot()
                    reloadVpnIfRunning(latest.vpnCurrentlyRunning || latest.vpnDesiredEnabled)
                }
            }
        }
    }

    override fun onDestroy() {
        autoRestoreJob?.cancel()
        tileScope.cancel()
        super.onDestroy()
    }

    private fun reloadVpnIfRunning(shouldReload: Boolean) {
        if (!shouldReload) return
        val reloadIntent = Intent(applicationContext, LocalFirewallVpnService::class.java).apply {
            action = LocalFirewallVpnService.ACTION_RELOAD
        }
        runCatching { ContextCompat.startForegroundService(applicationContext, reloadIntent) }
    }

    private fun applyTileState(safeModeActive: Boolean, expiresAtMs: Long) {
        val tile = qsTile ?: return
        tile.label = getString(R.string.payment_tile_label)
        tile.state = if (safeModeActive) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (safeModeActive) {
                val minsLeft = ((expiresAtMs - System.currentTimeMillis()) / 60_000L).coerceAtLeast(1L)
                "3m Safe · ${minsLeft}m left"
            } else {
                "Full Cordon"
            }
        }
        tile.updateTile()
    }
}
