package com.example.tile

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R
import com.example.data.prefs.FirewallPreferences
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android Quick Settings Tile to toggle Leak Cordon VPN protection Active / Paused
 * directly from the system Quick Settings panel.
 */
class LeakCordonTileService : TileService() {

    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onStartListening() {
        super.onStartListening()
        refreshTileState()
    }

    override fun onClick() {
        super.onClick()
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val snap = prefs.getSnapshot()
            val currentlyActive = LocalFirewallVpnService.isTunnelActive || snap.vpnCurrentlyRunning
            if (currentlyActive) {
                prefs.setVpnDesiredEnabled(false)
                val stopIntent = Intent(applicationContext, LocalFirewallVpnService::class.java).apply {
                    action = LocalFirewallVpnService.ACTION_STOP
                }
                runCatching { startService(stopIntent) }
                applyTileState(active = false, safeMode = false)
            } else {
                val prepareIntent = runCatching { VpnService.prepare(applicationContext) }.getOrNull()
                if (prepareIntent != null) {
                    launchMainForVpnConsent()
                } else {
                    prefs.setVpnDesiredEnabled(true)
                    val startIntent = Intent(applicationContext, LocalFirewallVpnService::class.java).apply {
                        action = LocalFirewallVpnService.ACTION_START
                    }
                    runCatching {
                        ContextCompat.startForegroundService(applicationContext, startIntent)
                        applyTileState(active = true, safeMode = snap.isPaymentSafeModeCurrentlyActive())
                    }.onFailure {
                        launchMainForVpnConsent()
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        tileScope.cancel()
        super.onDestroy()
    }

    private fun refreshTileState() {
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val snap = prefs.getSnapshot()
            val active = LocalFirewallVpnService.isTunnelActive || snap.vpnCurrentlyRunning
            applyTileState(active = active, safeMode = snap.isPaymentSafeModeCurrentlyActive())
        }
    }

    private fun applyTileState(active: Boolean, safeMode: Boolean) {
        val tile = qsTile ?: return
        tile.label = getString(R.string.shield_tile_label)
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                active && safeMode -> "Safe Mode (3m)"
                active -> "Shield Active"
                else -> "Paused"
            }
        }
        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun launchMainForVpnConsent() {
        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(MainActivity.EXTRA_REQUEST_START_VPN, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                applicationContext,
                404,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            runCatching { startActivityAndCollapse(pi) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { startActivityAndCollapse(intent) }
        }
    }
}
