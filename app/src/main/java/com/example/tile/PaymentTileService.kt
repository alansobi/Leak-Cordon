package com.example.tile

import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.example.R
import com.example.data.prefs.FirewallPreferences
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class PaymentTileService : TileService() {

    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onStartListening() {
        super.onStartListening()
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val snapshot = prefs.getSnapshot()
            applyTileState(snapshot.paymentBypassActive)
        }
    }

    override fun onClick() {
        super.onClick()
        val prefs = FirewallPreferences(applicationContext)
        tileScope.launch {
            val current = prefs.getSnapshot()
            val nextBypass = !current.paymentBypassActive
            prefs.setPaymentBypassActive(nextBypass)
            applyTileState(nextBypass)

            if (current.vpnCurrentlyRunning || current.vpnDesiredEnabled) {
                val reloadIntent = Intent(applicationContext, LocalFirewallVpnService::class.java).apply {
                    action = LocalFirewallVpnService.ACTION_RELOAD
                }
                startService(reloadIntent)
            }
        }
    }

    override fun onDestroy() {
        tileScope.cancel()
        super.onDestroy()
    }

    private fun applyTileState(paymentBypassActive: Boolean) {
        val tile = qsTile ?: return
        tile.label = getString(R.string.payment_tile_label)
        tile.state = if (paymentBypassActive) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (paymentBypassActive) "Banking Direct" else "Cordon Enforced"
        }
        tile.updateTile()
    }
}
