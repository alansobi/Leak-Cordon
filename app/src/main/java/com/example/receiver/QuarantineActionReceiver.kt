package com.example.receiver

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.example.data.AppDatabase
import com.example.data.prefs.FirewallPreferences
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Handles inline notification actions ("Allow Internet" / "Keep Blocked") for quarantined apps
 * without relying on package-scheme intent filters.
 */
class QuarantineActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val packageName = intent.getStringExtra(PackageAddedReceiver.EXTRA_PACKAGE_NAME) ?: return
        val notifId = intent.getIntExtra(
            PackageAddedReceiver.EXTRA_NOTIFICATION_ID,
            3000 + (packageName.hashCode() and 0x0FFF)
        )
        val appContext = context.applicationContext

        when (action) {
            PackageAddedReceiver.ACTION_QUARANTINE_ALLOW -> {
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        val dao = AppDatabase.getInstance(appContext).firewallDao()
                        dao.updateQuarantined(packageName, quarantined = false)
                        dao.updateAllowWifi(packageName, allowWifi = true)
                        dao.updateAllowMobileData(packageName, allowMobileData = true)
                        cancelNotification(appContext, notifId)
                        reloadVpnIfRunning(appContext)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }

            PackageAddedReceiver.ACTION_QUARANTINE_KEEP_BLOCKED -> {
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        val dao = AppDatabase.getInstance(appContext).firewallDao()
                        dao.updateQuarantined(packageName, quarantined = true)
                        dao.updateAllowWifi(packageName, allowWifi = false)
                        dao.updateAllowMobileData(packageName, allowMobileData = false)
                        cancelNotification(appContext, notifId)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }

    private suspend fun reloadVpnIfRunning(context: Context) {
        val settings = FirewallPreferences(context).getSnapshot()
        if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
            val reloadIntent = Intent(context, LocalFirewallVpnService::class.java).apply {
                action = LocalFirewallVpnService.ACTION_RELOAD
            }
            runCatching { ContextCompat.startForegroundService(context, reloadIntent) }
        }
    }

    private fun cancelNotification(context: Context, notifId: Int) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        runCatching { manager.cancel(notifId) }
    }
}
