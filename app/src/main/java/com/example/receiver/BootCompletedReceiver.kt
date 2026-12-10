package com.example.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.example.data.prefs.FirewallPreferences
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }

        val pendingResult = goAsync()
        val appContext = context.applicationContext
        val prefs = FirewallPreferences(appContext)

        CoroutineScope(Dispatchers.IO).launch {
            try {
                val settings = prefs.getSnapshot()
                val vpnPrepared = VpnService.prepare(appContext) == null
                if (settings.startOnBoot && settings.vpnDesiredEnabled && vpnPrepared) {
                    val serviceIntent = Intent(appContext, LocalFirewallVpnService::class.java).apply {
                        this.action = LocalFirewallVpnService.ACTION_START
                    }
                    runCatching {
                        ContextCompat.startForegroundService(appContext, serviceIntent)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
