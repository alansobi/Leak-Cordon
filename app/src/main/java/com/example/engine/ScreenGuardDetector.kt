package com.example.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.view.Display
import androidx.core.app.NotificationCompat
import com.example.FirewallApplication
import com.example.MainActivity
import com.example.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class ScreenGuardStatus(
    val isVirtualDisplayActive: Boolean = false,
    val activeDisplayNames: List<String> = emptyList(),
    val lastDetectedAt: Long = 0L
)

class ScreenGuardDetector(private val context: Context) {

    companion object {
        private const val ALERT_CHANNEL_ID = FirewallApplication.CHANNEL_ID_SCREEN_GUARD
        private const val ALERT_NOTIFICATION_ID = 2002

        fun isSuspiciousVirtualDisplay(display: Display): Boolean {
            if (display.displayId == Display.DEFAULT_DISPLAY) return false
            val isPresentation = (display.flags and Display.FLAG_PRESENTATION) != 0
            val isPrivate = (display.flags and Display.FLAG_PRIVATE) != 0
            val isSecure = (display.flags and Display.FLAG_SECURE) != 0
            val nameLower = (display.name ?: "").lowercase()
            val matchesCastingOrRemoteToken = listOf(
                "mediaprojection", "virtual", "cast", "screencast", "mirror",
                "miracast", "wfd", "scrcpy", "anydesk", "teamviewer", "rustdesk",
                "zoom", "meet", "discord", "displaylink"
            ).any { nameLower.contains(it) }
            // Do not flag non-casting built-in secondary/cover displays solely by displayId > 0.
            return !isSecure && (matchesCastingOrRemoteToken || (isPresentation && !isPrivate))
        }
    }

    private val displayManager = context.getSystemService(DisplayManager::class.java)
    private val _status = MutableStateFlow(ScreenGuardStatus())
    val status: StateFlow<ScreenGuardStatus> = _status.asStateFlow()

    private var lastAlertTimeMs = 0L

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) = evaluateDisplays(notifyIfActive = true)
        override fun onDisplayRemoved(displayId: Int) = evaluateDisplays(notifyIfActive = false)
        override fun onDisplayChanged(displayId: Int) = evaluateDisplays(notifyIfActive = false)
    }

    fun startMonitoring() {
        ensureAlertChannel()
        evaluateDisplays(notifyIfActive = false)
        displayManager?.registerDisplayListener(displayListener, Handler(Looper.getMainLooper()))
    }

    fun stopMonitoring() {
        runCatching { displayManager?.unregisterDisplayListener(displayListener) }
    }

    fun evaluateDisplays(notifyIfActive: Boolean = true) {
        val displays = displayManager?.displays ?: emptyArray()
        val suspicious = displays.filter { isSuspiciousVirtualDisplay(it) }
        val names = suspicious.map { it.name?.takeIf(String::isNotBlank) ?: "Virtual Display #${it.displayId}" }

        val active = suspicious.isNotEmpty()
        _status.value = ScreenGuardStatus(
            isVirtualDisplayActive = active,
            activeDisplayNames = names,
            lastDetectedAt = if (active) System.currentTimeMillis() else _status.value.lastDetectedAt
        )

        if (active && notifyIfActive) {
            val now = System.currentTimeMillis()
            if (now - lastAlertTimeMs > 15_000L) {
                lastAlertTimeMs = now
                postScreenSharingWarningNotification(names)
            }
        }
    }

    private fun ensureAlertChannel() {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            ALERT_CHANNEL_ID,
            context.getString(R.string.screen_guard_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.screen_guard_channel_desc)
        }
        manager.createNotificationChannel(channel)
    }

    private fun postScreenSharingWarningNotification(displayNames: List<String>) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val openIntent = PendingIntent.getActivity(
            context,
            20,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val detail = "Active virtual display (${displayNames.joinToString(", ")}). Pause screen sharing before entering UPI PINs or banking passwords."
        val notification = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(context.getString(R.string.screen_guard_alert_title))
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()

        runCatching { manager.notify(ALERT_NOTIFICATION_ID, notification) }
    }
}
