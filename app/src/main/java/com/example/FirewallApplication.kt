package com.example

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import com.example.data.AppDatabase
import com.example.data.FilterListEntity
import com.example.engine.AssetRuleLoader
import com.example.engine.LocalRuleBundle
import com.example.engine.MappedDomainStore
import com.example.engine.RuleEngine
import com.example.worker.FilterListSyncWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File

class FirewallApplication : Application() {

    companion object {
        const val CHANNEL_ID_VPN = "leak_cordon_vpn_channel"
        const val CHANNEL_ID_SCREEN_GUARD = "leak_cordon_screen_guard"
        const val CHANNEL_ID_QUARANTINE = "leak_cordon_quarantine"

        @Volatile
        private var cachedRuleBundle: LocalRuleBundle? = null

        @Volatile
        private var cachedRuleEngine: RuleEngine? = null

        @Volatile
        private var cachedMappedDomainStore: MappedDomainStore? = null

        @Volatile
        private var cachedSystemDnsDetector: com.example.engine.SystemDnsDetector? = null

        fun getSystemDnsDetector(context: Context): com.example.engine.SystemDnsDetector {
            cachedSystemDnsDetector?.let { return it }
            return synchronized(this) {
                cachedSystemDnsDetector ?: com.example.engine.SystemDnsDetector(context.applicationContext)
                    .also { cachedSystemDnsDetector = it }
            }
        }

        fun getMappedDomainStore(context: Context): MappedDomainStore {
            cachedMappedDomainStore?.let { return it }
            return synchronized(this) {
                cachedMappedDomainStore ?: MappedDomainStore(
                    File(context.applicationContext.filesDir, "filter_store")
                ).also { cachedMappedDomainStore = it }
            }
        }

        fun getRuleBundle(context: Context): LocalRuleBundle {
            cachedRuleBundle?.let { return it }
            return synchronized(this) {
                cachedRuleBundle ?: AssetRuleLoader.loadFromAssets(context.applicationContext).also { loaded ->
                    cachedRuleBundle = loaded
                    val store = getMappedDomainStore(context)
                    cachedRuleEngine = RuleEngine(loaded, mappedDomainStore = store)
                }
            }
        }

        fun getRuleEngine(context: Context): RuleEngine {
            cachedRuleEngine?.let { return it }
            val bundle = getRuleBundle(context)
            val store = getMappedDomainStore(context)
            return synchronized(this) {
                cachedRuleEngine ?: RuleEngine(bundle, mappedDomainStore = store).also { cachedRuleEngine = it }
            }
        }

        fun refreshRuleEngineFilterStore(context: Context) {
            val store = getMappedDomainStore(context)
            store.reload()
            getRuleEngine(context).mappedDomainStore = store
        }

        /**
         * Updates OEM Telemetry blocking on the shared in-memory RuleEngine immediately
         * without requiring a VPN service restart.
         */
        fun setOemTelemetryEnabled(context: Context, enabled: Boolean) {
            getRuleEngine(context).oemTelemetryEnabled = enabled
        }
    }

    lateinit var database: AppDatabase
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        database = AppDatabase.getInstance(this)
        createNotificationChannels()

        // Warm up the 4-layer offline blocklists, mmap store & periodic unmetered filter sync off the main thread.
        appScope.launch {
            runCatching {
                database.firewallDao().insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())
            }
            getRuleEngine(applicationContext)
            runCatching { FilterListSyncWorker.schedulePeriodicUnmeteredSync(applicationContext) }
        }
    }

    private fun createNotificationChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return

        val vpnChannel = NotificationChannel(
            CHANNEL_ID_VPN,
            getString(R.string.vpn_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }

        val screenGuardChannel = NotificationChannel(
            CHANNEL_ID_SCREEN_GUARD,
            getString(R.string.screen_guard_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = getString(R.string.screen_guard_channel_desc)
        }

        val quarantineChannel = NotificationChannel(
            CHANNEL_ID_QUARANTINE,
            getString(R.string.quarantine_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = getString(R.string.quarantine_channel_desc)
        }

        manager.createNotificationChannels(listOf(vpnChannel, screenGuardChannel, quarantineChannel))
    }
}
