package com.example.worker

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.FirewallApplication
import com.example.data.AppDatabase
import com.example.data.FilterListEntity
import com.example.engine.FilterListParser
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Downloads enabled remote blocklists (HaGeZi Multi PRO, OISD Big, StevenBlack Unified, or custom HTTPS URLs),
 * normalizes rules streamingly via FilterListParser, and compiles them into MappedDomainStore so total
 * app RAM stays well under 40 MB even with 200,000+ domains.
 */
class FilterListSyncWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val dao = AppDatabase.getInstance(applicationContext).firewallDao()
        dao.insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())

        val lists = dao.getFilterListsOnce()
        val store = FirewallApplication.getMappedDomainStore(applicationContext)
        val forceRecompileOnly = inputData.getBoolean(KEY_RECOMPILE_ONLY, false)

        val enabledCacheFiles = mutableListOf<java.io.File>()
        var anyFailure = false

        for (list in lists) {
            if (!list.isEnabled) continue
            val cacheFile = store.cacheFileForList(list.id)
            if (forceRecompileOnly && cacheFile.isFile) {
                enabledCacheFiles.add(cacheFile)
                continue
            }

            val downloadResult = downloadAndParseToFile(list.url, cacheFile)
            downloadResult.onSuccess { count ->
                enabledCacheFiles.add(cacheFile)
                dao.updateFilterListSyncStatus(
                    id = list.id,
                    ruleCount = count,
                    lastSyncedAt = System.currentTimeMillis(),
                    lastStatus = "Synced (${count} rules)"
                )
            }.onFailure { err ->
                anyFailure = true
                if (cacheFile.isFile) {
                    enabledCacheFiles.add(cacheFile)
                }
                val reason = err.message?.take(48) ?: "Network error"
                dao.updateFilterListSyncStatus(
                    id = list.id,
                    ruleCount = list.ruleCount,
                    lastSyncedAt = list.lastSyncedAt,
                    lastStatus = "Failed: $reason"
                )
            }
        }

        store.compileFromFiles(enabledCacheFiles)
        FirewallApplication.refreshRuleEngineFilterStore(applicationContext)

        if (LocalFirewallVpnService.isTunnelActive) {
            val reloadIntent = Intent(applicationContext, LocalFirewallVpnService::class.java).apply {
                action = LocalFirewallVpnService.ACTION_RELOAD
            }
            runCatching { ContextCompat.startForegroundService(applicationContext, reloadIntent) }
        }

        if (anyFailure && enabledCacheFiles.isEmpty()) Result.retry() else Result.success()
    }

    private fun downloadAndParseToFile(rawUrl: String, destFile: java.io.File): kotlin.Result<Int> =
        runCatching {
            val parsedUrl = URL(rawUrl.trim())
            require(parsedUrl.protocol.equals("https", ignoreCase = true)) {
                "Only https:// filter lists are allowed"
            }

            val tmpFile = java.io.File(destFile.parentFile, "${destFile.name}.part")
            var conn: HttpURLConnection? = null
            var count = 0
            try {
                conn = (parsedUrl.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 25_000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "LeakCordon/1.0 (Local-DNS-Filter)")
                }
                val code = conn.responseCode
                require(code in 200..299) { "HTTP $code" }

                BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8), 32768).use { reader ->
                    BufferedWriter(
                        OutputStreamWriter(BufferedOutputStream(tmpFile.outputStream(), 32768), StandardCharsets.UTF_8),
                        32768
                    ).use { writer ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            val domain = FilterListParser.parseDomainLine(line) ?: continue
                            writer.write(domain)
                            writer.newLine()
                            count++
                            if (count >= MAX_RULES_PER_FEED) break
                        }
                    }
                }
                if (destFile.exists()) destFile.delete()
                if (!tmpFile.renameTo(destFile)) {
                    tmpFile.copyTo(destFile, overwrite = true)
                    tmpFile.delete()
                }
                count
            } finally {
                conn?.disconnect()
                if (tmpFile.exists()) tmpFile.delete()
            }
        }

    companion object {
        const val PERIODIC_WORK_NAME = "leak_cordon_filter_sync_periodic"
        const val ONE_TIME_WORK_NAME = "leak_cordon_filter_sync_now"
        private const val KEY_RECOMPILE_ONLY = "recompile_only"
        private const val MAX_RULES_PER_FEED = 600_000

        fun schedulePeriodicUnmeteredSync(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.UNMETERED)
                .build()
            val request = PeriodicWorkRequestBuilder<FilterListSyncWorker>(24L, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }

        fun triggerSyncNow(context: Context): java.util.UUID {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = OneTimeWorkRequestBuilder<FilterListSyncWorker>()
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                ONE_TIME_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
            return request.id
        }

        fun triggerLocalRecompile(context: Context) {
            val data = androidx.work.workDataOf(KEY_RECOMPILE_ONLY to true)
            val request = OneTimeWorkRequestBuilder<FilterListSyncWorker>()
                .setInputData(data)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                ONE_TIME_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
        }
    }
}
