package com.example.worker

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.example.FirewallApplication
import com.example.data.AppDatabase
import com.example.data.FilterListEntity
import com.example.data.prefs.FilterListStatePrefs
import com.example.engine.FilterListParser
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.UUID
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
        val isManual = inputData.getBoolean(KEY_IS_MANUAL, false)
        val forceRecompileOnly = inputData.getBoolean(KEY_RECOMPILE_ONLY, false)
        val dao = AppDatabase.getInstance(applicationContext).firewallDao()
        val prefs = FilterListStatePrefs(applicationContext)
        val store = FirewallApplication.getMappedDomainStore(applicationContext)

        var anyFailure = false
        var compiledCount = 0

        try {
            dao.insertFilterListsIfMissing(FilterListEntity.defaultBuiltIns())

            val initialLists = dao.getFilterListsOnce()
            // Migrate legacy HaGeZi jsDelivr URL and reconcile enabled flags from SharedPreferences.
            val lists = initialLists.map { entity ->
                val resolvedUrl = if (entity.id == FilterListEntity.HAGEZI_PRO_ID &&
                    FilterListEntity.isLegacyHageziUrl(entity.url)
                ) {
                    dao.updateFilterListUrl(entity.id, FilterListEntity.HAGEZI_PRIMARY_URL)
                    FilterListEntity.HAGEZI_PRIMARY_URL
                } else {
                    entity.url
                }
                val resolvedEnabled = if (prefs.hasEnabledState(entity.id)) {
                    val saved = prefs.isEnabled(entity.id, entity.isEnabled)
                    if (saved != entity.isEnabled) {
                        dao.updateFilterListEnabled(entity.id, saved)
                    }
                    saved
                } else {
                    prefs.setEnabled(entity.id, entity.isEnabled)
                    entity.isEnabled
                }
                entity.copy(url = resolvedUrl, isEnabled = resolvedEnabled)
            }

            for (list in lists) {
                val enabledNow = prefs.isEnabled(list.id, list.isEnabled)
                if (!enabledNow) continue

                val cacheFile = store.cacheFileForList(list.id)
                if (forceRecompileOnly && cacheFile.isFile) {
                    continue
                }

                val candidateUrls = FilterListEntity.candidateUrlsFor(list)
                val downloadResult = downloadWithFallback(candidateUrls, cacheFile)
                downloadResult.onSuccess { (count, _) ->
                    dao.updateFilterListSyncStatus(
                        id = list.id,
                        ruleCount = count,
                        lastSyncedAt = System.currentTimeMillis(),
                        lastStatus = "Synced ($count rules)"
                    )
                    // Immediately recompile all enabled lists so the compiled counter updates live after each feed.
                    compiledCount = recompileLatestEnabledLists(dao, prefs, store)
                    FirewallApplication.refreshRuleEngineFilterStore(applicationContext)
                    LocalFirewallVpnService.hotReloadRulesIfActive()
                }.onFailure { err ->
                    anyFailure = true
                    val reason = err.message?.take(60) ?: "Network error"
                    dao.updateFilterListSyncStatus(
                        id = list.id,
                        ruleCount = list.ruleCount,
                        lastSyncedAt = list.lastSyncedAt,
                        lastStatus = "Failed: $reason"
                    )
                }
            }

            compiledCount = recompileLatestEnabledLists(dao, prefs, store)
            FirewallApplication.refreshRuleEngineFilterStore(applicationContext)
            LocalFirewallVpnService.hotReloadRulesIfActive()

            return@withContext when {
                isManual && anyFailure && compiledCount == 0 -> Result.failure()
                isManual -> Result.success()
                anyFailure && compiledCount == 0 -> Result.retry()
                else -> Result.success()
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            return@withContext if (isManual) Result.failure() else Result.retry()
        }
    }

    private suspend fun recompileLatestEnabledLists(
        dao: com.example.data.FirewallDao,
        prefs: FilterListStatePrefs,
        store: com.example.engine.MappedDomainStore
    ): Int {
        val latest = dao.getFilterListsOnce()
        val enabledFiles = latest
            .filter { prefs.isEnabled(it.id, it.isEnabled) }
            .map { store.cacheFileForList(it.id) }
            .filter { it.isFile && it.length() > 0L }
        return store.compileFromFiles(enabledFiles)
    }

    private fun downloadWithFallback(
        candidateUrls: List<String>,
        destFile: File
    ): kotlin.Result<Pair<Int, String>> {
        var lastError: Throwable? = null
        for (url in candidateUrls) {
            val res = downloadAndParseToFile(url, destFile)
            res.onSuccess { count ->
                return kotlin.Result.success(count to url)
            }.onFailure { err ->
                lastError = err
            }
        }
        return kotlin.Result.failure(lastError ?: IllegalStateException("Download failed"))
    }

    private fun downloadAndParseToFile(rawUrl: String, destFile: File): kotlin.Result<Int> =
        runCatching {
            val parsedUrl = URL(rawUrl.trim())
            require(parsedUrl.protocol.equals("https", ignoreCase = true)) {
                "Only https:// filter lists are allowed"
            }

            val tmpFile = File(destFile.parentFile, "${destFile.name}.part")
            var conn: HttpURLConnection? = null
            var count = 0
            try {
                conn = (parsedUrl.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 30_000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", USER_AGENT)
                    setRequestProperty("Accept", "text/plain, */*")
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
        const val USER_AGENT = "LeakCordon/1.0 (Android)"
        const val PERIODIC_WORK_NAME = "leak_cordon_filter_sync_periodic"
        const val ONE_TIME_WORK_NAME = "leak_cordon_filter_sync_now"
        private const val KEY_RECOMPILE_ONLY = "recompile_only"
        private const val KEY_IS_MANUAL = "is_manual"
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

        fun triggerSyncNow(context: Context): UUID {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = OneTimeWorkRequestBuilder<FilterListSyncWorker>()
                .setConstraints(constraints)
                .setInputData(workDataOf(KEY_IS_MANUAL to true))
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                ONE_TIME_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
            return request.id
        }

        fun triggerLocalRecompile(context: Context) {
            val data = workDataOf(
                KEY_RECOMPILE_ONLY to true,
                KEY_IS_MANUAL to true
            )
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
