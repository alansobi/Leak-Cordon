package com.example.engine

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import com.example.data.AppRuleEntity
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

data class ResolvedSocketOwner(
    val uid: Int,
    val packageName: String,
    val appName: String
)

/**
 * Resolves outbound TCP/UDP packet 5-tuples to the originating Android UID, package name,
 * and human-readable app label using ConnectivityManager.getConnectionOwnerUid() on API 29+
 * with graceful fallback on API 26-28 or restricted sockets.
 */
class SocketUidResolver(context: Context) {

    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val packageManager: PackageManager = appContext.packageManager

    private val uidIdentityCache = ConcurrentHashMap<Int, ResolvedSocketOwner>()

    fun resolveOwner(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        protocol: Int,
        appRuleMap: Map<String, AppRuleEntity> = emptyMap()
    ): ResolvedSocketOwner {
        val cm = connectivityManager
        if (cm == null ||
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            (protocol != DnsPacketParser.PROTO_TCP && protocol != DnsPacketParser.PROTO_UDP)
        ) {
            return SYSTEM_FALLBACK
        }

        val uid = runCatching {
            val localAddr = InetAddress.getByAddress(srcIp)
            val remoteAddr = InetAddress.getByAddress(dstIp)
            cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(localAddr, srcPort),
                InetSocketAddress(remoteAddr, dstPort)
            )
        }.getOrDefault(-1)

        return resolveOwnerByUid(uid, appRuleMap)
    }

    fun resolveOwnerByUid(
        uid: Int,
        appRuleMap: Map<String, AppRuleEntity> = emptyMap()
    ): ResolvedSocketOwner {
        if (uid <= 0) {
            return SYSTEM_FALLBACK
        }

        val packages = runCatching { packageManager.getPackagesForUid(uid) }.getOrNull()
        val cached = uidIdentityCache[uid]
        if (cached != null) {
            val betterMatch = packages?.firstOrNull { it in appRuleMap }
            if (betterMatch == null || betterMatch == cached.packageName) {
                val updatedLabel = appRuleMap[cached.packageName]?.appName
                return if (updatedLabel != null && updatedLabel != cached.appName) {
                    cached.copy(appName = updatedLabel)
                } else {
                    cached
                }
            }
        }

        val packageName = packages?.firstOrNull { it in appRuleMap }
            ?: packages?.firstOrNull()?.takeIf { it.isNotBlank() }
            ?: "uid:$uid"
        val appName = appRuleMap[packageName]?.appName ?: resolveLabel(packageName)

        val resolved = ResolvedSocketOwner(
            uid = uid,
            packageName = packageName,
            appName = appName
        )
        if (uidIdentityCache.size < 1024) {
            uidIdentityCache[uid] = resolved
        }
        return resolved
    }

    fun clearCache() {
        uidIdentityCache.clear()
    }

    private fun resolveLabel(packageName: String): String {
        if (packageName == "system" || packageName.startsWith("uid:")) return "Android System"
        return runCatching {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(packageName, 0)
            }
            packageManager.getApplicationLabel(appInfo).toString().trim().ifEmpty { packageName }
        }.getOrDefault(packageName)
    }

    companion object {
        val SYSTEM_FALLBACK = ResolvedSocketOwner(
            uid = -1,
            packageName = "system",
            appName = "Android System"
        )
    }
}
