package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import com.example.data.AppRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode

enum class NetworkTransportType {
    WIFI,
    MOBILE,
    PUBLIC_WIFI,
    OTHER
}

data class TunnelAppPolicy(
    val disallowedPackages: Set<String>,
    val internetBlockedPackages: Set<String>,
    val quarantinedPackages: Set<String> = emptySet(),
    val networkPolicyBlockedPackages: Set<String> = emptySet(),
    val adBlockDisabledPackages: Set<String>
)

object BankingBypassManager {

    private val fallbackBankingPackages = setOf(
        "com.google.android.apps.nbu.paisa.user",
        "com.phonepe.app",
        "net.one97.paytm",
        "in.org.npci.upiapp",
        "com.dreamplug.androidapp",
        "com.sbi.lotusintouch",
        "com.snapwork.hdfc",
        "com.csam.icici.bank.imobile",
        "com.axis.mobile",
        "com.msf.kbank.mobile",
        "com.digilocker.android",
        "in.gov.uidai.mAadhaarPlus",
        "in.gov.umang.negd.g2c",
        "com.paypal.android.p2pmobile",
        "com.revolut.revolut",
        "com.chase.sig.android"
    )

    private val bankingKeywords = listOf(
        "bank", "upi", "paisa", "paytm", "phonepe", "wallet",
        "finance", "fintech", "credit", "remit", "bhim", "yono",
        "hdfc", "icici", "axisbank", "kotak", "revolut", "paypal",
        "venmo", "digilocker", "aadhaar", "umang"
    )

    fun isBankingOrGovernmentApp(
        packageName: String,
        appLabel: String = "",
        allowlist: Set<String> = fallbackBankingPackages
    ): Boolean {
        val pkgLower = packageName.lowercase()
        if (pkgLower in allowlist || pkgLower in fallbackBankingPackages) return true
        val labelLower = appLabel.lowercase()
        return bankingKeywords.any { token ->
            pkgLower.contains(token) || labelLower.contains(token)
        }
    }

    fun scanInstalledApps(context: Context): List<AppRuleEntity> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val bundle = AssetRuleLoader.loadFromAssets(context)
        val allowlist = bundle.bankingPackages.ifEmpty { fallbackBankingPackages }

        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }

        return packages
            .asSequence()
            .filter { appInfo ->
                appInfo.packageName != selfPkg &&
                    ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0 ||
                        (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0 ||
                        isBankingOrGovernmentApp(appInfo.packageName, allowlist = allowlist))
            }
            .map { appInfo ->
                val label = pm.getApplicationLabel(appInfo)?.toString()?.trim()
                    ?.takeIf { it.isNotEmpty() } ?: appInfo.packageName
                val isBanking = isBankingOrGovernmentApp(appInfo.packageName, label, allowlist)
                AppRuleEntity(
                    packageName = appInfo.packageName,
                    appName = label,
                    isBypassedForBanking = isBanking,
                    isInternetBlocked = false,
                    isAdBlockEnabled = !isBanking,
                    allowWifi = true,
                    allowMobileData = true,
                    blockWhenScreenOff = false,
                    isQuarantined = false
                )
            }
            .sortedWith(
                compareByDescending<AppRuleEntity> { it.isBypassedForBanking }
                    .thenBy { it.appName.lowercase() }
            )
            .toList()
    }

    fun buildTunnelPolicy(
        selfPackage: String,
        appRules: List<AppRuleEntity>,
        allowlistPackages: Set<String>,
        settings: FirewallSettings,
        networkType: NetworkTransportType = NetworkTransportType.WIFI,
        isScreenOff: Boolean = false
    ): TunnelAppPolicy {
        val disallowed = mutableSetOf(selfPackage)
        val internetBlocked = mutableSetOf<String>()
        val quarantined = mutableSetOf<String>()
        val networkPolicyBlocked = mutableSetOf<String>()
        val adBlockDisabled = mutableSetOf<String>()

        val bypassEnabled = settings.bankingAutoBypass || settings.isPaymentSafeModeCurrentlyActive()
        val strictLockdownScreenOff = isScreenOff &&
            (settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN || settings.screenOffLockdownEnabled)

        appRules.forEach { rule ->
            val blockedByWifi = (networkType == NetworkTransportType.WIFI || networkType == NetworkTransportType.PUBLIC_WIFI) && !rule.allowWifi
            val blockedByMobile = networkType == NetworkTransportType.MOBILE && !rule.allowMobileData
            val blockedByScreenOff = isScreenOff && rule.blockWhenScreenOff

            when {
                rule.isQuarantined -> {
                    quarantined.add(rule.packageName)
                    internetBlocked.add(rule.packageName)
                }
                rule.isInternetBlocked -> {
                    internetBlocked.add(rule.packageName)
                }
                rule.isBypassedForBanking && bypassEnabled -> {
                    // Banking/UPI apps always bypass cleanly and remain unaffected across network & mode transitions.
                    disallowed.add(rule.packageName)
                }
                blockedByWifi || blockedByMobile || blockedByScreenOff -> {
                    networkPolicyBlocked.add(rule.packageName)
                    internetBlocked.add(rule.packageName)
                }
                strictLockdownScreenOff && settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN -> {
                    networkPolicyBlocked.add(rule.packageName)
                    internetBlocked.add(rule.packageName)
                }
            }

            if (!rule.isAdBlockEnabled) {
                adBlockDisabled.add(rule.packageName)
            }
        }

        if (bypassEnabled) {
            allowlistPackages.forEach { pkg ->
                if (pkg !in internetBlocked) {
                    disallowed.add(pkg)
                }
            }
        }

        if (settings.socks5ProxyEnabled) {
            // Prevent routing loops when Orbot / Tor is used as local SOCKS5 upstream exit.
            disallowed.addAll(ORBOT_EXCLUSION_PACKAGES)
        }

        return TunnelAppPolicy(
            disallowedPackages = disallowed,
            internetBlockedPackages = internetBlocked,
            quarantinedPackages = quarantined,
            networkPolicyBlockedPackages = networkPolicyBlocked,
            adBlockDisabledPackages = adBlockDisabled
        )
    }

    private val ORBOT_EXCLUSION_PACKAGES = setOf(
        "org.torproject.android",
        "org.torproject.android.alpha",
        "org.torproject.torbrowser"
    )

    fun applyExclusionsToVpnBuilder(
        builder: VpnService.Builder,
        policy: TunnelAppPolicy
    ) {
        policy.disallowedPackages.forEach { pkg ->
            runCatching { builder.addDisallowedApplication(pkg) }
        }
    }
}
