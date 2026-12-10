package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import com.example.data.db.AppFirewallMode
import com.example.data.db.AppRuleEntity

object BankingAppDetector {

    private val knownBankingPackages = setOf(
        "com.google.android.apps.nbu.paisa.user", // Google Pay
        "com.phonepe.app",
        "net.one97.paytm",
        "in.org.npci.upiapp", // BHIM
        "com.dreamplug.androidapp", // CRED
        "com.whatsapp",
        "com.paypal.android.p2pmobile",
        "com.venmo",
        "com.squareup.cash",
        "com.revolut.revolut",
        "com.transferwise.android",
        "com.chase.sig.android",
        "com.infonow.bofa",
        "com.wf.wellsfargomobile",
        "com.citi.citimobile",
        "com.konylabs.capitalone",
        "com.sbi.lotusintouch", // SBI YONO
        "com.sbi.SBIFreedomPlus",
        "com.csam.icici.bank.imobile",
        "com.snapwork.hdfc",
        "com.axis.mobile",
        "com.msf.kbank.mobile",
        "com.monzo.android",
        "com.starlingbank.android",
        "com.nubank.nuapp",
        "com.binance.dev",
        "com.coinbase.android"
    )

    private val bankingKeywords = listOf(
        "bank", "upi", "paisa", "paytm", "phonepe", "wallet",
        "finance", "fintech", "credit", "remit", "bhim", "yono",
        "hdfc", "icici", "axisbank", "kotak", "revolut", "paypal", "venmo"
    )

    fun isBankingOrPaymentApp(packageName: String, appLabel: String = ""): Boolean {
        val pkgLower = packageName.lowercase()
        if (pkgLower in knownBankingPackages) return true
        val labelLower = appLabel.lowercase()
        return bankingKeywords.any { token ->
            pkgLower.contains(token) || labelLower.contains(token)
        }
    }

    fun scanInstalledApps(context: Context): List<AppRuleEntity> {
        val pm = context.packageManager
        val selfPkg = context.packageName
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
                        isBankingOrPaymentApp(appInfo.packageName))
            }
            .map { appInfo ->
                val label = pm.getApplicationLabel(appInfo)?.toString()?.trim()
                    ?.takeIf { it.isNotEmpty() } ?: appInfo.packageName
                val banking = isBankingOrPaymentApp(appInfo.packageName, label)
                AppRuleEntity(
                    packageName = appInfo.packageName,
                    appName = label,
                    isBankingApp = banking,
                    firewallMode = if (banking) AppFirewallMode.BYPASS.name else AppFirewallMode.MONITOR.name
                )
            }
            .sortedWith(compareByDescending<AppRuleEntity> { it.isBankingApp }.thenBy { it.appName.lowercase() })
            .toList()
    }
}
