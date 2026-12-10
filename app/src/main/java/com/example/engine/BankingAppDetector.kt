package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import com.example.data.AppRuleEntity

object BankingAppDetector {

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

    fun isBankingOrPaymentApp(
        packageName: String,
        appLabel: String = "",
        assetAllowlist: Set<String> = fallbackBankingPackages
    ): Boolean {
        val pkgLower = packageName.lowercase()
        if (pkgLower in assetAllowlist || pkgLower in fallbackBankingPackages) return true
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
                        isBankingOrPaymentApp(appInfo.packageName, assetAllowlist = allowlist))
            }
            .map { appInfo ->
                val label = pm.getApplicationLabel(appInfo)?.toString()?.trim()
                    ?.takeIf { it.isNotEmpty() } ?: appInfo.packageName
                val banking = isBankingOrPaymentApp(appInfo.packageName, label, allowlist)
                AppRuleEntity(
                    packageName = appInfo.packageName,
                    appName = label,
                    isBypassedForBanking = banking,
                    isInternetBlocked = false,
                    isAdBlockEnabled = !banking
                )
            }
            .sortedWith(
                compareByDescending<AppRuleEntity> { it.isBypassedForBanking }
                    .thenBy { it.appName.lowercase() }
            )
            .toList()
    }
}
