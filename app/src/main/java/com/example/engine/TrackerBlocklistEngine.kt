package com.example.engine

import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity

data class DomainVerdict(
    val domain: String,
    val blocked: Boolean,
    val blockReason: BlockReason,
    val matchedRule: String?
)

object TrackerBlocklistEngine {

    private val fallbackBlockedHosts = setOf(
        "google-analytics.com",
        "app-measurement.com",
        "doubleclick.net",
        "googleads.g.doubleclick.net",
        "pagead2.googlesyndication.com",
        "adservice.google.com",
        "unityads.unity3d.com",
        "api.applovin.com",
        "ads.vungle.com",
        "ads.inmobi.com",
        "pixel.facebook.com",
        "an.facebook.com",
        "cdn.taboola.com",
        "widgets.outbrain.com",
        "ads.pubmatic.com",
        "criteo.com",
        "app.adjust.com",
        "app.appsflyer.com",
        "api.fpjs.io"
    )

    private val fallbackEssentialWhitelist = setOf(
        "connectivitycheck.gstatic.com",
        "mtalk.google.com",
        "play.googleapis.com",
        "playintegrity.googleapis.com",
        "fcm.googleapis.com",
        "time.android.com",
        "npci.org.in"
    )

    private val fallbackDohDomains = setOf(
        "dns.google",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "dns.adguard-dns.com",
        "dns.nextdns.io"
    )

    fun evaluateDomain(
        rawDomain: String,
        ruleBundle: LocalRuleBundle = LocalRuleBundle(),
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true
    ): DomainVerdict {
        val normalized = rawDomain.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) {
            return DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = null)
        }

        // 0. If the input itself is a raw IPv4 literal, test CIDR ad-server ranges immediately
        CidrRange.ipv4StringToInt(normalized)?.let { ipInt ->
            val cidrMatch = ruleBundle.cidrAdRanges.firstOrNull { it.contains(ipInt) }
            if (cidrMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.IP_AD_RANGE,
                    matchedRule = cidrMatch.cidr
                )
            }
        }

        // 1. User custom rules always take highest precedence
        val customMatch = findMatchingCustomRule(normalized, customRules)
        if (customMatch != null) {
            return if (customMatch.ruleType == "ALLOW") {
                DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = customMatch.domain)
            } else {
                DomainVerdict(normalized, blocked = true, blockReason = BlockReason.CUSTOM_RULE, matchedRule = customMatch.domain)
            }
        }

        // 2. Essential OS / Play Integrity / FCM / Banking Whitelist
        val whitelist = ruleBundle.essentialWhitelist.ifEmpty { fallbackEssentialWhitelist }
        val whitelistedMatch = findSuffixMatch(normalized, whitelist)
        if (whitelistedMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = false,
                blockReason = BlockReason.WHITELISTED,
                matchedRule = whitelistedMatch
            )
        }

        // 3. DoH Leak Detection (apps attempting to bypass local VPN DNS sinkhole)
        val dohSet = ruleBundle.dohLeakDomains.ifEmpty { fallbackDohDomains }
        val dohMatch = findSuffixMatch(normalized, dohSet)
        if (dohMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.DOH_LEAK,
                matchedRule = dohMatch
            )
        }

        // 4. Hosts Blocklist (Ad SDKs, exchanges, OEM telemetry, phishing)
        val hostSet = ruleBundle.blockedHosts.ifEmpty { fallbackBlockedHosts }
        val hostMatch = findSuffixMatch(normalized, hostSet)
        if (hostMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.HOST_BLOCK,
                matchedRule = hostMatch
            )
        }

        // 5. CNAME Cloaking Root Detection
        val cnameMatch = findSuffixMatch(normalized, ruleBundle.cnameCloakRoots)
        if (cnameMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.CNAME_CLOAK,
                matchedRule = cnameMatch
            )
        }

        // 6. Wildcard / Regex Ad Patterns
        if (strictMode) {
            val regexMatch = ruleBundle.regexAdPatterns.firstOrNull { it.matches(normalized) }
            if (regexMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.REGEX_AD_PATTERN,
                    matchedRule = regexMatch.pattern
                )
            }
        }

        return DomainVerdict(
            domain = normalized,
            blocked = false,
            blockReason = BlockReason.ALLOWED,
            matchedRule = null
        )
    }

    fun evaluateRawIpPacket(
        destIpBytes: ByteArray,
        destIpString: String,
        ruleBundle: LocalRuleBundle
    ): DomainVerdict? {
        val ipInt = CidrRange.ipv4BytesToInt(destIpBytes) ?: return null
        val matched = ruleBundle.cidrAdRanges.firstOrNull { it.contains(ipInt) } ?: return null
        return DomainVerdict(
            domain = destIpString,
            blocked = true,
            blockReason = BlockReason.IP_AD_RANGE,
            matchedRule = matched.cidr
        )
    }

    private fun findMatchingCustomRule(
        domain: String,
        rules: List<CustomDomainRuleEntity>
    ): CustomDomainRuleEntity? {
        val exact = rules.firstOrNull { it.domain.lowercase() == domain }
        if (exact != null) return exact
        return rules.firstOrNull { rule ->
            val ruleDomain = rule.domain.lowercase().trimStart('*', '.')
            domain == ruleDomain || domain.endsWith(".$ruleDomain")
        }
    }

    private fun findSuffixMatch(domain: String, domainSet: Set<String>): String? {
        if (domainSet.isEmpty()) return null
        var current = domain
        while (current.isNotEmpty()) {
            if (current in domainSet) return current
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            current = current.substring(dotIdx + 1)
        }
        return null
    }
}
