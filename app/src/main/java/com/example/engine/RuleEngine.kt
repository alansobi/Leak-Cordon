package com.example.engine

import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity

data class DomainVerdict(
    val domain: String,
    val blocked: Boolean,
    val blockReason: BlockReason,
    val matchedRule: String?
)

/**
 * 4-Layer 100% Local Ad & Tracker Matching Engine:
 * - Layer 1: Exact & Parent Subdomain HashSet lookup (<1ms)
 * - Layer 2: Regex & Keyword pattern match from ad_patterns.txt (strictly respecting essential_whitelist.txt first)
 * - Layer 3: CNAME Cloaking Unmasker on DNS response CNAME targets
 * - Layer 4: Direct IPv4/IPv6 CIDR & hardcoded ad-server IP blocker
 */
class RuleEngine(
    ruleBundle: LocalRuleBundle = LocalRuleBundle()
) {

    private val essentialWhitelist: HashSet<String> = HashSet(
        ruleBundle.essentialWhitelist.ifEmpty { FALLBACK_WHITELIST }
    )

    private val blockedHosts: HashSet<String> = HashSet(
        ruleBundle.blockedHosts.ifEmpty { FALLBACK_HOSTS }
    )

    private val phishingHosts: HashSet<String> = HashSet(
        ruleBundle.blockedHosts.filter { domain ->
            PHISHING_TOKENS.any { token -> domain.contains(token) }
        }.ifEmpty { FALLBACK_PHISHING }
    )

    private val dohLeakDomains: HashSet<String> = HashSet(
        ruleBundle.dohLeakDomains.ifEmpty { FALLBACK_DOH_DOMAINS }
    )

    private val cnameCloakRoots: HashSet<String> = HashSet(
        ruleBundle.cnameCloakRoots.ifEmpty { FALLBACK_CNAME_ROOTS }
    )

    private val regexAdPatterns: List<Regex> = ruleBundle.regexAdPatterns.ifEmpty { FALLBACK_REGEXES }
    private val cidrAdRanges: List<CidrRange> = ruleBundle.cidrAdRanges
    private val ipv6AdPrefixes: List<String> = FALLBACK_IPV6_AD_PREFIXES

    val totalRulesLoaded: Int
        get() = blockedHosts.size + regexAdPatterns.size + dohLeakDomains.size +
            cnameCloakRoots.size + cidrAdRanges.size

    fun evaluateDomain(
        rawDomain: String,
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true,
        paymentSafeMode: Boolean = false,
        screenOffLockdown: Boolean = false
    ): DomainVerdict {
        val normalized = rawDomain.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) {
            return DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = null)
        }

        // Layer 4 check if domain string is actually an IPv4 or IPv6 literal
        CidrRange.ipv4StringToInt(normalized)?.let { ipInt ->
            val cidrMatch = cidrAdRanges.firstOrNull { it.contains(ipInt) }
            if (cidrMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.IP_AD_RANGE,
                    matchedRule = cidrMatch.cidr
                )
            }
        }

        // Custom user overrides always win (supports exact domain, wildcard, or regex:pattern)
        val customMatch = findMatchingCustomRule(normalized, customRules)
        if (customMatch != null) {
            return if (customMatch.ruleType == "ALLOW") {
                DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = customMatch.domain)
            } else {
                DomainVerdict(normalized, blocked = true, blockReason = BlockReason.CUSTOM_RULE, matchedRule = customMatch.domain)
            }
        }

        // Essential OS / Play Integrity / FCM / OCSP / UPI Whitelist ALWAYS checked first
        val whitelistMatch = findSuffixMatch(normalized, essentialWhitelist)
        if (whitelistMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = false,
                blockReason = BlockReason.WHITELISTED,
                matchedRule = whitelistMatch
            )
        }

        // During 3-minute Payment Safe Mode: pause strict background/regex ad rules
        // while keeping phishing & malicious blocks strictly active.
        if (paymentSafeMode) {
            val phishMatch = findSuffixMatch(normalized, phishingHosts)
            return if (phishMatch != null) {
                DomainVerdict(normalized, blocked = true, blockReason = BlockReason.HOST_BLOCK, matchedRule = phishMatch)
            } else {
                DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = null)
            }
        }

        // DoH Leak prevention (blocks apps sneaking around local DNS sinkhole)
        val dohMatch = findSuffixMatch(normalized, dohLeakDomains)
        if (dohMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.DOH_LEAK,
                matchedRule = dohMatch
            )
        }

        // Layer 1: Exact & Parent Subdomain HashSet Lookup (<1ms)
        val hostMatch = findSuffixMatch(normalized, blockedHosts)
        if (hostMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.HOST_BLOCK,
                matchedRule = hostMatch
            )
        }

        // Layer 2: Regex & Keyword Pattern Match
        if (strictMode || screenOffLockdown) {
            val regexMatch = regexAdPatterns.firstOrNull { it.matches(normalized) }
            if (regexMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.REGEX_AD_PATTERN,
                    matchedRule = regexMatch.pattern
                )
            }

            if (screenOffLockdown && SCREEN_OFF_BACKGROUND_KEYWORDS.any { normalized.contains(it) }) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.REGEX_AD_PATTERN,
                    matchedRule = "screen_off_lockdown"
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

    /**
     * Layer 3: CNAME Cloaking Unmasker.
     * Inspects DNS response CNAME targets; if a first-party subdomain aliases to a known tracker,
     * ad network, or CNAME-cloaking delegation root, blocks and sinkholes immediately.
     */
    fun evaluateCnameTargets(
        queryDomain: String,
        cnameTargets: List<String>,
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true,
        paymentSafeMode: Boolean = false
    ): DomainVerdict {
        val cleanQuery = queryDomain.trim().trimEnd('.').lowercase()
        if (findSuffixMatch(cleanQuery, essentialWhitelist) != null) {
            return DomainVerdict(cleanQuery, blocked = false, blockReason = BlockReason.WHITELISTED, matchedRule = cleanQuery)
        }

        for (rawTarget in cnameTargets) {
            val target = rawTarget.trim().trimEnd('.').lowercase()
            if (target.isEmpty()) continue

            val cloakMatch = findSuffixMatch(target, cnameCloakRoots)
            if (cloakMatch != null) {
                return DomainVerdict(
                    domain = cleanQuery,
                    blocked = true,
                    blockReason = BlockReason.CNAME_CLOAK,
                    matchedRule = "$target ($cloakMatch)"
                )
            }

            if (!paymentSafeMode) {
                val hostMatch = findSuffixMatch(target, blockedHosts)
                if (hostMatch != null) {
                    return DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = "$target ($hostMatch)"
                    )
                }
                if (strictMode && regexAdPatterns.any { it.matches(target) }) {
                    return DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = target
                    )
                }
            }
        }

        return DomainVerdict(
            domain = cleanQuery,
            blocked = false,
            blockReason = BlockReason.ALLOWED,
            matchedRule = null
        )
    }

    /**
     * Layer 4: Direct IPv4/IPv6 Ad-Server Blocker.
     */
    fun evaluateDestinationIp(
        destIpBytes: ByteArray,
        destIpString: String,
        destPort: Int = 0,
        blockPublicDnsBypass: Boolean = true
    ): DomainVerdict? {
        // Block unauthorized DoT (port 853) or known public DNS bypass IPs when active
        if (blockPublicDnsBypass && (destPort == 853 || destIpString in PUBLIC_DNS_BYPASS_IPS)) {
            return DomainVerdict(
                domain = destIpString,
                blocked = true,
                blockReason = BlockReason.DOH_LEAK,
                matchedRule = if (destPort == 853) "port:853/DoT" else "direct_dns_bypass:$destIpString"
            )
        }

        if (destIpBytes.size == 4) {
            val ipInt = CidrRange.ipv4BytesToInt(destIpBytes) ?: return null
            val matched = cidrAdRanges.firstOrNull { it.contains(ipInt) } ?: return null
            return DomainVerdict(
                domain = destIpString,
                blocked = true,
                blockReason = BlockReason.IP_AD_RANGE,
                matchedRule = matched.cidr
            )
        }

        if (destIpBytes.size == 16) {
            val lower = destIpString.lowercase()
            val matchedPrefix = ipv6AdPrefixes.firstOrNull { lower.startsWith(it) } ?: return null
            return DomainVerdict(
                domain = destIpString,
                blocked = true,
                blockReason = BlockReason.IP_AD_RANGE,
                matchedRule = matchedPrefix
            )
        }

        return null
    }

    private fun findMatchingCustomRule(
        domain: String,
        rules: List<CustomDomainRuleEntity>
    ): CustomDomainRuleEntity? {
        val exact = rules.firstOrNull { it.domain.lowercase() == domain }
        if (exact != null) return exact
        return rules.firstOrNull { rule ->
            val raw = rule.domain.trim()
            when {
                raw.startsWith("regex:", ignoreCase = true) -> {
                    val pattern = raw.substringAfter(':').trim()
                    runCatching { Regex(pattern, RegexOption.IGNORE_CASE).containsMatchIn(domain) }
                        .getOrDefault(false)
                }
                raw.contains('*') -> {
                    val escapedParts = raw.lowercase().split('*').joinToString(".*") { Regex.escape(it) }
                    val regexStr = "^$escapedParts$"
                    runCatching { Regex(regexStr).matches(domain) }.getOrDefault(false)
                }
                else -> {
                    val ruleDomain = raw.lowercase().trimStart('.')
                    domain == ruleDomain || domain.endsWith(".$ruleDomain")
                }
            }
        }
    }

    private fun findSuffixMatch(domain: String, set: HashSet<String>): String? {
        if (set.isEmpty()) return null
        var current = domain
        while (current.isNotEmpty()) {
            if (current in set) return current
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            current = current.substring(dotIdx + 1)
        }
        return null
    }

    companion object {
        val PUBLIC_DNS_BYPASS_IPS = setOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220",
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2620:fe::fe", "2620:fe::9"
        )

        private val PHISHING_TOKENS = listOf("kyc", "phish", "verify-account", "reward-claim", "apk-mirror", "spin-winner")

        private val SCREEN_OFF_BACKGROUND_KEYWORDS = listOf(
            "telemetry", "analytics", "metrics", "beacon", "crashlytics", "log-", "mistat"
        )

        private val FALLBACK_WHITELIST = setOf(
            "connectivitycheck.gstatic.com", "mtalk.google.com", "play.googleapis.com",
            "playintegrity.googleapis.com", "fcm.googleapis.com", "time.android.com", "npci.org.in"
        )

        private val FALLBACK_PHISHING = setOf(
            "update-kyc-banking-india.com", "upi-reward-claim-portal.com", "verify-paytm-kyc-now.com"
        )

        private val FALLBACK_HOSTS = setOf(
            "google-analytics.com", "app-measurement.com", "doubleclick.net",
            "googleads.g.doubleclick.net", "pagead2.googlesyndication.com", "adservice.google.com",
            "unityads.unity3d.com", "api.applovin.com", "ads.vungle.com", "ads.inmobi.com",
            "pixel.facebook.com", "an.facebook.com", "cdn.taboola.com", "widgets.outbrain.com",
            "ads.pubmatic.com", "criteo.com", "app.adjust.com", "app.appsflyer.com", "api.fpjs.io"
        )

        private val FALLBACK_DOH_DOMAINS = setOf(
            "dns.google", "cloudflare-dns.com", "dns.quad9.net", "dns.adguard-dns.com", "dns.nextdns.io"
        )

        private val FALLBACK_CNAME_ROOTS = setOf(
            "eulerian.net", "at-o.net", "commander1.com", "omtrdc.net", "2o7.net", "demdex.net"
        )

        private val FALLBACK_REGEXES = listOf(
            Regex("^([a-z0-9-]+\\.)?ad(s|x|server|service|sys|tech|track|view|click)[0-9-]*\\..+", RegexOption.IGNORE_CASE),
            Regex(".*(doubleclick|googlesyndication|banner|telemetry).*", RegexOption.IGNORE_CASE)
        )

        private val FALLBACK_IPV6_AD_PREFIXES = listOf(
            "2606:2800:220:1:", // sinkhole test prefix
            "2001:db8:ad:"      // documentation/test ad IPv6 prefix
        )
    }
}
