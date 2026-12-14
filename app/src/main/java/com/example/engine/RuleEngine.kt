package com.example.engine

import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity

data class DomainVerdict(
    val domain: String,
    val blocked: Boolean,
    val blockReason: BlockReason,
    val matchedRule: String?,
    val companyName: String? = null,
    val trackerCategory: String? = null
)

/**
 * 4-Layer 100% Local Ad, Telemetry & Tracker Matching Engine:
 * - Layer 1: Exact & Parent Subdomain HashSet lookup (<1ms) + OEM Telemetry Set
 * - Layer 2: Regex & Keyword pattern match from ad_patterns.txt (strictly respecting essential_whitelist.txt first)
 * - Layer 3: CNAME Cloaking Unmasker on DNS response CNAME targets
 * - Layer 4: Direct IPv4/IPv6 CIDR & hardcoded ad-server IP blocker
 * - Attribution: Instant HashMap lookup returning Company Name & Tracker Category
 */
class RuleEngine(
    ruleBundle: LocalRuleBundle = LocalRuleBundle(),
    oemTelemetryEnabledInitial: Boolean = true,
    @Volatile var mappedDomainStore: MappedDomainStore? = null
) {

    @Volatile
    var oemTelemetryEnabled: Boolean = oemTelemetryEnabledInitial

    private val essentialWhitelist: HashSet<String> = HashSet(
        ruleBundle.essentialWhitelist.ifEmpty { FALLBACK_WHITELIST }
    )

    private val blockedHosts: HashSet<String> = HashSet(
        ruleBundle.blockedHosts.ifEmpty { FALLBACK_HOSTS }
    )

    private val oemTelemetryHosts: HashSet<String> = HashSet(
        ruleBundle.oemTelemetryHosts.ifEmpty { FALLBACK_OEM_HOSTS }
    )

    private val trackerCompanies: HashMap<String, TrackerAttribution> = HashMap(
        ruleBundle.trackerCompanies.ifEmpty { FALLBACK_TRACKER_COMPANIES }
    )

    private val phishingHosts: HashSet<String> = HashSet<String>().apply {
        addAll(ruleBundle.phishingDomains)
        ruleBundle.blockedHosts.filterTo(this) { domain ->
            PHISHING_TOKENS.any { token -> domain.contains(token) }
        }
        if (isEmpty()) {
            addAll(FALLBACK_PHISHING)
        }
    }

    private val dohLeakDomains: HashSet<String> = HashSet(
        ruleBundle.dohLeakDomains.ifEmpty { FALLBACK_DOH_DOMAINS }
    )

    private val cnameCloakRoots: HashSet<String> = HashSet(
        ruleBundle.cnameCloakRoots.ifEmpty { FALLBACK_CNAME_ROOTS }
    )

    private val regexAdPatterns: List<Regex> = ruleBundle.regexAdPatterns.ifEmpty { FALLBACK_REGEXES }
    private val cidrAdRanges: List<CidrRange> = ruleBundle.cidrAdRanges
    private val cidrV6AdRanges: List<Ipv6CidrRange> = ruleBundle.cidrV6AdRanges + DEFAULT_IPV6_AD_CIDRS

    val totalRulesLoaded: Int
        get() = blockedHosts.size + oemTelemetryHosts.size + phishingHosts.size +
            regexAdPatterns.size + dohLeakDomains.size + cnameCloakRoots.size +
            cidrAdRanges.size + cidrV6AdRanges.size + (mappedDomainStore?.domainCount ?: 0)

    fun lookupCompanyInfo(domain: String): TrackerAttribution? {
        if (trackerCompanies.isEmpty()) return null
        var current = domain.trim().trimEnd('.').lowercase()
        while (current.isNotEmpty()) {
            trackerCompanies[current]?.let { return it }
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            current = current.substring(dotIdx + 1)
        }
        return null
    }

    fun evaluateDomain(
        rawDomain: String,
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true,
        paymentSafeMode: Boolean = false,
        screenOffLockdown: Boolean = false,
        oemTelemetryOverride: Boolean? = null
    ): DomainVerdict {
        val normalized = rawDomain.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) {
            return DomainVerdict(normalized, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = null)
        }

        val companyInfo = lookupCompanyInfo(normalized)

        // Layer 4 check if domain string is actually an IPv4 or IPv6 literal
        CidrRange.ipv4StringToInt(normalized)?.let { ipInt ->
            val cidrMatch = cidrAdRanges.firstOrNull { it.contains(ipInt) }
            if (cidrMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.IP_AD_RANGE,
                    matchedRule = cidrMatch.cidr,
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category ?: "Ad Infrastructure"
                )
            }
        }
        if (normalized.contains(':')) {
            val v6Bytes = runCatching { java.net.InetAddress.getByName(normalized).address }.getOrNull()
            if (v6Bytes != null && v6Bytes.size == 16) {
                val cidrV6Match = cidrV6AdRanges.firstOrNull { it.contains(v6Bytes) }
                if (cidrV6Match != null) {
                    return DomainVerdict(
                        domain = normalized,
                        blocked = true,
                        blockReason = BlockReason.IP_AD_RANGE,
                        matchedRule = cidrV6Match.cidr,
                        companyName = companyInfo?.company,
                        trackerCategory = companyInfo?.category ?: "Ad Server IPv6 Range"
                    )
                }
            }
        }

        // Custom user overrides always win (supports exact domain, wildcard, or regex:pattern)
        val customMatch = findMatchingCustomRule(normalized, customRules)
        if (customMatch != null) {
            return if (customMatch.ruleType == "ALLOW") {
                DomainVerdict(
                    domain = normalized,
                    blocked = false,
                    blockReason = BlockReason.ALLOWED,
                    matchedRule = customMatch.domain,
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category
                )
            } else {
                DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.CUSTOM_RULE,
                    matchedRule = customMatch.domain,
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category ?: "Custom Rule"
                )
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

        // During 3-minute Payment Safe Mode: pause strict background/regex/OEM rules
        // while keeping phishing & malicious blocks strictly active.
        if (paymentSafeMode) {
            val phishMatch = findSuffixMatch(normalized, phishingHosts)
                ?: PHISHING_REGEX_PATTERNS.firstOrNull { it.matches(normalized) }?.pattern
            return if (phishMatch != null) {
                DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.PHISHING_BLOCK,
                    matchedRule = phishMatch,
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category ?: "Phishing & Abuse"
                )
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
                matchedRule = dohMatch,
                companyName = companyInfo?.company,
                trackerCategory = companyInfo?.category ?: "Encrypted DNS Bypass"
            )
        }

        // Phishing & high-abuse cloud hosting blocks
        val phishMatch = findSuffixMatch(normalized, phishingHosts)
            ?: PHISHING_REGEX_PATTERNS.firstOrNull { it.matches(normalized) }?.pattern
        if (phishMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.PHISHING_BLOCK,
                matchedRule = phishMatch,
                companyName = companyInfo?.company,
                trackerCategory = companyInfo?.category ?: "Phishing & Abuse"
            )
        }

        // Dynamic OEM Telemetry toggle (no VPN restart required)
        val blockOem = oemTelemetryOverride ?: oemTelemetryEnabled
        if (blockOem) {
            val oemMatch = findSuffixMatch(normalized, oemTelemetryHosts)
            if (oemMatch != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.OEM_TELEMETRY,
                    matchedRule = oemMatch,
                    companyName = companyInfo?.company ?: "Device OEM",
                    trackerCategory = companyInfo?.category ?: "OEM Telemetry"
                )
            }
        }

        // Layer 1: Exact & Parent Subdomain HashSet Lookup (<1ms)
        val hostMatch = findSuffixMatch(normalized, blockedHosts)
        if (hostMatch != null) {
            val reason = when {
                companyInfo?.category == "OEM Telemetry" -> BlockReason.OEM_TELEMETRY
                companyInfo?.category in TRACKER_CATEGORIES -> BlockReason.TRACKER_BLOCK
                else -> BlockReason.HOST_BLOCK
            }
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = reason,
                matchedRule = hostMatch,
                companyName = companyInfo?.company,
                trackerCategory = companyInfo?.category
            )
        }

        // Layer 1B: Memory-mapped remote filter list lookup (zero-allocation UTF-8 binary search)
        val remoteMatch = mappedDomainStore?.findMatchingDomain(normalized)
        if (remoteMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                blockReason = BlockReason.HOST_BLOCK,
                matchedRule = "filter:$remoteMatch",
                companyName = companyInfo?.company,
                trackerCategory = companyInfo?.category ?: "Remote Filter List"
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
                    matchedRule = regexMatch.pattern,
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category ?: "Ad / Tracker Pattern"
                )
            }

            if (screenOffLockdown && SCREEN_OFF_BACKGROUND_KEYWORDS.any { normalized.contains(it) }) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    blockReason = BlockReason.REGEX_AD_PATTERN,
                    matchedRule = "screen_off_lockdown",
                    companyName = companyInfo?.company,
                    trackerCategory = companyInfo?.category ?: "Background Telemetry"
                )
            }
        }

        return DomainVerdict(
            domain = normalized,
            blocked = false,
            blockReason = BlockReason.ALLOWED,
            matchedRule = null,
            companyName = companyInfo?.company,
            trackerCategory = companyInfo?.category
        )
    }

    /**
     * Layer 3: CNAME Cloaking Unmasker.
     * Follows every canonical target in the CNAME chain and checks built-in blocklists,
     * remote MappedDomainStore subscriptions, OEM telemetry, phishing, DoH bypass, and regexes.
     */
    fun evaluateCnameTargets(
        queryDomain: String,
        cnameTargets: List<String>,
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true,
        paymentSafeMode: Boolean = false,
        oemTelemetryOverride: Boolean? = null
    ): DomainVerdict {
        val cleanQuery = queryDomain.trim().trimEnd('.').lowercase()

        // Honor custom rules for the queried domain first
        val queryCustom = findMatchingCustomRule(cleanQuery, customRules)
        if (queryCustom != null) {
            return if (queryCustom.ruleType == "ALLOW") {
                DomainVerdict(cleanQuery, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = queryCustom.domain)
            } else {
                DomainVerdict(cleanQuery, blocked = true, blockReason = BlockReason.CUSTOM_RULE, matchedRule = queryCustom.domain)
            }
        }

        if (findSuffixMatch(cleanQuery, essentialWhitelist) != null) {
            return DomainVerdict(cleanQuery, blocked = false, blockReason = BlockReason.WHITELISTED, matchedRule = cleanQuery)
        }

        val blockOem = oemTelemetryOverride ?: oemTelemetryEnabled

        for (rawTarget in cnameTargets) {
            val target = rawTarget.trim().trimEnd('.').lowercase()
            if (target.isEmpty()) continue

            val targetCustom = findMatchingCustomRule(target, customRules)
            if (targetCustom != null) {
                return if (targetCustom.ruleType == "ALLOW") {
                    DomainVerdict(cleanQuery, blocked = false, blockReason = BlockReason.ALLOWED, matchedRule = targetCustom.domain)
                } else {
                    DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = "$target (${targetCustom.domain})",
                        trackerCategory = "CNAME Cloak → $target"
                    )
                }
            }

            val targetCompany = lookupCompanyInfo(target) ?: lookupCompanyInfo(cleanQuery)

            val phishMatch = findSuffixMatch(target, phishingHosts)
                ?: PHISHING_REGEX_PATTERNS.firstOrNull { it.matches(target) }?.pattern
            if (phishMatch != null) {
                return DomainVerdict(
                    domain = cleanQuery,
                    blocked = true,
                    blockReason = BlockReason.CNAME_CLOAK,
                    matchedRule = "$target ($phishMatch)",
                    companyName = targetCompany?.company,
                    trackerCategory = targetCompany?.category ?: "CNAME Phishing → $target"
                )
            }

            val cloakMatch = findSuffixMatch(target, cnameCloakRoots)
            if (cloakMatch != null) {
                return DomainVerdict(
                    domain = cleanQuery,
                    blocked = true,
                    blockReason = BlockReason.CNAME_CLOAK,
                    matchedRule = "$target ($cloakMatch)",
                    companyName = targetCompany?.company,
                    trackerCategory = targetCompany?.category ?: "CNAME Cloak → $target"
                )
            }

            if (!paymentSafeMode) {
                val dohMatch = findSuffixMatch(target, dohLeakDomains)
                if (dohMatch != null) {
                    return DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = "$target ($dohMatch)",
                        companyName = targetCompany?.company,
                        trackerCategory = targetCompany?.category ?: "CNAME DoH Bypass → $target"
                    )
                }
                if (blockOem) {
                    val oemMatch = findSuffixMatch(target, oemTelemetryHosts)
                    if (oemMatch != null) {
                        return DomainVerdict(
                            domain = cleanQuery,
                            blocked = true,
                            blockReason = BlockReason.CNAME_CLOAK,
                            matchedRule = "$target ($oemMatch)",
                            companyName = targetCompany?.company ?: "Device OEM",
                            trackerCategory = targetCompany?.category ?: "CNAME OEM Telemetry → $target"
                        )
                    }
                }
                val hostMatch = findSuffixMatch(target, blockedHosts)
                if (hostMatch != null) {
                    return DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = "$target ($hostMatch)",
                        companyName = targetCompany?.company,
                        trackerCategory = targetCompany?.category ?: "CNAME Tracker → $target"
                    )
                }
                val remoteMatch = mappedDomainStore?.findMatchingDomain(target)
                if (remoteMatch != null) {
                    return DomainVerdict(
                        domain = cleanQuery,
                        blocked = true,
                        blockReason = BlockReason.CNAME_CLOAK,
                        matchedRule = "$target (filter:$remoteMatch)",
                        companyName = targetCompany?.company,
                        trackerCategory = targetCompany?.category ?: "CNAME Remote Filter → $target"
                    )
                }
                if (strictMode) {
                    val regexMatch = regexAdPatterns.firstOrNull { it.matches(target) }
                    if (regexMatch != null) {
                        return DomainVerdict(
                            domain = cleanQuery,
                            blocked = true,
                            blockReason = BlockReason.CNAME_CLOAK,
                            matchedRule = "$target (${regexMatch.pattern})",
                            companyName = targetCompany?.company,
                            trackerCategory = targetCompany?.category ?: "CNAME Regex → $target"
                        )
                    }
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
     * Layer 4: Direct IPv4/IPv6 Ad-Server & Encrypted-DNS Bypass Blocker.
     * Evaluates both raw IPv4 (4 bytes) and canonical IPv6 (16 bytes) identically.
     * When [allowedDotServerIpBytes] is supplied (from Android System Private DNS),
     * TCP/853 specifically to those resolved Private DNS IPs is permitted so Android's
     * Private DNS connectivity verification stays healthy without opening third-party DoT/DoH.
     */
    fun evaluateDestinationIp(
        destIpBytes: ByteArray,
        destIpString: String,
        destPort: Int = 0,
        blockPublicDnsBypass: Boolean = true,
        allowedDotServerIpBytes: List<ByteArray> = emptyList()
    ): DomainVerdict? {
        if (destPort == 853 && allowedDotServerIpBytes.any { it.contentEquals(destIpBytes) }) {
            return null
        }

        if (blockPublicDnsBypass && (destPort == 853 || isPublicDnsBypassIpBytes(destIpBytes) || destIpString in PUBLIC_DNS_BYPASS_IPS)) {
            return DomainVerdict(
                domain = destIpString,
                blocked = true,
                blockReason = BlockReason.DOH_LEAK,
                matchedRule = if (destPort == 853) "port:853/DoT" else "direct_dns_bypass:$destIpString",
                trackerCategory = "Encrypted DNS Bypass"
            )
        }

        if (destIpBytes.size == 4) {
            val ipInt = CidrRange.ipv4BytesToInt(destIpBytes) ?: return null
            val matched = cidrAdRanges.firstOrNull { it.contains(ipInt) } ?: return null
            return DomainVerdict(
                domain = destIpString,
                blocked = true,
                blockReason = BlockReason.IP_AD_RANGE,
                matchedRule = matched.cidr,
                trackerCategory = "Ad Server IP Range"
            )
        }

        if (destIpBytes.size == 16) {
            val matchedCidrV6 = cidrV6AdRanges.firstOrNull { it.contains(destIpBytes) }
            if (matchedCidrV6 != null) {
                return DomainVerdict(
                    domain = destIpString,
                    blocked = true,
                    blockReason = BlockReason.IP_AD_RANGE,
                    matchedRule = matchedCidrV6.cidr,
                    trackerCategory = "Ad Server IPv6 Range"
                )
            }
        }

        return null
    }

    private fun isPublicDnsBypassIpBytes(ipBytes: ByteArray): Boolean {
        return PUBLIC_DNS_BYPASS_BYTE_KEYS.any { it.contentEquals(ipBytes) }
    }

    private fun normalizeRuleInput(rawInput: String): String {
        val trimmed = rawInput.trim()
        if (trimmed.startsWith("regex:", ignoreCase = true)) {
            return "regex:" + trimmed.substringAfter(':').trim()
        }
        val stripped = trimmed
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .trimEnd('.')
            .lowercase()
        return if (stripped.startsWith("*.") && stripped.length > 2) {
            "*.${stripped.removePrefix("*.").trimStart('.')}"
        } else {
            stripped.trimStart('.')
        }
    }

    private fun findMatchingCustomRule(
        domain: String,
        rules: List<CustomDomainRuleEntity>
    ): CustomDomainRuleEntity? {
        if (rules.isEmpty()) return null

        val matched = rules.filter { rule ->
            val normalizedRule = normalizeRuleInput(rule.domain)
            if (normalizedRule.isEmpty()) return@filter false
            when {
                normalizedRule.startsWith("regex:", ignoreCase = true) -> {
                    val pattern = normalizedRule.substringAfter(':').trim()
                    pattern.isNotEmpty() &&
                        runCatching { Regex(pattern, RegexOption.IGNORE_CASE).containsMatchIn(domain) }
                            .getOrDefault(false)
                }
                normalizedRule.startsWith("*.") -> {
                    val root = normalizedRule.removePrefix("*.")
                    root.isNotEmpty() && (domain == root || domain.endsWith(".$root"))
                }
                normalizedRule.contains('*') -> {
                    val escapedParts = normalizedRule.split('*').joinToString(".*") { Regex.escape(it) }
                    val regexStr = "^$escapedParts$"
                    runCatching { Regex(regexStr).matches(domain) }.getOrDefault(false)
                }
                else -> {
                    domain == normalizedRule || domain.endsWith(".$normalizedRule")
                }
            }
        }
        return matched.firstOrNull { it.ruleType == "ALLOW" } ?: matched.firstOrNull()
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

        private val PUBLIC_DNS_BYPASS_BYTE_KEYS: List<ByteArray> = PUBLIC_DNS_BYPASS_IPS.mapNotNull { ip ->
            runCatching { java.net.InetAddress.getByName(ip).address }.getOrNull()
        }

        private val DEFAULT_IPV6_AD_CIDRS: List<Ipv6CidrRange> = listOfNotNull(
            Ipv6CidrRange.parse("2606:2800:220:1::/64"),
            Ipv6CidrRange.parse("2001:db8:ad::/48")
        )

        private val PHISHING_TOKENS = listOf("kyc", "phish", "verify-account", "reward-claim", "apk-mirror", "spin-winner")

        private val PHISHING_REGEX_PATTERNS = listOf(
            Regex("^(secure|verify|update|login|kyc|claim)-(banking|upi|paytm|sbi|hdfc|icici|wallet|account)[a-z0-9-]*\\..+", RegexOption.IGNORE_CASE)
        )

        private val TRACKER_CATEGORIES = setOf(
            "Analytics",
            "Telemetry",
            "Crash Telemetry",
            "Fingerprinting",
            "Attribution",
            "Session Replay",
            "Tracking Pixel"
        )

        private val SCREEN_OFF_BACKGROUND_KEYWORDS = listOf(
            "telemetry", "analytics", "metrics", "beacon", "crashlytics", "log-", "mistat"
        )

        private val FALLBACK_WHITELIST = setOf(
            "connectivitycheck.gstatic.com", "mtalk.google.com", "play.googleapis.com",
            "playintegrity.googleapis.com", "fcm.googleapis.com", "time.android.com", "npci.org.in"
        )

        private val FALLBACK_PHISHING = setOf(
            "appspot.com", "update-kyc-banking-india.com", "upi-reward-claim-portal.com", "verify-paytm-kyc-now.com"
        )

        private val FALLBACK_HOSTS = setOf(
            "google-analytics.com", "app-measurement.com", "doubleclick.net",
            "googleads.g.doubleclick.net", "pagead2.googlesyndication.com", "adservice.google.com",
            "unityads.unity3d.com", "api.applovin.com", "ads.vungle.com", "ads.inmobi.com",
            "pixel.facebook.com", "an.facebook.com", "cdn.taboola.com", "widgets.outbrain.com",
            "ads.pubmatic.com", "criteo.com", "app.adjust.com", "app.appsflyer.com", "api.fpjs.io"
        )

        private val FALLBACK_OEM_HOSTS = setOf(
            "tracking.miui.com", "data.mistat.xiaomi.com", "samsungads.com",
            "smetrics.samsung.com", "adx.ads.oppomobile.com", "open.oneplus.net", "iot-eu-logser.realme.com"
        )

        private val FALLBACK_TRACKER_COMPANIES = mapOf(
            "app-measurement.com" to TrackerAttribution("Google Analytics", "Analytics"),
            "doubleclick.net" to TrackerAttribution("Google DoubleClick", "Ad Network"),
            "graph.facebook.com" to TrackerAttribution("Meta", "Fingerprinting"),
            "ads.applovin.com" to TrackerAttribution("AppLovin", "Ad Network"),
            "log.byteoversea.com" to TrackerAttribution("ByteDance", "Telemetry"),
            "tracking.miui.com" to TrackerAttribution("Xiaomi MIUI", "OEM Telemetry"),
            "samsungads.com" to TrackerAttribution("Samsung", "OEM Telemetry")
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
    }
}
