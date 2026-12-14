package com.example.engine

import android.content.Context
import java.io.InputStream

data class CidrRange(
    val cidr: String,
    val networkAddress: Int,
    val netmask: Int
) {
    fun contains(ipInt: Int): Boolean = (ipInt and netmask) == networkAddress

    companion object {
        fun parse(cidr: String): CidrRange? {
            val parts = cidr.trim().split('/')
            if (parts.size != 2) return null
            val ipInt = ipv4StringToInt(parts[0]) ?: return null
            val prefixLen = parts[1].toIntOrNull()?.takeIf { it in 0..32 } ?: return null
            val mask = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
            return CidrRange(
                cidr = cidr.trim(),
                networkAddress = ipInt and mask,
                netmask = mask
            )
        }

        fun ipv4StringToInt(ip: String): Int? {
            val octets = ip.trim().split('.')
            if (octets.size != 4) return null
            var result = 0
            for (octet in octets) {
                val value = octet.toIntOrNull() ?: return null
                if (value !in 0..255) return null
                result = (result shl 8) or value
            }
            return result
        }

        fun ipv4BytesToInt(bytes: ByteArray): Int? {
            if (bytes.size != 4) return null
            return ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
        }
    }
}

data class Ipv6CidrRange(
    val cidr: String,
    private val prefixBytes: ByteArray,
    private val prefixBits: Int
) {
    fun contains(ipBytes: ByteArray): Boolean {
        if (ipBytes.size != 16 || prefixBytes.size != 16) return false
        val fullBytes = prefixBits / 8
        for (i in 0 until fullBytes) {
            if (ipBytes[i] != prefixBytes[i]) return false
        }
        val remBits = prefixBits % 8
        if (remBits > 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((ipBytes[fullBytes].toInt() and mask) != (prefixBytes[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    companion object {
        fun parse(cidr: String): Ipv6CidrRange? {
            val parts = cidr.trim().split('/')
            if (parts.size != 2 || !parts[0].contains(':')) return null
            val prefixBits = parts[1].toIntOrNull()?.takeIf { it in 0..128 } ?: return null
            val addrBytes = runCatching { java.net.InetAddress.getByName(parts[0]).address }.getOrNull() ?: return null
            if (addrBytes.size != 16) return null
            return Ipv6CidrRange(cidr = cidr.trim(), prefixBytes = addrBytes, prefixBits = prefixBits)
        }
    }
}

data class TrackerAttribution(
    val company: String,
    val category: String
)

data class LocalRuleBundle(
    val bankingPackages: Set<String> = emptySet(),
    val essentialWhitelist: Set<String> = emptySet(),
    val blockedHosts: Set<String> = emptySet(),
    val oemTelemetryHosts: Set<String> = emptySet(),
    val trackerCompanies: Map<String, TrackerAttribution> = emptyMap(),
    val regexAdPatterns: List<Regex> = emptyList(),
    val dohLeakDomains: Set<String> = emptySet(),
    val cnameCloakRoots: Set<String> = emptySet(),
    val cidrAdRanges: List<CidrRange> = emptyList(),
    val cidrV6AdRanges: List<Ipv6CidrRange> = emptyList(),
    val phishingDomains: Set<String> = emptySet()
) {
    val totalRuleCount: Int
        get() = blockedHosts.size + oemTelemetryHosts.size + regexAdPatterns.size +
            dohLeakDomains.size + cnameCloakRoots.size + cidrAdRanges.size + cidrV6AdRanges.size + phishingDomains.size

    fun lookupAttribution(rawDomain: String): TrackerAttribution? {
        if (trackerCompanies.isEmpty()) return null
        var current = rawDomain.trim().trimEnd('.').lowercase()
        while (current.isNotEmpty()) {
            trackerCompanies[current]?.let { return it }
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            current = current.substring(dotIdx + 1)
        }
        return null
    }
}

object AssetRuleLoader {

    @Volatile
    private var cachedBundle: LocalRuleBundle? = null

    fun loadFromAssets(context: Context): LocalRuleBundle {
        cachedBundle?.let { return it }
        return synchronized(this) {
            cachedBundle ?: run {
                val assets = context.assets
                val banking = runCatching {
                    assets.open("banking_allowlist.json").use(::parseBankingAllowlistJson)
                }.getOrDefault(emptySet())

                val whitelist = runCatching {
                    assets.open("essential_whitelist.txt").use(::parseDomainLines)
                }.getOrDefault(emptySet())

                val hosts = runCatching {
                    assets.open("blocklist_hosts.txt").use(::parseHostsFile)
                }.getOrDefault(emptySet())

                val oemHosts = runCatching {
                    assets.open("oem_telemetry_hosts.txt").use(::parseHostsFile)
                }.getOrDefault(emptySet())

                val companies = runCatching {
                    assets.open("tracker_companies.json").use(::parseTrackerCompaniesJson)
                }.getOrDefault(emptyMap())

                val patterns = runCatching {
                    assets.open("ad_patterns.txt").use(::parseAdPatternsFile)
                }.getOrDefault(ParsedAdPatterns())

                LocalRuleBundle(
                    bankingPackages = banking,
                    essentialWhitelist = whitelist,
                    blockedHosts = hosts,
                    oemTelemetryHosts = oemHosts,
                    trackerCompanies = companies,
                    regexAdPatterns = patterns.regexPatterns,
                    dohLeakDomains = patterns.dohDomains,
                    cnameCloakRoots = patterns.cnameRoots,
                    cidrAdRanges = patterns.cidrRanges,
                    cidrV6AdRanges = patterns.cidrV6Ranges,
                    phishingDomains = patterns.phishingDomains
                ).also { cachedBundle = it }
            }
        }
    }

    private val jsonPackageRegex = Regex(""""package"\s*:\s*"([^"]+)"""")
    private val trackerCompanyEntryRegex = Regex(
        """"([^"]+)"\s*:\s*\{\s*"company"\s*:\s*"([^"]+)"\s*,\s*"category"\s*:\s*"([^"]+)"\s*\}"""
    )

    fun parseBankingAllowlistJson(input: InputStream): Set<String> {
        val jsonText = input.bufferedReader().use { it.readText() }
        return jsonPackageRegex.findAll(jsonText)
            .mapNotNull { match ->
                match.groupValues.getOrNull(1)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            }
            .toSet()
    }

    fun parseTrackerCompaniesJson(input: InputStream): Map<String, TrackerAttribution> {
        val jsonText = input.bufferedReader().use { it.readText() }
        val result = HashMap<String, TrackerAttribution>()
        trackerCompanyEntryRegex.findAll(jsonText).forEach { match ->
            val domain = match.groupValues.getOrNull(1)?.trim()?.trimEnd('.')?.lowercase().orEmpty()
            val company = match.groupValues.getOrNull(2)?.trim().orEmpty()
            val category = match.groupValues.getOrNull(3)?.trim().orEmpty()
            if (domain.isNotEmpty() && company.isNotEmpty() && category.isNotEmpty()) {
                result[domain] = TrackerAttribution(company = company, category = category)
            }
        }
        return result
    }

    fun parseDomainLines(input: InputStream): Set<String> {
        val out = mutableSetOf<String>()
        input.bufferedReader().useLines { lines ->
            lines.forEach { raw ->
                val clean = raw.substringBefore('#').trim().trimEnd('.').lowercase()
                if (clean.isNotEmpty()) out.add(clean)
            }
        }
        return out
    }

    fun parseHostsFile(input: InputStream): Set<String> {
        val out = mutableSetOf<String>()
        input.bufferedReader().useLines { lines ->
            lines.forEach { raw ->
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) return@forEach
                val tokens = line.split(Regex("\\s+"))
                val domain = when {
                    tokens.size >= 2 && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1") -> tokens[1]
                    tokens.size == 1 -> tokens[0]
                    else -> ""
                }.trim().trimEnd('.').lowercase()
                if (domain.isNotEmpty() && domain != "localhost") {
                    out.add(domain)
                }
            }
        }
        return out
    }

    data class ParsedAdPatterns(
        val regexPatterns: List<Regex> = emptyList(),
        val dohDomains: Set<String> = emptySet(),
        val cnameRoots: Set<String> = emptySet(),
        val cidrRanges: List<CidrRange> = emptyList(),
        val cidrV6Ranges: List<Ipv6CidrRange> = emptyList(),
        val phishingDomains: Set<String> = emptySet()
    )

    fun parseAdPatternsFile(input: InputStream): ParsedAdPatterns {
        val regexes = mutableListOf<Regex>()
        val doh = mutableSetOf<String>()
        val cname = mutableSetOf<String>()
        val cidrs = mutableListOf<CidrRange>()
        val cidrV6s = mutableListOf<Ipv6CidrRange>()
        val phishing = mutableSetOf<String>()
        var section = ""

        input.bufferedReader().useLines { lines ->
            lines.forEach { raw ->
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) return@forEach
                if (line.startsWith('[') && line.endsWith(']')) {
                    section = line.uppercase()
                    return@forEach
                }
                when (section) {
                    "[REGEX_AD_PATTERNS]" -> {
                        runCatching { Regex(line, RegexOption.IGNORE_CASE) }.getOrNull()?.let(regexes::add)
                    }
                    "[DOH_LEAK_DOMAINS]" -> doh.add(line.trimEnd('.').lowercase())
                    "[CNAME_CLOAK_ROOTS]" -> cname.add(line.trimEnd('.').lowercase())
                    "[CIDR_AD_RANGES]" -> {
                        CidrRange.parse(line)?.let(cidrs::add)
                            ?: Ipv6CidrRange.parse(line)?.let(cidrV6s::add)
                    }
                    "[PHISHING_DOMAINS]" -> phishing.add(line.trimEnd('.').lowercase())
                }
            }
        }

        return ParsedAdPatterns(
            regexPatterns = regexes,
            dohDomains = doh,
            cnameRoots = cname,
            cidrRanges = cidrs,
            cidrV6Ranges = cidrV6s,
            phishingDomains = phishing
        )
    }
}
