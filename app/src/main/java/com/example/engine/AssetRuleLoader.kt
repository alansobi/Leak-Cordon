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

data class LocalRuleBundle(
    val bankingPackages: Set<String> = emptySet(),
    val essentialWhitelist: Set<String> = emptySet(),
    val blockedHosts: Set<String> = emptySet(),
    val regexAdPatterns: List<Regex> = emptyList(),
    val dohLeakDomains: Set<String> = emptySet(),
    val cnameCloakRoots: Set<String> = emptySet(),
    val cidrAdRanges: List<CidrRange> = emptyList()
) {
    val totalRuleCount: Int
        get() = blockedHosts.size + regexAdPatterns.size + dohLeakDomains.size +
            cnameCloakRoots.size + cidrAdRanges.size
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

                val patterns = runCatching {
                    assets.open("ad_patterns.txt").use(::parseAdPatternsFile)
                }.getOrDefault(ParsedAdPatterns())

                LocalRuleBundle(
                    bankingPackages = banking,
                    essentialWhitelist = whitelist,
                    blockedHosts = hosts,
                    regexAdPatterns = patterns.regexPatterns,
                    dohLeakDomains = patterns.dohDomains,
                    cnameCloakRoots = patterns.cnameRoots,
                    cidrAdRanges = patterns.cidrRanges
                ).also { cachedBundle = it }
            }
        }
    }

    private val jsonPackageRegex = Regex(""""package"\s*:\s*"([^"]+)"""")

    fun parseBankingAllowlistJson(input: InputStream): Set<String> {
        val jsonText = input.bufferedReader().use { it.readText() }
        return jsonPackageRegex.findAll(jsonText)
            .mapNotNull { match ->
                match.groupValues.getOrNull(1)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            }
            .toSet()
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
        val cidrRanges: List<CidrRange> = emptyList()
    )

    fun parseAdPatternsFile(input: InputStream): ParsedAdPatterns {
        val regexes = mutableListOf<Regex>()
        val doh = mutableSetOf<String>()
        val cname = mutableSetOf<String>()
        val cidrs = mutableListOf<CidrRange>()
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
                    "[CIDR_AD_RANGES]" -> CidrRange.parse(line)?.let(cidrs::add)
                }
            }
        }

        return ParsedAdPatterns(
            regexPatterns = regexes,
            dohDomains = doh,
            cnameRoots = cname,
            cidrRanges = cidrs
        )
    }
}
