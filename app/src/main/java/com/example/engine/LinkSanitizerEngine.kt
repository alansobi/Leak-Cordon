package com.example.engine

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

data class SanitizeResult(
    val originalUrl: String,
    val cleanUrl: String,
    val strippedParams: List<String>
) {
    val changed: Boolean get() = strippedParams.isNotEmpty() || originalUrl != cleanUrl
}

object LinkSanitizerEngine {

    private val exactTrackingParams = setOf(
        "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid",
        "msclkid", "yclid", "ymclid", "igshid", "igsh", "si", "bqrl",
        "mc_cid", "mc_eid", "mkt_tok", "wickedid", "vero_conv", "vero_id",
        "_hsenc", "_hsmi", "hsctatracking", "oly_enc_id", "oly_anon_id",
        "rb_clickid", "s_kwcid", "zanpid", "cvid", "ocid", "ncid",
        "sr_share", "share_id", "app_clickref", "ttclid", "twclid",
        "li_fat_id", "epik", "pp", "guccounter", "guce_referrer",
        "guce_referrer_sig", "spm", "scid", "ref_src", "ref_url",
        "s", "t", "feature", "ab_channel", "ved", "ei", "usg", "opi",
        "sca_esv", "sourceid", "aqs", "rlz", "cid", "cmpid", "mbid",
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "utm_source_platform", "utm_creative_format", "utm_marketing_tactic",
        "pd_rd_r", "pd_rd_w", "pd_rd_wg", "pf_rd_r", "pf_rd_p", "pf_rd_m",
        "pf_rd_s", "pf_rd_t", "pf_rd_i", "qid", "sr", "dib", "dib_tag",
        "tag", "linkcode", "linkid", "ascsubtag", "ref_", "ref"
    )

    private val trackingPrefixes = listOf("utm_", "ga_", "fb_", "mc_", "hsa_", "pk_", "mtm_")

    private val urlRegex = Regex("""https?://[^\s<>"'()]+""", RegexOption.IGNORE_CASE)

    fun extractFirstUrl(rawText: String): String? {
        val trimmed = rawText.trim()
        val candidate = if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            trimmed.split(Regex("""\s+""")).firstOrNull()
        } else {
            urlRegex.find(trimmed)?.value
        } ?: return null

        return candidate.trimEnd('.', ',', ';', '!', '?', ')', ']')
    }

    fun sanitizeTextOrUrl(input: String): SanitizeResult? {
        val extracted = extractFirstUrl(input) ?: return null
        return sanitizeUrl(extracted)
    }

    fun sanitizeUrl(rawUrl: String): SanitizeResult {
        val trimmed = rawUrl.trim()
        val unwrapped = unwrapRedirectUrl(trimmed)
        val workingUrl = unwrapped ?: trimmed
        val stripped = mutableListOf<String>()
        if (unwrapped != null) {
            stripped.add("redirect_wrapper")
        }

        val parsed = runCatching { URI(workingUrl) }.getOrNull()
        if (parsed != null && !parsed.rawAuthority.isNullOrBlank()) {
            val hostLower = (parsed.host ?: "").lowercase()
            val (keptPairs, queryStripped) = filterQueryPairs(parsed.rawQuery, hostLower)
            stripped.addAll(queryStripped)

            var cleanPath = parsed.rawPath ?: ""
            if (hostLower.contains("amazon.")) {
                val refIdx = cleanPath.indexOf("/ref=")
                if (refIdx >= 0) {
                    cleanPath = cleanPath.substring(0, refIdx)
                    stripped.add("path:ref")
                }
            }

            val sb = StringBuilder()
            parsed.scheme?.let { sb.append(it).append("://") }
            sb.append(parsed.rawAuthority)
            sb.append(cleanPath)
            if (keptPairs.isNotEmpty()) {
                sb.append('?').append(keptPairs.joinToString("&"))
            }
            parsed.rawFragment?.takeIf { it.isNotBlank() && !it.startsWith("utm_") }?.let {
                sb.append('#').append(it)
            }
            val cleanUrl = sb.toString().ifBlank { workingUrl }
            return SanitizeResult(trimmed, cleanUrl, stripped.distinct())
        }

        // Manual fallback for URLs with unescaped unicode, spaces, or square brackets
        val hashSplit = workingUrl.split('#', limit = 2)
        val mainPart = hashSplit[0]
        val fragment = hashSplit.getOrNull(1)
        val querySplit = mainPart.split('?', limit = 2)
        val baseUrl = querySplit[0]
        val rawQuery = querySplit.getOrNull(1)
        val hostLower = extractHostManually(baseUrl)

        val (keptPairs, queryStripped) = filterQueryPairs(rawQuery, hostLower)
        stripped.addAll(queryStripped)

        var cleanBase = baseUrl
        if (hostLower.contains("amazon.")) {
            val refIdx = cleanBase.indexOf("/ref=")
            if (refIdx >= 0) {
                cleanBase = cleanBase.substring(0, refIdx)
                stripped.add("path:ref")
            }
        }

        val sb = StringBuilder(cleanBase)
        if (keptPairs.isNotEmpty()) {
            sb.append('?').append(keptPairs.joinToString("&"))
        }
        if (!fragment.isNullOrBlank() && !fragment.startsWith("utm_")) {
            sb.append('#').append(fragment)
        }
        return SanitizeResult(trimmed, sb.toString().ifBlank { workingUrl }, stripped.distinct())
    }

    private val redirectTargetKeys = setOf("url", "u", "q", "redirect", "target", "dest")

    private fun unwrapRedirectUrl(url: String): String? {
        var current = url
        var unwrappedAny = false
        val visited = mutableSetOf(url)

        repeat(5) {
            val next = extractSingleRedirectHop(current) ?: return if (unwrappedAny) current else null
            if (!visited.add(next)) {
                return if (unwrappedAny) current else null
            }
            current = next
            unwrappedAny = true
        }
        return if (unwrappedAny) current else null
    }

    private fun extractSingleRedirectHop(url: String): String? {
        val parsed = runCatching { URI(url) }.getOrNull()
        val host = (parsed?.host ?: extractHostManually(url)).lowercase()
        val path = (parsed?.rawPath ?: "").lowercase()
        val query = parsed?.rawQuery ?: url.substringAfter('?', "").substringBefore('#').takeIf { it.isNotBlank() } ?: return null

        val prioritizedKeys = when {
            host.contains("google.") && path == "/url" -> listOf("q", "url")
            host == "l.facebook.com" || host == "lm.facebook.com" || host == "m.facebook.com" || host == "l.instagram.com" -> listOf("u", "url")
            host == "out.reddit.com" -> listOf("url", "u")
            else -> listOf("url", "u", "q", "redirect", "target", "dest")
        }

        val pairs = query.split('&')
        for (preferredKey in prioritizedKeys) {
            for (pair in pairs) {
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val key = pair.substring(0, eq).lowercase()
                if (key == preferredKey && key in redirectTargetKeys) {
                    val decoded = runCatching {
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8.name())
                    }.getOrNull()?.trim()
                    if (decoded != null &&
                        (decoded.startsWith("http://", ignoreCase = true) || decoded.startsWith("https://", ignoreCase = true))
                    ) {
                        return decoded
                    }
                }
            }
        }
        return null
    }

    private fun filterQueryPairs(rawQuery: String?, hostLower: String): Pair<List<String>, List<String>> {
        if (rawQuery.isNullOrBlank()) return emptyList<String>() to emptyList()
        val kept = mutableListOf<String>()
        val stripped = mutableListOf<String>()
        rawQuery.split('&').forEach { pair ->
            if (pair.isBlank()) return@forEach
            val eqIdx = pair.indexOf('=')
            val rawKey = if (eqIdx >= 0) pair.substring(0, eqIdx) else pair
            val keyLower = rawKey.lowercase()
            if (isTrackingParam(keyLower, hostLower)) {
                stripped.add(rawKey)
            } else {
                kept.add(pair)
            }
        }
        return kept to stripped
    }

    private fun extractHostManually(baseUrl: String): String {
        val afterScheme = baseUrl.substringAfter("://", baseUrl)
        return afterScheme.substringBefore('/').substringBefore(':').lowercase()
    }

    private fun isTrackingParam(keyLower: String, host: String): Boolean {
        if (keyLower in exactTrackingParams) {
            if (keyLower == "s" && !host.contains("x.com") && !host.contains("twitter.com")) {
                return false
            }
            if (keyLower == "t" && (host.contains("youtube.com") || host.contains("youtu.be"))) {
                return false
            }
            return true
        }
        return trackingPrefixes.any { prefix -> keyLower.startsWith(prefix) }
    }
}
