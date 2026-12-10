package com.example.engine

import java.net.URI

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
        "msclkid", "yclid", "ymclid", "igshid", "igsh", "si",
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
        "pf_rd_s", "pf_rd_t", "pf_rd_i", "qid", "sr", "keywords", "dib", "dib_tag",
        "psc", "tag", "linkcode", "linkid", "ascsubtag", "ref_", "ref"
    )

    private val trackingPrefixes = listOf("utm_", "ga_", "fb_", "mc_", "hsa_", "pk_", "mtm_")

    private val urlRegex = Regex("""https?://[^\s<>"'()]+""", RegexOption.IGNORE_CASE)

    fun extractFirstUrl(rawText: String): String? {
        val trimmed = rawText.trim()
        if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            return trimmed.split(Regex("""\s+""")).firstOrNull()
        }
        return urlRegex.find(trimmed)?.value
    }

    fun sanitizeTextOrUrl(input: String): SanitizeResult? {
        val extracted = extractFirstUrl(input) ?: return null
        return sanitizeUrl(extracted)
    }

    fun sanitizeUrl(rawUrl: String): SanitizeResult {
        val trimmed = rawUrl.trim()
        val parsed = runCatching { URI(trimmed) }.getOrNull()
            ?: return SanitizeResult(trimmed, trimmed, emptyList())

        val stripped = mutableListOf<String>()
        val keptPairs = mutableListOf<String>()

        val rawQuery = parsed.rawQuery
        if (!rawQuery.isNullOrBlank()) {
            rawQuery.split('&').forEach { pair ->
                if (pair.isBlank()) return@forEach
                val eqIdx = pair.indexOf('=')
                val rawKey = if (eqIdx >= 0) pair.substring(0, eqIdx) else pair
                val keyLower = rawKey.lowercase()
                if (isTrackingParam(keyLower, parsed.host ?: "")) {
                    stripped.add(rawKey)
                } else {
                    keptPairs.add(pair)
                }
            }
        }

        var cleanPath = parsed.rawPath ?: ""
        val hostLower = (parsed.host ?: "").lowercase()

        // Strip Amazon /ref=... path tail if present
        if (hostLower.contains("amazon.")) {
            val refIdx = cleanPath.indexOf("/ref=")
            if (refIdx >= 0) {
                cleanPath = cleanPath.substring(0, refIdx)
                stripped.add("path:ref")
            }
        }

        // Rebuild clean URL without re-encoding valid path characters
        val sb = StringBuilder()
        parsed.scheme?.let { sb.append(it).append("://") }
        parsed.rawAuthority?.let { sb.append(it) }
        sb.append(cleanPath)
        if (keptPairs.isNotEmpty()) {
            sb.append('?').append(keptPairs.joinToString("&"))
        }
        parsed.rawFragment?.takeIf { it.isNotBlank() && !it.startsWith("utm_") }?.let {
            sb.append('#').append(it)
        }

        val cleanUrl = sb.toString().ifBlank { trimmed }
        return SanitizeResult(
            originalUrl = trimmed,
            cleanUrl = cleanUrl,
            strippedParams = stripped.distinct()
        )
    }

    private fun isTrackingParam(keyLower: String, host: String): Boolean {
        if (keyLower in exactTrackingParams) {
            // Preserve 's' and 't' except on X/Twitter or YouTube timestamp edge cases
            if (keyLower == "s" && !host.contains("x.com") && !host.contains("twitter.com")) {
                return false
            }
            if (keyLower == "t" && (host.contains("youtube.com") || host.contains("youtu.be"))) {
                return false // Keep YouTube video timestamp ?t=120s
            }
            return true
        }
        return trackingPrefixes.any { prefix -> keyLower.startsWith(prefix) }
    }
}
