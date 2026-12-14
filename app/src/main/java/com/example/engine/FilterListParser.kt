package com.example.engine

/**
 * Memory-efficient line parser for remote DNS blocklist subscriptions.
 * Supports:
 * - Plain domain lines (`ads.tracker.com`)
 * - Hosts file format (`0.0.0.0 ads.tracker.com`, `127.0.0.1 ads.tracker.com`)
 * - AdBlock domain rules (`||ads.tracker.com^`, `||ads.tracker.com^$important`)
 */
object FilterListParser {

    private val NON_DOMAIN_HOSTS = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "0.0.0.0",
        "127.0.0.1",
        "::1",
        "::"
    )

    fun parseDomainLine(rawLine: String): String? {
        val trimmed = rawLine.trim()
        if (trimmed.isEmpty()) return null

        // Skip comments, section headers, exception rules, cosmetic filters, and regex lines
        val first = trimmed[0]
        if (first == '#' || first == '!' || first == '[' || first == '/' || first == '@') {
            return null
        }
        if (trimmed.contains("##") || trimmed.contains("#@#") || trimmed.contains("#?#")) {
            return null
        }

        // Strip trailing inline comments (# or !)
        val noHash = trimmed.substringBefore('#').trim()
        if (noHash.isEmpty()) return null

        val candidate: String = when {
            noHash.startsWith("||") -> {
                // AdBlock format: ||domain.tld^ or ||domain.tld^$options or ||domain.tld/path
                var body = noHash.substring(2)
                val caretIdx = body.indexOf('^')
                if (caretIdx >= 0) body = body.substring(0, caretIdx)
                val dollarIdx = body.indexOf('$')
                if (dollarIdx >= 0) body = body.substring(0, dollarIdx)
                val slashIdx = body.indexOf('/')
                if (slashIdx >= 0) body = body.substring(0, slashIdx)
                if (body.contains('*') || body.contains(':')) return null
                body
            }
            noHash.startsWith("|http://") || noHash.startsWith("|https://") -> return null
            else -> {
                // Plain domain or Hosts format (e.g. `0.0.0.0 tracker.com` or `127.0.0.1 tracker.com`)
                val firstWs = indexOfWhitespace(noHash)
                if (firstWs < 0) {
                    noHash.substringBefore('^').substringBefore('$')
                } else {
                    val col1 = noHash.substring(0, firstWs)
                    if (col1 == "0.0.0.0" || col1 == "127.0.0.1" || col1 == "::" || col1 == "::1") {
                        var restStart = firstWs
                        while (restStart < noHash.length && noHash[restStart].isWhitespace()) restStart++
                        if (restStart >= noHash.length) return null
                        var restEnd = restStart
                        while (restEnd < noHash.length && !noHash[restEnd].isWhitespace()) restEnd++
                        noHash.substring(restStart, restEnd)
                    } else {
                        return null
                    }
                }
            }
        }

        val normalized = candidate.trim().trimStart('.').trimEnd('.').lowercase()
        if (normalized.length !in 3..253) return null
        if (normalized in NON_DOMAIN_HOSTS) return null
        if (!isValidHostname(normalized)) return null
        return normalized
    }

    private fun indexOfWhitespace(text: String): Int {
        for (i in text.indices) {
            if (text[i].isWhitespace()) return i
        }
        return -1
    }

    private fun isValidHostname(host: String): Boolean {
        if (!host.contains('.')) return false
        var labelLen = 0
        var hasAlpha = false
        for (i in host.indices) {
            val c = host[i]
            if (c == '.') {
                if (labelLen == 0 || labelLen > 63) return false
                labelLen = 0
            } else {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
                if (!ok) return false
                if (c in 'a'..'z') hasAlpha = true
                labelLen++
            }
        }
        if (labelLen == 0 || labelLen > 63) return false
        return hasAlpha
    }
}
