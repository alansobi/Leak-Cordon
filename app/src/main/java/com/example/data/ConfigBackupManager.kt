package com.example.data

import android.content.Context
import android.net.Uri
import com.example.data.prefs.DnsUpstreamMode
import com.example.data.prefs.FirewallPreferences
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode
import java.nio.charset.StandardCharsets

data class LeakCordonBackupConfig(
    val schemaVersion: Int = CURRENT_SCHEMA_VERSION,
    val exportedAt: Long = System.currentTimeMillis(),
    val settings: FirewallSettings = FirewallSettings(),
    val customDomainRules: List<CustomDomainRuleEntity> = emptyList(),
    val filterLists: List<FilterListEntity> = emptyList(),
    val appRules: List<AppRuleEntity> = emptyList()
) {
    companion object {
        const val CURRENT_SCHEMA_VERSION = 1
    }
}

/**
 * Pure-Kotlin JSON serializer & parser + Android SAF URI I/O for offline `.json`
 * backup and restore of protection mode, firewall toggles, SOCKS5 settings,
 * custom domain rules, remote filter list subscriptions, and per-app overrides.
 */
object ConfigBackupManager {

    fun serializeConfigJson(config: LeakCordonBackupConfig): String {
        val sb = StringBuilder(4096)
        sb.append("{\n")
        sb.append("  \"schemaVersion\": ").append(config.schemaVersion).append(",\n")
        sb.append("  \"exportedAt\": ").append(config.exportedAt).append(",\n")

        // Settings block
        val s = config.settings
        sb.append("  \"settings\": {\n")
        sb.append("    \"protectionMode\": ").append(quote(s.protectionMode.name)).append(",\n")
        sb.append("    \"bankingAutoBypass\": ").append(s.bankingAutoBypass).append(",\n")
        sb.append("    \"strictTrackerBlocking\": ").append(s.strictTrackerBlocking).append(",\n")
        sb.append("    \"screenOffLockdownEnabled\": ").append(s.screenOffLockdownEnabled).append(",\n")
        sb.append("    \"blockDoHBypassEnabled\": ").append(s.blockDoHBypassEnabled).append(",\n")
        sb.append("    \"blockWebRtcStunEnabled\": ").append(s.blockWebRtcStunEnabled).append(",\n")
        sb.append("    \"startOnBoot\": ").append(s.startOnBoot).append(",\n")
        sb.append("    \"oemTelemetryBlockingEnabled\": ").append(s.oemTelemetryBlockingEnabled).append(",\n")
        sb.append("    \"socks5ProxyEnabled\": ").append(s.socks5ProxyEnabled).append(",\n")
        sb.append("    \"socks5Host\": ").append(quote(s.socks5Host)).append(",\n")
        sb.append("    \"socks5Port\": ").append(s.socks5Port).append(",\n")
        sb.append("    \"dnsUpstreamMode\": ").append(quote(s.dnsUpstreamMode.name)).append(",\n")
        sb.append("    \"customDotHostname\": ").append(quote(s.customDotHostname)).append('\n')
        sb.append("  },\n")

        // Custom domain rules
        sb.append("  \"customDomainRules\": [\n")
        config.customDomainRules.forEachIndexed { idx, r ->
            sb.append("    {")
            sb.append("\"domain\": ").append(quote(r.domain)).append(", ")
            sb.append("\"ruleType\": ").append(quote(r.ruleType)).append(", ")
            sb.append("\"category\": ").append(quote(r.category)).append(", ")
            sb.append("\"createdAt\": ").append(r.createdAt)
            sb.append('}')
            if (idx < config.customDomainRules.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // Filter lists
        sb.append("  \"filterLists\": [\n")
        config.filterLists.forEachIndexed { idx, f ->
            sb.append("    {")
            sb.append("\"id\": ").append(quote(f.id)).append(", ")
            sb.append("\"name\": ").append(quote(f.name)).append(", ")
            sb.append("\"url\": ").append(quote(f.url)).append(", ")
            sb.append("\"isEnabled\": ").append(f.isEnabled).append(", ")
            sb.append("\"isBuiltIn\": ").append(f.isBuiltIn)
            sb.append('}')
            if (idx < config.filterLists.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        // Per-app rules
        sb.append("  \"appRules\": [\n")
        config.appRules.forEachIndexed { idx, a ->
            sb.append("    {")
            sb.append("\"packageName\": ").append(quote(a.packageName)).append(", ")
            sb.append("\"appName\": ").append(quote(a.appName)).append(", ")
            sb.append("\"isBypassedForBanking\": ").append(a.isBypassedForBanking).append(", ")
            sb.append("\"isInternetBlocked\": ").append(a.isInternetBlocked).append(", ")
            sb.append("\"isAdBlockEnabled\": ").append(a.isAdBlockEnabled).append(", ")
            sb.append("\"allowWifi\": ").append(a.allowWifi).append(", ")
            sb.append("\"allowMobileData\": ").append(a.allowMobileData).append(", ")
            sb.append("\"blockWhenScreenOff\": ").append(a.blockWhenScreenOff).append(", ")
            sb.append("\"isQuarantined\": ").append(a.isQuarantined)
            sb.append('}')
            if (idx < config.appRules.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ]\n")
        sb.append('}')
        return sb.toString()
    }

    fun parseConfigJson(jsonText: String): Result<LeakCordonBackupConfig> = runCatching {
        val root = MiniJsonParser(jsonText).parseValue() as? Map<*, *>
            ?: error("Backup file root must be a JSON object")

        val schemaVersion = (root["schemaVersion"] as? Number)?.toInt() ?: 1
        require(schemaVersion in 1..10) { "Unsupported backup schemaVersion: $schemaVersion" }
        val exportedAt = (root["exportedAt"] as? Number)?.toLong() ?: System.currentTimeMillis()

        val settingsObj = root["settings"] as? Map<*, *>
        val settings = if (settingsObj != null) {
            FirewallSettings(
                protectionMode = ProtectionMode.fromStored(settingsObj["protectionMode"] as? String),
                bankingAutoBypass = settingsObj["bankingAutoBypass"] as? Boolean ?: true,
                strictTrackerBlocking = settingsObj["strictTrackerBlocking"] as? Boolean ?: true,
                screenOffLockdownEnabled = settingsObj["screenOffLockdownEnabled"] as? Boolean ?: true,
                blockDoHBypassEnabled = settingsObj["blockDoHBypassEnabled"] as? Boolean ?: true,
                blockWebRtcStunEnabled = settingsObj["blockWebRtcStunEnabled"] as? Boolean ?: true,
                startOnBoot = settingsObj["startOnBoot"] as? Boolean ?: true,
                oemTelemetryBlockingEnabled = settingsObj["oemTelemetryBlockingEnabled"] as? Boolean ?: true,
                socks5ProxyEnabled = settingsObj["socks5ProxyEnabled"] as? Boolean ?: false,
                socks5Host = (settingsObj["socks5Host"] as? String)?.trim()?.ifEmpty { "127.0.0.1" } ?: "127.0.0.1",
                socks5Port = ((settingsObj["socks5Port"] as? Number)?.toInt() ?: 9050).coerceIn(1, 65535),
                dnsUpstreamMode = DnsUpstreamMode.fromStored(settingsObj["dnsUpstreamMode"] as? String),
                customDotHostname = FirewallPreferences.sanitizeDotHostname(settingsObj["customDotHostname"] as? String ?: "")
            )
        } else {
            FirewallSettings()
        }

        val customRules = (root["customDomainRules"] as? List<*>).orEmpty().mapNotNull { item ->
            val obj = item as? Map<*, *> ?: return@mapNotNull null
            val domain = (obj["domain"] as? String)?.trim().orEmpty()
            val ruleType = (obj["ruleType"] as? String)?.uppercase()?.trim().orEmpty()
            if (domain.isEmpty() || (ruleType != "BLOCK" && ruleType != "ALLOW")) return@mapNotNull null
            CustomDomainRuleEntity(
                domain = domain,
                ruleType = ruleType,
                category = (obj["category"] as? String)?.ifBlank { "Custom" } ?: "Custom",
                createdAt = (obj["createdAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
            )
        }

        val filterLists = (root["filterLists"] as? List<*>).orEmpty().mapNotNull { item ->
            val obj = item as? Map<*, *> ?: return@mapNotNull null
            val id = (obj["id"] as? String)?.trim().orEmpty()
            val name = (obj["name"] as? String)?.trim().orEmpty()
            val url = (obj["url"] as? String)?.trim().orEmpty()
            if (id.isEmpty() || url.isEmpty()) return@mapNotNull null
            if (!url.startsWith("https://", ignoreCase = true)) return@mapNotNull null
            val isEnabled = obj["isEnabled"] as? Boolean ?: false
            val isBuiltIn = obj["isBuiltIn"] as? Boolean ?: false
            FilterListEntity(
                id = id,
                name = name.ifEmpty { id },
                url = url,
                isEnabled = isEnabled,
                ruleCount = 0,
                lastSyncedAt = 0L,
                lastStatus = if (isEnabled) "Restored (pending sync)" else "Disabled",
                isBuiltIn = isBuiltIn
            )
        }

        val appRules = (root["appRules"] as? List<*>).orEmpty().mapNotNull { item ->
            val obj = item as? Map<*, *> ?: return@mapNotNull null
            val pkg = (obj["packageName"] as? String)?.trim().orEmpty()
            if (pkg.isEmpty()) return@mapNotNull null
            AppRuleEntity(
                packageName = pkg,
                appName = (obj["appName"] as? String)?.ifBlank { pkg } ?: pkg,
                isBypassedForBanking = obj["isBypassedForBanking"] as? Boolean ?: false,
                isInternetBlocked = obj["isInternetBlocked"] as? Boolean ?: false,
                isAdBlockEnabled = obj["isAdBlockEnabled"] as? Boolean ?: true,
                allowWifi = obj["allowWifi"] as? Boolean ?: true,
                allowMobileData = obj["allowMobileData"] as? Boolean ?: true,
                blockWhenScreenOff = obj["blockWhenScreenOff"] as? Boolean ?: false,
                isQuarantined = obj["isQuarantined"] as? Boolean ?: false
            )
        }

        LeakCordonBackupConfig(
            schemaVersion = schemaVersion,
            exportedAt = exportedAt,
            settings = settings,
            customDomainRules = customRules,
            filterLists = filterLists,
            appRules = appRules
        )
    }

    fun writeJsonToUri(context: Context, uri: Uri, jsonText: String): Result<Unit> = runCatching {
        val resolver = context.contentResolver
        resolver.openOutputStream(uri)?.use { out ->
            out.write(jsonText.toByteArray(StandardCharsets.UTF_8))
            out.flush()
        } ?: error("Unable to open destination URI for writing")
    }

    fun readJsonFromUri(context: Context, uri: Uri): Result<String> = runCatching {
        val resolver = context.contentResolver
        resolver.openInputStream(uri)?.bufferedReader(StandardCharsets.UTF_8)?.use { reader ->
            reader.readText()
        } ?: error("Unable to open selected backup file")
    }

    private fun quote(raw: String): String {
        val sb = StringBuilder(raw.length + 2)
        sb.append('"')
        for (ch in raw) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private class MiniJsonParser(private val src: String) {
        private var pos = 0

        fun parseValue(): Any? {
            skipWhitespace()
            if (pos >= src.length) error("Unexpected end of JSON")
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> error("Unexpected character '${src[pos]}' at index $pos")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // '{'
            val map = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return map
            }
            while (pos < src.length) {
                skipWhitespace()
                if (pos >= src.length || src[pos] != '"') error("Expected string key at index $pos")
                val key = parseString()
                skipWhitespace()
                if (pos >= src.length || src[pos] != ':') error("Expected ':' at index $pos")
                pos++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (pos >= src.length) error("Unterminated JSON object")
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> error("Expected ',' or '}' at index $pos")
                }
            }
            error("Unterminated JSON object")
        }

        private fun parseArray(): List<Any?> {
            pos++ // '['
            val list = ArrayList<Any?>()
            skipWhitespace()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return list
            }
            while (pos < src.length) {
                list.add(parseValue())
                skipWhitespace()
                if (pos >= src.length) error("Unterminated JSON array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> error("Expected ',' or ']' at index $pos")
                }
            }
            error("Unterminated JSON array")
        }

        private fun parseString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= src.length) error("Unterminated escape in JSON string")
                        when (val esc = src[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) error("Invalid \\u escape")
                                val code = src.substring(pos, pos + 4).toInt(16)
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> error("Invalid escape '\\$esc'")
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            error("Unterminated JSON string")
        }

        private fun parseLiteral(expected: String, value: Any?): Any? {
            if (!src.startsWith(expected, pos)) error("Expected $expected at index $pos")
            pos += expected.length
            return value
        }

        private fun parseNumber(): Number {
            val start = pos
            if (src[pos] == '-') pos++
            while (pos < src.length && src[pos].isDigit()) pos++
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) token.toDouble() else token.toLong()
        }

        private fun skipWhitespace() {
            while (pos < src.length && src[pos].isWhitespace()) {
                pos++
            }
        }
    }
}
