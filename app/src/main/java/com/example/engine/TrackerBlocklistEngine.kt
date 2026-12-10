package com.example.engine

import com.example.data.db.CustomDomainRuleEntity

data class DomainVerdict(
    val domain: String,
    val blocked: Boolean,
    val category: String,
    val matchedRule: String?
)

object TrackerBlocklistEngine {

    private val builtInTrackers: Map<String, String> = mapOf(
        // Analytics & Behavioral Telemetry
        "google-analytics.com" to "Analytics",
        "ssl.google-analytics.com" to "Analytics",
        "analytics.google.com" to "Analytics",
        "app-measurement.com" to "Analytics",
        "firebaselogging.googleapis.com" to "Telemetry",
        "firebaseinstallations.googleapis.com" to "Telemetry",
        "crashlytics.com" to "Telemetry",
        "crashlyticsreports-pa.googleapis.com" to "Telemetry",
        "app.adjust.com" to "Analytics",
        "app.appsflyer.com" to "Analytics",
        "launches.appsflyer.com" to "Analytics",
        "inapps.appsflyer.com" to "Analytics",
        "api.branch.io" to "Analytics",
        "api2.branch.io" to "Analytics",
        "api.mixpanel.com" to "Analytics",
        "api-js.mixpanel.com" to "Analytics",
        "api.amplitude.com" to "Analytics",
        "api2.amplitude.com" to "Analytics",
        "api.segment.io" to "Analytics",
        "cdn.segment.com" to "Analytics",
        "sentry.io" to "Telemetry",
        "browser.sentry-cdn.com" to "Telemetry",
        "notify.bugsnag.com" to "Telemetry",
        "sessions.bugsnag.com" to "Telemetry",
        "in.appcenter.ms" to "Telemetry",
        "mobile.events.data.microsoft.com" to "Telemetry",
        "vortex.data.microsoft.com" to "Telemetry",
        "telemetry.sdk.inmobi.com" to "Telemetry",
        "metrics.icloud.com" to "Telemetry",
        "data.flurry.com" to "Analytics",
        "logx.optimizely.com" to "Analytics",
        "stats.g.doubleclick.net" to "Analytics",
        "pixel.facebook.com" to "Analytics",
        "analytics.tiktok.com" to "Analytics",
        "log-va.tiktokv.com" to "Telemetry",
        "mon.byteoversea.com" to "Telemetry",
        "analytics.twitter.com" to "Analytics",
        "t.co" to "Analytics",
        "px.ads.linkedin.com" to "Analytics",
        "tr.snapchat.com" to "Analytics",

        // Ad Networks
        "doubleclick.net" to "Ad Network",
        "adservice.google.com" to "Ad Network",
        "pagead2.googlesyndication.com" to "Ad Network",
        "googleads.g.doubleclick.net" to "Ad Network",
        "ads.mopub.com" to "Ad Network",
        "ads.inmobi.com" to "Ad Network",
        "api.applovin.com" to "Ad Network",
        "d.applovin.com" to "Ad Network",
        "rt.applovin.com" to "Ad Network",
        "unityads.unity3d.com" to "Ad Network",
        "config.unityads.unity3d.com" to "Ad Network",
        "ads.vungle.com" to "Ad Network",
        "api.vungle.com" to "Ad Network",
        "ad.doubleclick.net" to "Ad Network",
        "an.facebook.com" to "Ad Network",
        "graph.instagram.com" to "Ad Network",
        "ads.pubmatic.com" to "Ad Network",
        "ib.adnxs.com" to "Ad Network",
        "cdn.taboola.com" to "Ad Network",
        "trc.taboola.com" to "Ad Network",
        "widgets.outbrain.com" to "Ad Network",
        "log.outbrain.com" to "Ad Network",
        "ads.yahoo.com" to "Ad Network",
        "adcolony.com" to "Ad Network",
        "ads30.adcolony.com" to "Ad Network",
        "criteo.com" to "Ad Network",
        "bidder.criteo.com" to "Ad Network",
        "mediation.adnxs.com" to "Ad Network",
        "rubiconproject.com" to "Ad Network",
        "openx.net" to "Ad Network",
        "casalemedia.com" to "Ad Network",
        "chartboost.com" to "Ad Network",
        "live.chartboost.com" to "Ad Network",
        "sdk.iad-01.braze.com" to "Ad Network",
        "sdk.iad-03.braze.com" to "Ad Network",
        "onesignal.com" to "Ad Network",
        "api.onesignal.com" to "Ad Network",

        // Fingerprinting & Cross-App Identity Brokers
        "fpjs.io" to "Fingerprinting",
        "api.fpjs.io" to "Fingerprinting",
        "fingerprintjs.com" to "Fingerprinting",
        "connect.facebook.net" to "Fingerprinting",
        "graph.facebook.com" to "Fingerprinting",
        "b-graph.facebook.com" to "Fingerprinting",
        "id.rlcdn.com" to "Fingerprinting",
        "pippio.com" to "Fingerprinting",
        "tapad.com" to "Fingerprinting",
        "pixel.tapad.com" to "Fingerprinting",
        "bluekai.com" to "Fingerprinting",
        "tags.bluekai.com" to "Fingerprinting",
        "demdex.net" to "Fingerprinting",
        "dpm.demdex.net" to "Fingerprinting",
        "omtrdc.net" to "Fingerprinting",
        "scorecardresearch.com" to "Fingerprinting",
        "sb.scorecardresearch.com" to "Fingerprinting",
        "quantserve.com" to "Fingerprinting",
        "pixel.quantserve.com" to "Fingerprinting",
        "krxd.net" to "Fingerprinting",
        "exelator.com" to "Fingerprinting",
        "mathtag.com" to "Fingerprinting",
        "hotjar.com" to "Fingerprinting",
        "static.hotjar.com" to "Fingerprinting",
        "fullstory.com" to "Fingerprinting",
        "rs.fullstory.com" to "Fingerprinting",
        "clarity.ms" to "Fingerprinting"
    )

    private val heuristicKeywords = listOf(
        "doubleclick", "adservice", "appsflyer", "adjust.com", "mixpanel",
        "amplitude", "crashlytics", "scorecardresearch", "demdex", "taboola",
        "outbrain", "telemetry", "tracker", "pixel.", "adserver", "adsystem"
    )

    val builtInRuleCount: Int
        get() = builtInTrackers.size

    fun evaluateDomain(
        rawDomain: String,
        customRules: List<CustomDomainRuleEntity> = emptyList(),
        strictMode: Boolean = true
    ): DomainVerdict {
        val normalized = rawDomain.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) {
            return DomainVerdict(domain = normalized, blocked = false, category = "Clean", matchedRule = null)
        }

        // 1. User custom rules always take highest precedence (ALLOW overrides blocklist; BLOCK blocks directly)
        val customMatch = findMatchingCustomRule(normalized, customRules)
        if (customMatch != null) {
            return if (customMatch.ruleType == "ALLOW") {
                DomainVerdict(
                    domain = normalized,
                    blocked = false,
                    category = "Allowed Rule",
                    matchedRule = customMatch.domain
                )
            } else {
                DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    category = customMatch.category,
                    matchedRule = customMatch.domain
                )
            }
        }

        // 2. Exact or subdomain suffix match in built-in local tracker database
        val suffixMatch = findSuffixMatch(normalized)
        if (suffixMatch != null) {
            return DomainVerdict(
                domain = normalized,
                blocked = true,
                category = suffixMatch.second,
                matchedRule = suffixMatch.first
            )
        }

        // 3. Strict mode heuristic check for common tracker prefixes/substrings
        if (strictMode) {
            val matchedKeyword = heuristicKeywords.firstOrNull { normalized.contains(it) }
            if (matchedKeyword != null) {
                return DomainVerdict(
                    domain = normalized,
                    blocked = true,
                    category = "Telemetry",
                    matchedRule = "*$matchedKeyword*"
                )
            }
        }

        return DomainVerdict(
            domain = normalized,
            blocked = false,
            category = "Clean",
            matchedRule = null
        )
    }

    private fun findMatchingCustomRule(
        domain: String,
        rules: List<CustomDomainRuleEntity>
    ): CustomDomainRuleEntity? {
        // Exact match first, then parent domain match
        val exact = rules.firstOrNull { it.domain.lowercase() == domain }
        if (exact != null) return exact
        return rules.firstOrNull { rule ->
            val ruleDomain = rule.domain.lowercase().trimStart('*', '.')
            domain == ruleDomain || domain.endsWith(".$ruleDomain")
        }
    }

    private fun findSuffixMatch(domain: String): Pair<String, String>? {
        var current = domain
        while (current.isNotEmpty()) {
            val cat = builtInTrackers[current]
            if (cat != null) return current to cat
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            current = current.substring(dotIdx + 1)
        }
        return null
    }

    fun getBuiltInTrackerSamples(): List<Pair<String, String>> =
        builtInTrackers.entries.map { it.key to it.value }
}
