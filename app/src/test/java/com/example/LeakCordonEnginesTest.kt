package com.example

import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.ConfigBackupManager
import com.example.data.CustomDomainRuleEntity
import com.example.data.FilterListEntity
import com.example.data.LeakCordonBackupConfig
import com.example.data.TrafficLogEntity
import com.example.data.TrafficLogExporter
import com.example.data.prefs.DnsUpstreamMode
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode
import com.example.engine.AssetRuleLoader
import com.example.engine.BankingBypassManager
import com.example.engine.CidrRange
import com.example.engine.DnsOverTlsForwarder
import com.example.engine.DnsPacketParser
import com.example.engine.DnsUpstreamPlan
import com.example.engine.FilterListParser
import com.example.engine.IpPacketHeader
import com.example.engine.LinkSanitizerEngine
import com.example.engine.LocalRuleBundle
import com.example.engine.MappedDomainStore
import com.example.engine.RuleEngine
import com.example.engine.Socks5WireCodec
import com.example.engine.StunPacketDetector
import com.example.engine.SystemDnsDetector
import com.example.engine.SystemDnsSnapshot
import com.example.engine.TlsSniInspector
import com.example.engine.TunSubnetConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

class LeakCordonEnginesTest {

    @Test
    fun `dns packet parser handles ipv4 and ipv6 queries, zero-ip sinkholes, and tcp rst`() {
        val rawV4 = DnsPacketParser.buildTestIpv4UdpDnsQuery("app-measurement.com", qType = 1)
        val parsedV4 = DnsPacketParser.parseDnsQuery(rawV4, rawV4.size)
        assertNotNull(parsedV4)
        assertEquals(4, parsedV4!!.ipVersion)
        assertEquals("app-measurement.com", parsedV4.domain)

        val sinkholeV4 = DnsPacketParser.buildSinkholeDnsResponse(parsedV4, zeroIpAnswer = true)
        val ansCountV4 = ((sinkholeV4[28 + 6].toInt() and 0xFF) shl 8) or (sinkholeV4[28 + 7].toInt() and 0xFF)
        assertEquals(1, ansCountV4)

        val rawV6 = DnsPacketParser.buildTestIpv6UdpDnsQuery("doubleclick.net", qType = 28)
        val parsedV6 = DnsPacketParser.parseDnsQuery(rawV6, rawV6.size)
        assertNotNull(parsedV6)
        assertEquals(6, parsedV6!!.ipVersion)
        assertEquals("AAAA", parsedV6.qTypeName)
        val sinkholeV6 = DnsPacketParser.buildSinkholeDnsResponse(parsedV6, zeroIpAnswer = true)
        assertEquals(6, (sinkholeV6[0].toInt() ushr 4) and 0x0F)

        val tcpSynHeader = IpPacketHeader(
            ipVersion = 4,
            protocol = DnsPacketParser.PROTO_TCP,
            headerLength = 20,
            totalLength = 40,
            sourceIp = byteArrayOf(10, 0, 0, 2),
            destIp = byteArrayOf(104, 192.toByte(), 208.toByte(), 5),
            sourcePort = 44555,
            destPort = 443,
            tcpSeq = 1000L,
            tcpAck = 0L,
            tcpFlags = 0x02
        )
        val rst = DnsPacketParser.buildTcpRstResponse(tcpSynHeader)
        assertNotNull(rst)
        assertEquals(0x14, rst!![33].toInt() and 0xFF) // RST + ACK

        val servFail = DnsPacketParser.buildServFailDnsResponse(parsedV4)
        assertEquals(2, servFail[28 + 3].toInt() and 0x0F) // RCODE = 2 (SERVFAIL)
        val servFailAns = ((servFail[28 + 6].toInt() and 0xFF) shl 8) or (servFail[28 + 7].toInt() and 0xFF)
        assertEquals(0, servFailAns)

        val cachedDnsPayload = sinkholeV4.copyOfRange(28, sinkholeV4.size)
        val patchedPayload = DnsPacketParser.rewriteDnsTransactionId(cachedDnsPayload, 0xABCD)
        assertEquals(0xAB, patchedPayload[0].toInt() and 0xFF)
        assertEquals(0xCD, patchedPayload[1].toInt() and 0xFF)
    }

    @Test
    fun `tcp builder sets mss option, parser honors tcp options offset, and icmp port unreachable builds cleanly`() {
        val synAck = DnsPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcIp = byteArrayOf(142.toByte(), 250.toByte(), 183.toByte(), 46),
            dstIp = byteArrayOf(10, 111, 222.toByte(), 1),
            srcPort = 443,
            dstPort = 51000,
            seqNum = 100L,
            ackNum = 200L,
            flags = 0x12,
            mssOption = 1340
        )
        val parsedSynAck = DnsPacketParser.extractIpHeader(synAck, synAck.size)
        assertNotNull(parsedSynAck)
        assertEquals(24, parsedSynAck!!.tcpHeaderLength)
        assertEquals(0, parsedSynAck.tcpPayloadLength)
        assertEquals(0x02, synAck[40].toInt() and 0xFF) // MSS kind
        assertEquals(0x05, synAck[42].toInt() and 0xFF) // 1340 high byte
        assertEquals(0x3C, synAck[43].toInt() and 0xFF) // 1340 low byte

        // Packet with 12-byte TCP timestamp options (32-byte TCP header) + "HELLO" payload
        val payloadBytes = "HELLO".toByteArray(StandardCharsets.US_ASCII)
        val totalLen = 20 + 32 + payloadBytes.size
        val pktWithOptions = ByteArray(totalLen)
        pktWithOptions[0] = 0x45
        pktWithOptions[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pktWithOptions[3] = (totalLen and 0xFF).toByte()
        pktWithOptions[9] = DnsPacketParser.PROTO_TCP.toByte()
        pktWithOptions[32] = 0x80.toByte() // 8 * 4 = 32 bytes TCP header
        pktWithOptions[33] = 0x18 // PSH + ACK
        System.arraycopy(payloadBytes, 0, pktWithOptions, 52, payloadBytes.size)
        val parsedWithOpts = DnsPacketParser.extractIpHeader(pktWithOptions, pktWithOptions.size)!!
        assertEquals(32, parsedWithOpts.tcpHeaderLength)
        assertEquals(5, parsedWithOpts.tcpPayloadLength)
        assertEquals("HELLO", String(DnsPacketParser.extractTransportPayload(pktWithOptions, pktWithOptions.size, parsedWithOpts), StandardCharsets.US_ASCII))

        // ICMPv4 Port Unreachable
        val udpQueryV4 = DnsPacketParser.buildTestIpv4UdpDnsQuery("blocked.example", qType = 1)
        val udpHeaderV4 = DnsPacketParser.extractIpHeader(udpQueryV4, udpQueryV4.size)!!
        val icmpV4 = DnsPacketParser.buildIcmpPortUnreachable(udpQueryV4, udpQueryV4.size, udpHeaderV4)
        assertNotNull(icmpV4)
        assertEquals(1, icmpV4!![9].toInt() and 0xFF) // ICMP
        assertEquals(3, icmpV4[20].toInt() and 0xFF) // Dest Unreachable
        assertEquals(3, icmpV4[21].toInt() and 0xFF) // Port Unreachable

        // ICMPv6 Port Unreachable
        val udpQueryV6 = DnsPacketParser.buildTestIpv6UdpDnsQuery("blocked.example", qType = 28)
        val udpHeaderV6 = DnsPacketParser.extractIpHeader(udpQueryV6, udpQueryV6.size)!!
        val icmpV6 = DnsPacketParser.buildIcmpPortUnreachable(udpQueryV6, udpQueryV6.size, udpHeaderV6)
        assertNotNull(icmpV6)
        assertEquals(58, icmpV6!![6].toInt() and 0xFF) // ICMPv6
        assertEquals(1, icmpV6[40].toInt() and 0xFF) // Dest Unreachable
        assertEquals(4, icmpV6[41].toInt() and 0xFF) // Port Unreachable
    }

    @Test
    fun `tls sni inspector extracts hostnames from tls client hello and http host headers`() {
        val tlsPayload = buildMinimalTlsClientHello("ads.doubleclick.net")
        val tlsResult = TlsSniInspector.extractHostname(tlsPayload)
        assertNotNull(tlsResult)
        assertEquals("ads.doubleclick.net", tlsResult!!.hostname)
        assertEquals("TLS_SNI", tlsResult.protocolLabel)

        val httpPayload = "GET /v1/track HTTP/1.1\r\nHost: Pixel.InMobi.com:8080\r\nUser-Agent: Test\r\n\r\n"
            .toByteArray(StandardCharsets.US_ASCII)
        val httpResult = TlsSniInspector.extractHostname(httpPayload)
        assertNotNull(httpResult)
        assertEquals("pixel.inmobi.com", httpResult!!.hostname)
        assertEquals("HTTP_HOST", httpResult.protocolLabel)
    }

    @Test
    fun `rule engine enforces all 4 layers, whitelist precedence, and payment safe mode`() {
        val bundle = LocalRuleBundle(
            essentialWhitelist = setOf("mtalk.google.com", "npci.org.in"),
            blockedHosts = setOf("doubleclick.net", "update-kyc-banking-india.com"),
            regexAdPatterns = listOf(Regex("^([a-z0-9-]+\\.)?adserver[0-9-]*\\..+", RegexOption.IGNORE_CASE)),
            dohLeakDomains = setOf("dns.google", "cloudflare-dns.com"),
            cnameCloakRoots = setOf("eulerian.net"),
            cidrAdRanges = listOf(CidrRange.parse("104.192.208.0/20")!!)
        )
        val engine = RuleEngine(bundle)

        // Whitelist overrides everything
        val whitelisted = engine.evaluateDomain("mtalk.google.com")
        assertFalse(whitelisted.blocked)
        assertEquals(BlockReason.WHITELISTED, whitelisted.blockReason)

        // Layer 1 parent subdomain walk
        val layer1 = engine.evaluateDomain("sub.tracker.doubleclick.net")
        assertTrue(layer1.blocked)
        assertEquals(BlockReason.HOST_BLOCK, layer1.blockReason)

        // Layer 2 regex
        val layer2 = engine.evaluateDomain("adserver-12.shop.com")
        assertTrue(layer2.blocked)
        assertEquals(BlockReason.REGEX_AD_PATTERN, layer2.blockReason)

        // Layer 3 CNAME unmasker
        val layer3 = engine.evaluateCnameTargets(
            queryDomain = "metrics.innocentsite.com",
            cnameTargets = listOf("collector.eulerian.net")
        )
        assertTrue(layer3.blocked)
        assertEquals(BlockReason.CNAME_CLOAK, layer3.blockReason)

        // Layer 3 respects custom ALLOW rule override
        val layer3Overridden = engine.evaluateCnameTargets(
            queryDomain = "metrics.innocentsite.com",
            cnameTargets = listOf("collector.eulerian.net"),
            customRules = listOf(CustomDomainRuleEntity(domain = "metrics.innocentsite.com", ruleType = "ALLOW"))
        )
        assertFalse(layer3Overridden.blocked)

        // Layer 3 catches CNAME cloaked OEM telemetry
        engine.oemTelemetryEnabled = true
        val oemCname = engine.evaluateCnameTargets(
            queryDomain = "innocent.vendor.com",
            cnameTargets = listOf("tracking.miui.com")
        )
        assertTrue(oemCname.blocked)
        assertEquals(BlockReason.CNAME_CLOAK, oemCname.blockReason)

        // Layer 4 direct IP + port 853 DoT block
        val layer4Ip = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("104.192.210.55").address,
            destIpString = "104.192.210.55",
            destPort = 443
        )
        assertNotNull(layer4Ip)
        assertEquals(BlockReason.IP_AD_RANGE, layer4Ip!!.blockReason)

        val dotBlock = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("8.8.8.8").address,
            destIpString = "8.8.8.8",
            destPort = 853
        )
        assertNotNull(dotBlock)
        assertEquals(BlockReason.DOH_LEAK, dotBlock!!.blockReason)

        // Payment Safe Mode pauses background rules while keeping phishing blocked
        val safeModeAd = engine.evaluateDomain("doubleclick.net", paymentSafeMode = true)
        assertFalse(safeModeAd.blocked)
        val safeModePhishing = engine.evaluateDomain("update-kyc-banking-india.com", paymentSafeMode = true)
        assertTrue(safeModePhishing.blocked)
        assertEquals(BlockReason.PHISHING_BLOCK, safeModePhishing.blockReason)

        // Custom user ALLOW override
        val overridden = engine.evaluateDomain(
            rawDomain = "doubleclick.net",
            customRules = listOf(CustomDomainRuleEntity(domain = "doubleclick.net", ruleType = "ALLOW"))
        )
        assertFalse(overridden.blocked)

        // Custom regex: and wildcard BLOCK overrides (must match BOTH apex and subdomains)
        val customRegexBlocked = engine.evaluateDomain(
            rawDomain = "promo-banner-99.example.org",
            customRules = listOf(CustomDomainRuleEntity(domain = "regex:.*banner-[0-9]+.*", ruleType = "BLOCK"))
        )
        assertTrue(customRegexBlocked.blocked)
        assertEquals(BlockReason.CUSTOM_RULE, customRegexBlocked.blockReason)

        val wildcardRule = listOf(CustomDomainRuleEntity(domain = "https://*.fast.com/", ruleType = "BLOCK"))
        val wildcardSubBlocked = engine.evaluateDomain("sub.fast.com", customRules = wildcardRule)
        assertTrue(wildcardSubBlocked.blocked)
        assertEquals(BlockReason.CUSTOM_RULE, wildcardSubBlocked.blockReason)

        val wildcardApexBlocked = engine.evaluateDomain("fast.com", customRules = wildcardRule)
        assertTrue(wildcardApexBlocked.blocked)
        assertEquals(BlockReason.CUSTOM_RULE, wildcardApexBlocked.blockReason)

        // Session replay, crash analytics, phishing & regional OEM attributions
        val attributionEngine = RuleEngine(
            LocalRuleBundle(
                blockedHosts = setOf("hotjar.com", "sentry.io", "doubleclick.net"),
                oemTelemetryHosts = setOf(
                    "tracking.miui.com",
                    "data.mistat.india.xiaomi.com",
                    "hicloud.com",
                    "heytapmobi.com",
                    "vivoglobal.com",
                    "samsungcloudsolution.com"
                ),
                phishingDomains = setOf("appspot.com"),
                trackerCompanies = mapOf(
                    "hotjar.com" to com.example.engine.TrackerAttribution("Hotjar", "Session Replay"),
                    "sentry.io" to com.example.engine.TrackerAttribution("Sentry", "Crash Telemetry"),
                    "appspot.com" to com.example.engine.TrackerAttribution("AppSpot Abuse Host", "Phishing & Abuse"),
                    "doubleclick.net" to com.example.engine.TrackerAttribution("Google DoubleClick", "Ad Network")
                )
            ),
            oemTelemetryEnabledInitial = true
        )

        val hotjarVerdict = attributionEngine.evaluateDomain("static.hotjar.com")
        assertTrue(hotjarVerdict.blocked)
        assertEquals(BlockReason.TRACKER_BLOCK, hotjarVerdict.blockReason)
        assertEquals("Hotjar", hotjarVerdict.companyName)

        val sentryVerdict = attributionEngine.evaluateDomain("o123.ingest.sentry.io")
        assertTrue(sentryVerdict.blocked)
        assertEquals(BlockReason.TRACKER_BLOCK, sentryVerdict.blockReason)
        assertEquals("Sentry", sentryVerdict.companyName)

        val phishingVerdict = attributionEngine.evaluateDomain("evil-login.appspot.com")
        assertTrue(phishingVerdict.blocked)
        assertEquals(BlockReason.PHISHING_BLOCK, phishingVerdict.blockReason)
        assertEquals("AppSpot Abuse Host", phishingVerdict.companyName)

        listOf(
            "data.mistat.india.xiaomi.com",
            "metrics.hicloud.com",
            "ads.heytapmobi.com",
            "telemetry.vivoglobal.com",
            "push.samsungcloudsolution.com"
        ).forEach { oemHost ->
            val v = attributionEngine.evaluateDomain(oemHost)
            assertTrue("Expected OEM telemetry block for $oemHost", v.blocked)
            assertEquals(BlockReason.OEM_TELEMETRY, v.blockReason)
        }

        // Company info attribution lookup (exact + parent subdomain)
        val companyInfo = engine.lookupCompanyInfo("edge.graph.facebook.com")
        assertNotNull(companyInfo)
        assertEquals("Meta", companyInfo!!.company)
        assertEquals("Fingerprinting", companyInfo.category)

        // Dynamic OEM Telemetry ON/OFF without recreating RuleEngine
        engine.oemTelemetryEnabled = true
        val oemBlocked = engine.evaluateDomain("tracking.miui.com")
        assertTrue(oemBlocked.blocked)
        assertEquals(BlockReason.OEM_TELEMETRY, oemBlocked.blockReason)

        engine.oemTelemetryEnabled = false
        val oemAllowed = engine.evaluateDomain("tracking.miui.com")
        assertFalse(oemAllowed.blocked)
    }

    @Test
    fun `dns response cname extractor parses wire-format answer cname`() {
        val dnsPayload = buildMockCnameResponse("metrics.shop.com", "track.eulerian.net")
        val cnames = DnsPacketParser.parseDnsResponseCnames(dnsPayload)
        assertEquals(listOf("track.eulerian.net"), cnames)
    }

    @Test
    fun `banking bypass manager builds accurate tunnel exclusion and dynamic network policy`() {
        val rules = listOf(
            AppRuleEntity("com.phonepe.app", "PhonePe", isBypassedForBanking = true, isInternetBlocked = false, isAdBlockEnabled = false),
            AppRuleEntity("com.noisy.game", "Noisy Game", isBypassedForBanking = false, isInternetBlocked = true, isAdBlockEnabled = true),
            AppRuleEntity("com.wifi.only", "WifiOnly", allowWifi = true, allowMobileData = false),
            AppRuleEntity("com.android.chrome", "Chrome", allowWifi = true, allowMobileData = false),
            AppRuleEntity("com.google.android.googlequicksearchbox", "Google", allowWifi = true, allowMobileData = false),
            AppRuleEntity("com.sleep.block", "SleepBlock", blockWhenScreenOff = true),
            AppRuleEntity("com.fresh.install", "FreshApp", allowWifi = false, allowMobileData = false, isQuarantined = true)
        )
        val wifiPolicy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = "com.leakcordon.firewall",
            appRules = rules,
            allowlistPackages = setOf("com.digilocker.android"),
            settings = FirewallSettings(bankingAutoBypass = true),
            networkType = com.example.engine.NetworkTransportType.WIFI,
            isScreenOff = false
        )
        assertTrue("com.phonepe.app" in wifiPolicy.disallowedPackages)
        assertTrue("com.digilocker.android" in wifiPolicy.disallowedPackages)
        assertTrue("com.leakcordon.firewall" in wifiPolicy.disallowedPackages)
        assertTrue("com.noisy.game" in wifiPolicy.internetBlockedPackages)
        assertTrue("com.fresh.install" in wifiPolicy.quarantinedPackages)
        assertFalse("com.wifi.only" in wifiPolicy.internetBlockedPackages)
        assertFalse("com.android.chrome" in wifiPolicy.internetBlockedPackages)

        val mobileScreenOffPolicy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = "com.leakcordon.firewall",
            appRules = rules,
            allowlistPackages = setOf("com.digilocker.android"),
            settings = FirewallSettings(bankingAutoBypass = true),
            networkType = com.example.engine.NetworkTransportType.MOBILE,
            isScreenOff = true
        )
        assertTrue("com.wifi.only" in mobileScreenOffPolicy.networkPolicyBlockedPackages)
        assertTrue("com.android.chrome" in mobileScreenOffPolicy.internetBlockedPackages)
        assertTrue("com.google.android.googlequicksearchbox" in mobileScreenOffPolicy.internetBlockedPackages)
        assertTrue("com.sleep.block" in mobileScreenOffPolicy.networkPolicyBlockedPackages)
        // Banking app stays bypassed even when screen is off on mobile data
        assertTrue("com.phonepe.app" in mobileScreenOffPolicy.disallowedPackages)
        assertFalse("com.phonepe.app" in mobileScreenOffPolicy.internetBlockedPackages)
    }

    @Test
    fun `asset rule loader parses banking allowlist json, hosts, and ad patterns`() {
        val json = """
            {
              "categories": {
                "indian_upi": [
                  { "package": "com.phonepe.app", "name": "PhonePe" },
                  { "package": "com.digilocker.android", "name": "DigiLocker" }
                ]
              }
            }
        """.trimIndent()
        val bankingPkgs = AssetRuleLoader.parseBankingAllowlistJson(ByteArrayInputStream(json.toByteArray()))
        assertTrue("com.phonepe.app" in bankingPkgs)
        assertTrue("com.digilocker.android" in bankingPkgs)

        val hostsText = """
            # comment
            0.0.0.0 ads.inmobi.com
            127.0.0.1 localhost
            0.0.0.0 tracking.miui.com
        """.trimIndent()
        val hosts = AssetRuleLoader.parseHostsFile(ByteArrayInputStream(hostsText.toByteArray()))
        assertTrue("ads.inmobi.com" in hosts)
        assertTrue("tracking.miui.com" in hosts)
        assertFalse("localhost" in hosts)

        val patternsText = """
            [REGEX_AD_PATTERNS]
            ^pixel[0-9-]*\..+
            [DOH_LEAK_DOMAINS]
            dns.quad9.net
            [CNAME_CLOAK_ROOTS]
            omtrdc.net
            [CIDR_AD_RANGES]
            198.51.100.0/24
            [PHISHING_DOMAINS]
            appspot.com
        """.trimIndent()
        val parsed = AssetRuleLoader.parseAdPatternsFile(ByteArrayInputStream(patternsText.toByteArray()))
        assertEquals(1, parsed.regexPatterns.size)
        assertTrue("dns.quad9.net" in parsed.dohDomains)
        assertTrue("omtrdc.net" in parsed.cnameRoots)
        assertEquals(1, parsed.cidrRanges.size)
        assertTrue("appspot.com" in parsed.phishingDomains)

        val trackerJson = """
            {
              "app-measurement.com": { "company": "Google Analytics", "category": "Analytics" },
              "graph.facebook.com": { "company": "Meta", "category": "Fingerprinting" },
              "log.byteoversea.com": { "company": "ByteDance", "category": "Telemetry" }
            }
        """.trimIndent()
        val companies = AssetRuleLoader.parseTrackerCompaniesJson(ByteArrayInputStream(trackerJson.toByteArray()))
        val bundle = LocalRuleBundle(trackerCompanies = companies)
        val metaAttr = bundle.lookupAttribution("edge.graph.facebook.com")
        assertNotNull(metaAttr)
        assertEquals("Meta", metaAttr!!.company)
        assertEquals("Fingerprinting", metaAttr.category)

        val defaultRule = AppRuleEntity(packageName = "com.demo.app", appName = "Demo")
        assertTrue(defaultRule.allowWifi)
        assertTrue(defaultRule.allowMobileData)
        assertFalse(defaultRule.blockWhenScreenOff)
        assertFalse(defaultRule.isQuarantined)
    }

    @Test
    fun `traffic log exporter builds valid csv and libpcap binary`() {
        val logs = listOf(
            TrafficLogEntity(
                id = 1L,
                timestamp = 1700000000000L,
                appName = "Sample App",
                packageName = "com.sample.app",
                domain = "ads.inmobi.com",
                queryType = "A",
                isBlocked = true,
                blockReason = BlockReason.HOST_BLOCK.name,
                companyName = "InMobi",
                trackerCategory = "Ad Network"
            )
        )
        val csv = TrafficLogExporter.buildCsvContent(logs)
        assertTrue(csv.contains("id,timestamp_epoch_ms,timestamp_iso,app_name,package_name,domain,query_type,is_blocked,block_reason,company_name,tracker_category"))
        assertTrue(csv.contains("\"ads.inmobi.com\""))
        assertTrue(csv.contains("\"HOST_BLOCK\""))
        assertTrue(csv.contains("\"InMobi\""))
        assertTrue(csv.contains("\"Ad Network\""))

        val pcap = TrafficLogExporter.buildPcapBytes(logs)
        assertTrue(pcap.size > 24 + 16)
        val magic = ByteBuffer.wrap(pcap, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals(0xA1B2C3D4.toInt(), magic)
    }

    @Test
    fun `link sanitizer strips tracking params, unwraps redirects, and handles punctuation`() {
        val dirty = "Check this out https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&si=track123&utm_source=share&fbclid=abc999)."
        val result = LinkSanitizerEngine.sanitizeTextOrUrl(dirty)

        assertNotNull(result)
        assertEquals("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s", result!!.cleanUrl)
        assertTrue(result.strippedParams.containsAll(listOf("si", "utm_source", "fbclid")))

        val redirectUrl = "https://www.google.com/url?q=https%3A%2F%2Fl.instagram.com%2F%3Fu%3Dhttps%253A%252F%252Fexample.com%252Fitem%253Fid%253D99%2526bqrl%253D77%2526igsh%253Dabc%2526utm_medium%253Dsocial&sa=U&ved=2ah"
        val unwrapped = LinkSanitizerEngine.sanitizeTextOrUrl(redirectUrl)
        assertNotNull(unwrapped)
        assertEquals("https://example.com/item?id=99", unwrapped!!.cleanUrl)
        assertTrue(unwrapped.strippedParams.containsAll(listOf("redirect_wrapper", "bqrl", "igsh", "utm_medium")))

        val unicodeUrl = "https://shop.example/search?keywords=phone&utm_source=ig&q=café"
        val sanitizedUnicode = LinkSanitizerEngine.sanitizeTextOrUrl(unicodeUrl)
        assertNotNull(sanitizedUnicode)
        assertTrue(sanitizedUnicode!!.cleanUrl.contains("keywords=phone"))
        assertFalse(sanitizedUnicode.cleanUrl.contains("utm_source"))
    }

    @Test
    fun `ephemeral tun subnet randomizes away from legacy fingerprints and produces valid addresses`() {
        val seenV4 = mutableSetOf<String>()
        val seenV6 = mutableSetOf<String>()
        repeat(12) {
            val cfg = TunSubnetConfig.generateEphemeral()
            assertNotEquals("10.111.222.1", cfg.tunIpv4)
            assertNotEquals("10.111.222.2", cfg.dnsIpv4)
            assertNotEquals("fd00:111:222::1", cfg.tunIpv6)
            assertNotEquals("fd00:111:222::2", cfg.dnsIpv6)
            assertEquals(30, cfg.ipv4PrefixLength)
            assertEquals(126, cfg.ipv6PrefixLength)
            assertEquals(4, InetAddress.getByName(cfg.tunIpv4).address.size)
            assertEquals(4, InetAddress.getByName(cfg.dnsIpv4).address.size)
            assertEquals(16, InetAddress.getByName(cfg.tunIpv6).address.size)
            assertEquals(16, InetAddress.getByName(cfg.dnsIpv6).address.size)
            seenV4.add(cfg.tunIpv4)
            seenV6.add(cfg.tunIpv6)
        }
        assertTrue(seenV4.size >= 8)
        assertTrue(seenV6.size >= 8)
    }

    @Test
    fun `stun detector identifies standard ports and rfc 5389 magic cookie while ignoring quic`() {
        assertTrue(StunPacketDetector.isStunPort(3478))
        assertTrue(StunPacketDetector.isStunPort(5349))
        assertTrue(StunPacketDetector.isStunPort(19302))
        assertFalse(StunPacketDetector.isStunPort(443))

        // Arbitrary UDP port with RFC 5389 STUN Binding Request Magic Cookie 0x2112A442
        val stunPacket = ByteArray(20 + 8 + 20)
        stunPacket[0] = 0x45
        stunPacket[9] = DnsPacketParser.PROTO_UDP.toByte()
        stunPacket[28] = 0x00; stunPacket[29] = 0x01 // Binding request
        stunPacket[32] = 0x21; stunPacket[33] = 0x12; stunPacket[34] = 0xA4.toByte(); stunPacket[35] = 0x42
        assertTrue(StunPacketDetector.isStunPacket(54321, stunPacket, stunPacket.size, 20))

        // QUIC Initial-like UDP/443 packet without STUN magic cookie
        val quicPacket = ByteArray(20 + 8 + 64)
        quicPacket[0] = 0x45
        quicPacket[9] = DnsPacketParser.PROTO_UDP.toByte()
        quicPacket[28] = 0xC0.toByte()
        assertFalse(StunPacketDetector.isStunPacket(443, quicPacket, quicPacket.size, 20))
    }

    @Test
    fun `socks5 wire codec builds valid greetings, ipv4 and ipv6 connect requests, and orbot exclusion`() {
        val greeting = Socks5WireCodec.buildGreeting()
        assertEquals(3, greeting.size)
        assertTrue(Socks5WireCodec.isGreetingAccepted(byteArrayOf(0x05, 0x00), 2))
        assertFalse(Socks5WireCodec.isGreetingAccepted(byteArrayOf(0x05, 0xFF.toByte()), 2))

        val req4 = Socks5WireCodec.buildConnectRequest(byteArrayOf(1, 1, 1, 1), 443)
        assertEquals(10, req4.size)
        assertEquals(0x01, req4[3].toInt() and 0xFF)
        assertEquals(0x01, req4[8].toInt() and 0xFF)
        assertEquals(0xBB, req4[9].toInt() and 0xFF)

        val v6Addr = InetAddress.getByName("2606:4700:4700::1111").address
        val req6 = Socks5WireCodec.buildConnectRequest(v6Addr, 53)
        assertEquals(22, req6.size)
        assertEquals(0x04, req6[3].toInt() and 0xFF)
        assertEquals(53, req6[21].toInt() and 0xFF)

        assertEquals(10, Socks5WireCodec.expectedConnectReplyLength(byteArrayOf(5, 0, 0, 1), 4))
        assertEquals(22, Socks5WireCodec.expectedConnectReplyLength(byteArrayOf(5, 0, 0, 4), 4))
        assertEquals(15, Socks5WireCodec.expectedConnectReplyLength(byteArrayOf(5, 0, 0, 3, 8), 5))
        assertTrue(Socks5WireCodec.isConnectSucceeded(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0), 10))
        assertFalse(Socks5WireCodec.isConnectSucceeded(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0), 10))

        val orbotPolicy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = "com.leakcordon.firewall",
            appRules = emptyList(),
            allowlistPackages = emptySet(),
            settings = FirewallSettings(socks5ProxyEnabled = true),
            networkType = com.example.engine.NetworkTransportType.MOBILE,
            isScreenOff = false
        )
        assertTrue("org.torproject.android" in orbotPolicy.disallowedPackages)
        assertTrue("org.torproject.torbrowser" in orbotPolicy.disallowedPackages)
    }

    @Test
    fun `expanded turtlecute and core adblock assets block 95 percent plus without breaking s3 buckets`() {
        val assetDir = listOf(File("src/main/assets"), File("app/src/main/assets"))
            .firstOrNull { it.isDirectory }
        assertNotNull("Expected src/main/assets directory for bundle verification", assetDir)

        val hosts = File(assetDir!!, "blocklist_hosts.txt").inputStream().use(AssetRuleLoader::parseHostsFile)
        val oem = File(assetDir, "oem_telemetry_hosts.txt").inputStream().use(AssetRuleLoader::parseHostsFile)
        val companies = File(assetDir, "tracker_companies.json").inputStream().use(AssetRuleLoader::parseTrackerCompaniesJson)
        val patterns = File(assetDir, "ad_patterns.txt").inputStream().use(AssetRuleLoader::parseAdPatternsFile)
        val whitelist = File(assetDir, "essential_whitelist.txt").inputStream().use(AssetRuleLoader::parseDomainLines)

        val engine = RuleEngine(
            LocalRuleBundle(
                essentialWhitelist = whitelist,
                blockedHosts = hosts,
                oemTelemetryHosts = oem,
                trackerCompanies = companies,
                regexAdPatterns = patterns.regexPatterns,
                dohLeakDomains = patterns.dohDomains,
                cnameCloakRoots = patterns.cnameRoots,
                cidrAdRanges = patterns.cidrRanges,
                phishingDomains = patterns.phishingDomains
            ),
            oemTelemetryEnabledInitial = true
        )

        val turtlecuteAndCoreDomains = listOf(
            "adtago.s3.amazonaws.com", "analyticsengine.s3.amazonaws.com", "analytics.s3.amazonaws.com",
            "advice-ads.s3.amazonaws.com", "static.media.net", "media.net", "pagead2.googleadservices.com",
            "adc3-launch.adcolony.com", "events3alt.adcolony.com", "freshmarketer.com",
            "claritybt.freshmarketer.com", "fwtracks.freshmarketer.com", "stats.wp.com", "pixel.wp.com",
            "app.getsentry.com", "sentry.io", "analytics.pointdrive.linkedin.com", "px.ads.linkedin.com",
            "events.reddit.com", "events.redditmedia.com", "appmetrica.yandex.ru", "adfstat.yandex.ru",
            "metrika.yandex.ru", "adfox.yandex.ru", "bdapi-ads.realmemobile.com", "bdapi-in-ads.realmemobile.com",
            "iot-eu-logser.realme.com", "iot-logser.realme.com", "data.mistat.xiaomi.com",
            "data.mistat.india.xiaomi.com", "api.ad.xiaomi.com", "tracking.rus.miui.com", "click.oneplus.cn",
            "open.oneplus.net", "metrics.data.hicloud.com", "logservice.hicloud.com", "samsungads.com",
            "smetrics.samsung.com", "nmetrics.samsung.com", "analytics.yahoo.com", "geo.yahoo.com",
            "udcm.yahoo.com", "analytics.query.yahoo.com", "partnerads.ysm.yahoo.com", "log.fc.yahoo.com",
            "ads.yahoo.com", "gemini.yahoo.com", "adtech.yahooinc.com", "static.ads-twitter.com",
            "ads-api.twitter.com", "analytics.twitter.com", "log.pinterest.com", "trk.pinterest.com",
            "ads.pinterest.com", "iadsdk.apple.com", "metrics.mzstatic.com", "metrics.icloud.com",
            "api-adservices.apple.com", "books-analytics-events.apple.com", "weather-analytics-events.apple.com",
            "notes-analytics-events.apple.com", "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
            "adservice.google.com", "adservice.google.co.in", "googleads.g.doubleclick.net",
            "stats.g.doubleclick.net", "cm.g.doubleclick.net", "ad.doubleclick.net", "pubads.g.doubleclick.net",
            "securepubads.g.doubleclick.net", "www.google-analytics.com", "ssl.google-analytics.com",
            "analytics.google.com", "googletagmanager.com", "www.googletagmanager.com", "googletagservices.com",
            "firebase-settings.crashlytics.com", "app-measurement.com", "pixel.facebook.com", "an.facebook.com",
            "connect.facebook.net", "graph.instagram.com", "logging.instagram.com", "log.byteoversea.com",
            "analytics.tiktok.com", "ads-api.tiktok.com", "business-api.tiktok.com", "mon.byteoversea.com",
            "bat.bing.com", "c.bing.com", "clarity.ms", "www.clarity.ms", "vortex.data.microsoft.com",
            "settings-win.data.microsoft.com", "mobile.events.data.microsoft.com", "aax.amazon-adsystem.com",
            "c.amazon-adsystem.com", "s.amazon-adsystem.com", "mads.amazon-adsystem.com", "app.adjust.com",
            "analytics.adjust.com", "launches.appsflyer.com", "t.appsflyer.com", "events.appsflyer.com",
            "ads.unity3d.com", "auction.unityads.unity3d.com", "webview.unityads.unity3d.com",
            "d.applovin.com", "rt.applovin.com", "ms.applovin.com", "init.supersonicads.com",
            "outcome-ssp.supersonicads.com", "ads.inmobi.com", "api.w.inmobi.com", "adserver.adtech.de",
            "cdn.taboola.com", "trc.taboola.com", "widgets.outbrain.com", "log.outbrainimg.com",
            "criteo.com", "static.criteo.net", "bidder.criteo.com", "rubiconproject.com",
            "fastlane.rubiconproject.com", "adnxs.com", "ib.adnxs.com", "pubmatic.com", "ads.pubmatic.com",
            "openx.net", "rtb.openx.net", "casalemedia.com", "as-sec.casalemedia.com",
            "scorecardresearch.com", "sb.scorecardresearch.com", "quantserve.com", "pixel.quantserve.com",
            "hotjar.com", "static.hotjar.com", "script.hotjar.com", "vars.hotjar.com",
            "api.mixpanel.com", "cdn.mxpnl.com", "api.segment.io", "cdn.segment.com"
        )

        val unblocked = turtlecuteAndCoreDomains.filter { !engine.evaluateDomain(it, strictMode = true).blocked }
        assertTrue("Expected all Turtlecute/Core domains blocked, missed: $unblocked", unblocked.isEmpty())

        // Legitimate generic S3 bucket and malformed "api" safety checks
        assertFalse(engine.evaluateDomain("mybucket.s3.amazonaws.com", strictMode = true).blocked)
        assertFalse(engine.evaluateDomain("api.github.com", strictMode = true).blocked)

        // Check parent attribution for newly added Turtlecute and extended domains
        assertEquals("Amazon S3 Ads", engine.evaluateDomain("adtago.s3.amazonaws.com").companyName)
        assertEquals("Yandex", engine.evaluateDomain("appmetrica.yandex.ru").companyName)
        assertEquals("X / Twitter", engine.evaluateDomain("static.ads-twitter.com").companyName)
        assertEquals("Apple", engine.evaluateDomain("metrics.mzstatic.com").companyName)

        val extendedNewAdditions = listOf(
            "advertising-api-eu.amazon.com" to "Amazon Ads",
            "cloudflareinsights.com" to "Cloudflare",
            "browser-intake-datadoghq.com" to "Datadog",
            "cdn.cookielaw.org" to "OneTrust",
            "coinimp.com" to "CoinIMP",
            "match.adsrvr.org" to "The Trade Desk",
            "cs.luckyorange.net" to "Lucky Orange",
            "browser.events.data.microsoft.com" to "Microsoft",
            "cdn.onesignal.com" to "OneSignal"
        )
        extendedNewAdditions.forEach { (host, expectedCompany) ->
            val v = engine.evaluateDomain(host, strictMode = true)
            assertTrue("Expected extended blocklist host $host to be blocked", v.blocked)
            assertEquals("Expected company attribution for $host", expectedCompany, v.companyName)
        }
    }

    private fun buildMinimalTlsClientHello(sniHost: String): ByteArray {
        val hostBytes = sniHost.toByteArray(StandardCharsets.US_ASCII)
        val serverNameEntryLen = 3 + hostBytes.size
        val sniExtData = ByteArrayOutputStream()
        sniExtData.write((serverNameEntryLen ushr 8) and 0xFF)
        sniExtData.write(serverNameEntryLen and 0xFF)
        sniExtData.write(0x00) // host_name
        sniExtData.write((hostBytes.size ushr 8) and 0xFF)
        sniExtData.write(hostBytes.size and 0xFF)
        sniExtData.write(hostBytes)
        val sniPayload = sniExtData.toByteArray()

        val extensions = ByteArrayOutputStream()
        extensions.write(0x00); extensions.write(0x00) // SNI extension type
        extensions.write((sniPayload.size ushr 8) and 0xFF)
        extensions.write(sniPayload.size and 0xFF)
        extensions.write(sniPayload)
        val extBytes = extensions.toByteArray()

        val body = ByteArrayOutputStream()
        body.write(0x03); body.write(0x03) // TLS 1.2 legacy version
        repeat(32) { body.write(it) } // Random
        body.write(0x00) // Session ID len = 0
        body.write(0x00); body.write(0x02); body.write(0x13); body.write(0x01) // Cipher suite
        body.write(0x01); body.write(0x00) // Compression methods
        body.write((extBytes.size ushr 8) and 0xFF)
        body.write(extBytes.size and 0xFF)
        body.write(extBytes)
        val bodyBytes = body.toByteArray()

        val hsLen = bodyBytes.size
        val out = ByteArrayOutputStream()
        val recLen = 4 + hsLen
        out.write(0x16) // Handshake
        out.write(0x03); out.write(0x01) // TLS 1.0 record version
        out.write((recLen ushr 8) and 0xFF)
        out.write(recLen and 0xFF)
        out.write(0x01) // ClientHello
        out.write((hsLen ushr 16) and 0xFF)
        out.write((hsLen ushr 8) and 0xFF)
        out.write(hsLen and 0xFF)
        out.write(bodyBytes)
        return out.toByteArray()
    }

    private fun buildMockCnameResponse(qname: String, cnameTarget: String): ByteArray {
        fun encodeName(name: String): ByteArray {
            val out = ByteArrayOutputStream()
            name.split('.').forEach { part ->
                val b = part.toByteArray(StandardCharsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
            out.write(0)
            return out.toByteArray()
        }

        val bos = ByteArrayOutputStream()
        bos.write(0x12); bos.write(0x34) // TxID
        bos.write(0x81); bos.write(0x80) // Response
        bos.write(0x00); bos.write(0x01) // QDCOUNT=1
        bos.write(0x00); bos.write(0x01) // ANCOUNT=1
        bos.write(0x00); bos.write(0x00)
        bos.write(0x00); bos.write(0x00)
        bos.write(encodeName(qname))
        bos.write(0x00); bos.write(0x01) // QTYPE=A
        bos.write(0x00); bos.write(0x01) // QCLASS=IN

        // Answer RR
        bos.write(0xC0); bos.write(0x0C) // pointer to question name
        bos.write(0x00); bos.write(0x05) // TYPE=CNAME
        bos.write(0x00); bos.write(0x01) // CLASS=IN
        bos.write(0x00); bos.write(0x00); bos.write(0x00); bos.write(60) // TTL=60
        val rdata = encodeName(cnameTarget)
        bos.write(0x00); bos.write(rdata.size)
        bos.write(rdata)
        return bos.toByteArray()
    }

    @Test
    fun `filter list parser normalizes plain, hosts, and adblock syntaxes while skipping invalid lines`() {
        assertEquals("ads.tracker.com", FilterListParser.parseDomainLine("ads.tracker.com"))
        assertEquals("telemetry.example.org", FilterListParser.parseDomainLine("0.0.0.0 telemetry.example.org # inline"))
        assertEquals("legacy.ads.net", FilterListParser.parseDomainLine("127.0.0.1   legacy.ads.net"))
        assertEquals("metrics.vendor.io", FilterListParser.parseDomainLine("||Metrics.Vendor.IO^"))
        assertEquals("beacon.shop.co", FilterListParser.parseDomainLine("||beacon.shop.co^${'$'}third-party,important"))

        assertNull(FilterListParser.parseDomainLine("# comment line"))
        assertNull(FilterListParser.parseDomainLine("! Title: OISD"))
        assertNull(FilterListParser.parseDomainLine("@@||allowlist.example.com^"))
        assertNull(FilterListParser.parseDomainLine("example.com##.ad-banner"))
        assertNull(FilterListParser.parseDomainLine("0.0.0.0 localhost"))
        assertNull(FilterListParser.parseDomainLine("::1 ip6-localhost"))
    }

    @Test
    fun `mapped domain store compiles deduplicates and queries thousands of domains off-heap`() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "lc_store_${System.nanoTime()}")
        try {
            val feedA = File(tempDir, "feed_a.domains").apply {
                parentFile.mkdirs()
                bufferedWriter().use { w ->
                    for (i in 0 until 2000) {
                        w.write("tracker-$i.example.net")
                        w.newLine()
                    }
                    w.write("shared-cloak.analytics.io")
                    w.newLine()
                }
            }
            val feedB = File(tempDir, "feed_b.domains").apply {
                bufferedWriter().use { w ->
                    w.write("shared-cloak.analytics.io")
                    w.newLine()
                    w.write("cloaked-cdn.metrics.org")
                    w.newLine()
                    for (i in 0 until 600) {
                        w.write("adnode-$i.partner.co")
                        w.newLine()
                    }
                }
            }

            MappedDomainStore(tempDir).use { store ->
                val uniqueCount = store.compileFromFiles(listOf(feedA, feedB))
                assertEquals(2602, uniqueCount)
                assertEquals(2602, store.domainCount)
                assertEquals("tracker-1499.example.net", store.findMatchingDomain("deep.sub.tracker-1499.example.net"))
                assertEquals("cloaked-cdn.metrics.org", store.findMatchingDomain("edge.cloaked-cdn.metrics.org"))
                assertNull(store.findMatchingDomain("safe-api.github.com"))

                val engine = RuleEngine(LocalRuleBundle(), mappedDomainStore = store)
                val v = engine.evaluateDomain("pixel.adnode-42.partner.co")
                assertTrue(v.blocked)
                assertEquals(BlockReason.HOST_BLOCK, v.blockReason)
                assertEquals("filter:adnode-42.partner.co", v.matchedRule)
            }

            // Re-open existing compiled_filter_lists.bin without recompiling
            MappedDomainStore(tempDir).use { reopened ->
                assertEquals(2602, reopened.domainCount)
                assertEquals("shared-cloak.analytics.io", reopened.findMatchingDomain("sub.shared-cloak.analytics.io"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `multi-hop cname uncloaking follows full chain and rewrites blocked ipv4 and ipv6 responses`() {
        fun encodeName(name: String): ByteArray {
            val out = ByteArrayOutputStream()
            name.split('.').forEach { part ->
                val b = part.toByteArray(StandardCharsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
            out.write(0)
            return out.toByteArray()
        }

        // Build QNAME=metrics.shop.com -> CNAME edge.firstparty.net -> CNAME final.remote-cloak.net -> A 1.2.3.4
        val bos = ByteArrayOutputStream()
        bos.write(0x55); bos.write(0x66) // TxID
        bos.write(0x81); bos.write(0x80) // Response
        bos.write(0x00); bos.write(0x01) // QDCOUNT=1
        bos.write(0x00); bos.write(0x03) // ANCOUNT=3
        bos.write(0x00); bos.write(0x00)
        bos.write(0x00); bos.write(0x00)
        bos.write(encodeName("metrics.shop.com")) // offset 12
        bos.write(0x00); bos.write(0x01) // A
        bos.write(0x00); bos.write(0x01) // IN

        // RR1: pointer 0xC00C -> CNAME edge.firstparty.net
        bos.write(0xC0); bos.write(0x0C)
        bos.write(0x00); bos.write(0x05)
        bos.write(0x00); bos.write(0x01)
        bos.write(0x00); bos.write(0x00); bos.write(0x00); bos.write(60)
        val hop1Offset = bos.size() + 2
        val rdata1 = encodeName("edge.firstparty.net")
        bos.write(0x00); bos.write(rdata1.size)
        bos.write(rdata1)

        // RR2: pointer to hop1Offset -> CNAME final.remote-cloak.net
        bos.write(0xC0 or ((hop1Offset ushr 8) and 0x3F))
        bos.write(hop1Offset and 0xFF)
        bos.write(0x00); bos.write(0x05)
        bos.write(0x00); bos.write(0x01)
        bos.write(0x00); bos.write(0x00); bos.write(0x00); bos.write(60)
        val hop2Offset = bos.size() + 2
        val rdata2 = encodeName("final.remote-cloak.net")
        bos.write(0x00); bos.write(rdata2.size)
        bos.write(rdata2)

        // RR3: A record for hop2Offset
        bos.write(0xC0 or ((hop2Offset ushr 8) and 0x3F))
        bos.write(hop2Offset and 0xFF)
        bos.write(0x00); bos.write(0x01)
        bos.write(0x00); bos.write(0x01)
        bos.write(0x00); bos.write(0x00); bos.write(0x00); bos.write(60)
        bos.write(0x00); bos.write(0x04)
        bos.write(1); bos.write(2); bos.write(3); bos.write(4)

        val chain = DnsPacketParser.extractCnameChain(bos.toByteArray())
        assertEquals(listOf("edge.firstparty.net", "final.remote-cloak.net"), chain)

        val tempDir = File(System.getProperty("java.io.tmpdir"), "lc_cname_${System.nanoTime()}")
        try {
            val feed = File(tempDir, "cname.domains").apply {
                parentFile.mkdirs()
                writeText("remote-cloak.net\n")
            }
            MappedDomainStore(tempDir).use { store ->
                store.compileFromFiles(listOf(feed))
                val engine = RuleEngine(LocalRuleBundle(), mappedDomainStore = store)
                val verdict = engine.evaluateCnameTargets("metrics.shop.com", chain)
                assertTrue(verdict.blocked)
                assertEquals(BlockReason.CNAME_CLOAK, verdict.blockReason)
                assertTrue(verdict.matchedRule!!.contains("final.remote-cloak.net"))
            }
        } finally {
            tempDir.deleteRecursively()
        }

        // Verify rewriteDnsResponseAsBlocked emits 0.0.0.0 for A and :: for AAAA with TTL=60
        val parsedV6 = DnsPacketParser.parseDnsQuery(
            DnsPacketParser.buildTestIpv6UdpDnsQuery("metrics.shop.com", qType = 28),
            DnsPacketParser.buildTestIpv6UdpDnsQuery("metrics.shop.com", qType = 28).size
        )!!
        val rewrittenV6 = DnsPacketParser.rewriteDnsResponseAsBlocked(parsedV6, zeroIpAnswer = true)
        assertEquals(6, (rewrittenV6[0].toInt() ushr 4) and 0x0F)
        // Last 16 bytes of AAAA answer must be :: (all zeros)
        for (i in rewrittenV6.size - 16 until rewrittenV6.size) {
            assertEquals(0, rewrittenV6[i].toInt() and 0xFF)
        }
    }

    @Test
    fun `ipv6 parity handles extension headers, ipv6 cidr ad ranges, doh ips, dot 853, and stun`() {
        val engine = RuleEngine(LocalRuleBundle())

        // 1. IPv6 CIDR ad range + DoH bypass IP + DoT 853
        val v6CidrHit = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("2001:db8:ad::42").address,
            destIpString = "2001:db8:ad::42",
            destPort = 443
        )
        assertNotNull(v6CidrHit)
        assertEquals(BlockReason.IP_AD_RANGE, v6CidrHit!!.blockReason)

        val v6DohHit = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("2606:4700:4700::1111").address,
            destIpString = "2606:4700:4700::1111",
            destPort = 443
        )
        assertNotNull(v6DohHit)
        assertEquals(BlockReason.DOH_LEAK, v6DohHit!!.blockReason)

        val v6DotHit = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("2001:db8:1::9").address,
            destIpString = "2001:db8:1::9",
            destPort = 853
        )
        assertNotNull(v6DotHit)
        assertEquals(BlockReason.DOH_LEAK, v6DotHit!!.blockReason)

        // 2. IPv6 packet with Hop-by-Hop extension header (NextHdr=0 -> 8 bytes -> NextHdr=17 UDP) carrying STUN cookie
        val udpAndStunLen = 8 + 20
        val payloadLen = 8 + udpAndStunLen // 8B Hop-by-Hop + 28B UDP/STUN
        val pkt = ByteArray(40 + payloadLen)
        pkt[0] = 0x60
        pkt[4] = ((payloadLen ushr 8) and 0xFF).toByte()
        pkt[5] = (payloadLen and 0xFF).toByte()
        pkt[6] = 0 // Hop-by-Hop Option header
        pkt[7] = 64
        pkt[40] = DnsPacketParser.PROTO_UDP.toByte() // nextHeader = UDP
        pkt[41] = 0 // length = (0+1)*8 = 8 bytes
        pkt[48] = 0xD0.toByte(); pkt[49] = 0x01 // srcPort
        pkt[50] = 0x0D; pkt[51] = 0x96.toByte() // dstPort 3478
        pkt[52] = 0x00; pkt[53] = 28 // UDP len
        pkt[56] = 0x00; pkt[57] = 0x01 // STUN binding request
        pkt[60] = 0x21; pkt[61] = 0x12; pkt[62] = 0xA4.toByte(); pkt[63] = 0x42 // STUN magic cookie

        val hdr = DnsPacketParser.extractIpHeader(pkt, pkt.size)
        assertNotNull(hdr)
        assertEquals(6, hdr!!.ipVersion)
        assertEquals(DnsPacketParser.PROTO_UDP, hdr.protocol)
        assertEquals(48, hdr.headerLength)
        assertEquals(3478, hdr.destPort)
        assertTrue(StunPacketDetector.isStunPacket(hdr.destPort, pkt, pkt.size, hdr.headerLength))
    }

    @Test
    fun `config backup manager round-trips complete firewall configuration json offline`() {
        val original = LeakCordonBackupConfig(
            schemaVersion = 1,
            exportedAt = 1777777777000L,
            settings = FirewallSettings(
                protectionMode = ProtectionMode.STRICT_LOCKDOWN,
                bankingAutoBypass = true,
                strictTrackerBlocking = true,
                screenOffLockdownEnabled = true,
                blockDoHBypassEnabled = true,
                blockWebRtcStunEnabled = false,
                startOnBoot = true,
                oemTelemetryBlockingEnabled = false,
                socks5ProxyEnabled = true,
                socks5Host = "127.0.0.1",
                socks5Port = 9150,
                dnsUpstreamMode = DnsUpstreamMode.CUSTOM_DOT,
                customDotHostname = "dns.nextdns.io"
            ),
            customDomainRules = listOf(
                CustomDomainRuleEntity("*.metrics.example.com", "BLOCK", "Custom", 1000L),
                CustomDomainRuleEntity("regex:^promo-[0-9]+\\.shop\\.net$", "ALLOW", "Custom", 2000L)
            ),
            filterLists = listOf(
                FilterListEntity("hagezi_multi_pro", "HaGeZi Multi PRO", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt", isEnabled = true, isBuiltIn = true),
                FilterListEntity("custom_1", "Personal Feed", "https://example.org/hosts.txt", isEnabled = false, isBuiltIn = false)
            ),
            appRules = listOf(
                AppRuleEntity(
                    packageName = "com.example.chat",
                    appName = "Chat \"App\"",
                    isBypassedForBanking = false,
                    isInternetBlocked = false,
                    isAdBlockEnabled = true,
                    allowWifi = true,
                    allowMobileData = false,
                    blockWhenScreenOff = true,
                    isQuarantined = false
                )
            )
        )

        val json = ConfigBackupManager.serializeConfigJson(original)
        val parsed = ConfigBackupManager.parseConfigJson(json).getOrThrow()

        assertEquals(ProtectionMode.STRICT_LOCKDOWN, parsed.settings.protectionMode)
        assertFalse(parsed.settings.blockWebRtcStunEnabled)
        assertFalse(parsed.settings.oemTelemetryBlockingEnabled)
        assertTrue(parsed.settings.socks5ProxyEnabled)
        assertEquals(9150, parsed.settings.socks5Port)
        assertEquals(DnsUpstreamMode.CUSTOM_DOT, parsed.settings.dnsUpstreamMode)
        assertEquals("dns.nextdns.io", parsed.settings.customDotHostname)
        assertEquals(2, parsed.customDomainRules.size)
        assertEquals("*.metrics.example.com", parsed.customDomainRules[0].domain)
        assertEquals("ALLOW", parsed.customDomainRules[1].ruleType)
        assertEquals(2, parsed.filterLists.size)
        assertEquals("Personal Feed", parsed.filterLists[1].name)
        assertEquals(1, parsed.appRules.size)
        assertEquals("Chat \"App\"", parsed.appRules[0].appName)
        assertFalse(parsed.appRules[0].allowMobileData)
        assertTrue(parsed.appRules[0].blockWhenScreenOff)
    }

    @Test
    fun `private dns integration allows authorized port 853 while blocking unauthorized dot and doh`() {
        val engine = RuleEngine(LocalRuleBundle())
        val authorizedGoogleDnsIps = listOf(
            InetAddress.getByName("8.8.8.8").address,
            InetAddress.getByName("2001:4860:4860::8888").address
        )

        // Android OS Private DNS probe to dns.google:853 (IPv4 & IPv6) must be allowed
        assertNull(
            engine.evaluateDestinationIp(
                destIpBytes = InetAddress.getByName("8.8.8.8").address,
                destIpString = "8.8.8.8",
                destPort = 853,
                blockPublicDnsBypass = true,
                allowedDotServerIpBytes = authorizedGoogleDnsIps
            )
        )
        assertNull(
            engine.evaluateDestinationIp(
                destIpBytes = InetAddress.getByName("2001:4860:4860::8888").address,
                destIpString = "2001:4860:4860::8888",
                destPort = 853,
                blockPublicDnsBypass = true,
                allowedDotServerIpBytes = authorizedGoogleDnsIps
            )
        )

        // Direct DoH (port 443) to 8.8.8.8 is still blocked!
        val dohAttempt = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("8.8.8.8").address,
            destIpString = "8.8.8.8",
            destPort = 443,
            blockPublicDnsBypass = true,
            allowedDotServerIpBytes = authorizedGoogleDnsIps
        )
        assertNotNull(dohAttempt)
        assertEquals(BlockReason.DOH_LEAK, dohAttempt!!.blockReason)

        // Unauthorized third-party DoT server (1.1.1.1:853) is still blocked when system Private DNS is dns.google
        val thirdPartyDot = engine.evaluateDestinationIp(
            destIpBytes = InetAddress.getByName("1.1.1.1").address,
            destIpString = "1.1.1.1",
            destPort = 853,
            blockPublicDnsBypass = true,
            allowedDotServerIpBytes = authorizedGoogleDnsIps
        )
        assertNotNull(thirdPartyDot)
        assertEquals(BlockReason.DOH_LEAK, thirdPartyDot!!.blockReason)
    }

    @Test
    fun `system dns upstream planner and rfc 7858 dot framing work accurately`() {
        val sysPrivateSnap = SystemDnsSnapshot(
            isPrivateDnsActive = true,
            privateDnsServerName = "dns.google",
            systemDnsServers = listOf("192.168.1.1"),
            resolvedPrivateDnsIps = listOf("8.8.8.8", "2001:4860:4860::8888")
        )
        val autoPrivatePlan = SystemDnsDetector.resolveUpstreamPlan(
            settings = FirewallSettings(dnsUpstreamMode = DnsUpstreamMode.AUTO_SYSTEM),
            systemSnapshot = sysPrivateSnap
        )
        assertTrue(autoPrivatePlan is DnsUpstreamPlan.DoT)
        autoPrivatePlan as DnsUpstreamPlan.DoT
        assertEquals("dns.google", autoPrivatePlan.sniHostname)
        assertTrue("8.8.8.8" in autoPrivatePlan.candidateIps)
        assertEquals(listOf("192.168.1.1"), autoPrivatePlan.fallbackPlainDnsIps)

        // Plain ISP DNS fallback when Private DNS hostname is absent
        val plainSnap = SystemDnsSnapshot(
            isPrivateDnsActive = false,
            privateDnsServerName = null,
            systemDnsServers = listOf("192.168.1.1", "fe80::1")
        )
        val autoPlainPlan = SystemDnsDetector.resolveUpstreamPlan(
            settings = FirewallSettings(dnsUpstreamMode = DnsUpstreamMode.AUTO_SYSTEM),
            systemSnapshot = plainSnap
        )
        assertTrue(autoPlainPlan is DnsUpstreamPlan.PlainUdp)
        assertEquals(listOf("192.168.1.1", "fe80::1"), (autoPlainPlan as DnsUpstreamPlan.PlainUdp).servers)

        // Cloudflare / Quad9 / Custom DoT sanitization
        val cfPlan = SystemDnsDetector.resolveUpstreamPlan(
            settings = FirewallSettings(dnsUpstreamMode = DnsUpstreamMode.CLOUDFLARE),
            systemSnapshot = plainSnap
        ) as DnsUpstreamPlan.DoT
        assertEquals("one.one.one.one", cfPlan.sniHostname)
        assertTrue("1.1.1.1" in cfPlan.candidateIps)

        val customPlan = SystemDnsDetector.resolveUpstreamPlan(
            settings = FirewallSettings(
                dnsUpstreamMode = DnsUpstreamMode.CUSTOM_DOT,
                customDotHostname = "tls://abc123.dns.nextdns.io:853/"
            ),
            systemSnapshot = plainSnap
        ) as DnsUpstreamPlan.DoT
        assertEquals("abc123.dns.nextdns.io", customPlan.sniHostname)
        assertTrue("45.90.28.0" in customPlan.candidateIps)

        // Verify RFC 7858 2-byte big-endian DoT framing + IP preference ordering
        val rawQuery = DnsPacketParser.buildTestIpv4UdpDnsQuery("example.com").let { it.copyOfRange(28, it.size) }
        val framed = DnsOverTlsForwarder.encodeLengthPrefixedQuery(rawQuery)
        assertEquals(rawQuery.size + 2, framed.size)
        val encodedLen = ((framed[0].toInt() and 0xFF) shl 8) or (framed[1].toInt() and 0xFF)
        assertEquals(rawQuery.size, encodedLen)

        val decoded = DnsOverTlsForwarder.readLengthPrefixedResponse(ByteArrayInputStream(framed))
        assertNotNull(decoded)
        assertTrue(decoded!!.contentEquals(rawQuery))

        val v6First = DnsOverTlsForwarder.orderCandidateIps(listOf("1.1.1.1", "2606:4700:4700::1111"), preferIpv6 = true)
        assertEquals(listOf("2606:4700:4700::1111", "1.1.1.1"), v6First)
        val v4First = DnsOverTlsForwarder.orderCandidateIps(listOf("2606:4700:4700::1111", "1.1.1.1"), preferIpv6 = false)
        assertEquals(listOf("1.1.1.1", "2606:4700:4700::1111"), v4First)
    }

    @Test
    fun `hagezi fallback urls, clean user-agent, adguard family bootstrap, and live compiled count flow work`() {
        val hagezi = FilterListEntity.defaultBuiltIns().first { it.id == FilterListEntity.HAGEZI_PRO_ID }
        assertEquals(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
            hagezi.url
        )
        assertEquals(
            listOf(
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
                "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/pro.txt"
            ),
            FilterListEntity.candidateUrlsFor(hagezi)
        )

        val legacyHagezi = hagezi.copy(url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt")
        assertTrue(FilterListEntity.isLegacyHageziUrl(legacyHagezi.url))
        assertEquals(
            listOf(FilterListEntity.HAGEZI_PRIMARY_URL, FilterListEntity.HAGEZI_FALLBACK_URL),
            FilterListEntity.candidateUrlsFor(legacyHagezi)
        )

        val custom = FilterListEntity("custom_1", "Custom", "https://example.org/list.txt", isEnabled = true)
        assertFalse(FilterListEntity.isLegacyHageziUrl(custom.url))
        assertEquals(listOf("https://example.org/list.txt"), FilterListEntity.candidateUrlsFor(custom))

        assertEquals("LeakCordon/1.0 (Android)", com.example.worker.FilterListSyncWorker.USER_AGENT)

        val adguardFamilyIps = SystemDnsDetector.bootstrapIpsForHostname("dns-family.adguard.com")
        assertTrue("94.140.14.15" in adguardFamilyIps)
        assertTrue("2a10:50c0::bad1:ff" in adguardFamilyIps)

        val tempDir = File(System.getProperty("java.io.tmpdir"), "lc_flow_${System.nanoTime()}")
        try {
            val feed = File(tempDir, "list.domains").apply {
                parentFile.mkdirs()
                writeText("a.tracker.example\nb.tracker.example\na.tracker.example\n")
            }
            MappedDomainStore(tempDir).use { store ->
                assertEquals(0, store.compiledCountFlow.value)
                val compiled = store.compileFromFiles(listOf(feed))
                assertEquals(2, compiled)
                assertEquals(2, store.compiledCountFlow.value)
                store.close()
                assertEquals(0, store.compiledCountFlow.value)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
