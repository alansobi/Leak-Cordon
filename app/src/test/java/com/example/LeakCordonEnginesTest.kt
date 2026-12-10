package com.example

import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.TrafficLogEntity
import com.example.data.TrafficLogExporter
import com.example.data.prefs.FirewallSettings
import com.example.engine.AssetRuleLoader
import com.example.engine.BankingBypassManager
import com.example.engine.CidrRange
import com.example.engine.DnsPacketParser
import com.example.engine.IpPacketHeader
import com.example.engine.LinkSanitizerEngine
import com.example.engine.LocalRuleBundle
import com.example.engine.RuleEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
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

        // Custom user ALLOW override
        val overridden = engine.evaluateDomain(
            rawDomain = "doubleclick.net",
            customRules = listOf(CustomDomainRuleEntity(domain = "doubleclick.net", ruleType = "ALLOW"))
        )
        assertFalse(overridden.blocked)

        // Custom regex: and wildcard BLOCK overrides
        val customRegexBlocked = engine.evaluateDomain(
            rawDomain = "promo-banner-99.example.org",
            customRules = listOf(CustomDomainRuleEntity(domain = "regex:.*banner-[0-9]+.*", ruleType = "BLOCK"))
        )
        assertTrue(customRegexBlocked.blocked)
        assertEquals(BlockReason.CUSTOM_RULE, customRegexBlocked.blockReason)

        val customWildcardBlocked = engine.evaluateDomain(
            rawDomain = "ads-eu.partner.io",
            customRules = listOf(CustomDomainRuleEntity(domain = "*.partner.io", ruleType = "BLOCK"))
        )
        assertTrue(customWildcardBlocked.blocked)
        assertEquals(BlockReason.CUSTOM_RULE, customWildcardBlocked.blockReason)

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

        val mobileScreenOffPolicy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = "com.leakcordon.firewall",
            appRules = rules,
            allowlistPackages = setOf("com.digilocker.android"),
            settings = FirewallSettings(bankingAutoBypass = true),
            networkType = com.example.engine.NetworkTransportType.MOBILE,
            isScreenOff = true
        )
        assertTrue("com.wifi.only" in mobileScreenOffPolicy.networkPolicyBlockedPackages)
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
        """.trimIndent()
        val parsed = AssetRuleLoader.parseAdPatternsFile(ByteArrayInputStream(patternsText.toByteArray()))
        assertEquals(1, parsed.regexPatterns.size)
        assertTrue("dns.quad9.net" in parsed.dohDomains)
        assertTrue("omtrdc.net" in parsed.cnameRoots)
        assertEquals(1, parsed.cidrRanges.size)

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
    fun `link sanitizer strips tracking params while preserving functional query params`() {
        val dirty = "Check this out https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&si=track123&utm_source=share&fbclid=abc999"
        val result = LinkSanitizerEngine.sanitizeTextOrUrl(dirty)

        assertNotNull(result)
        assertEquals("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s", result!!.cleanUrl)
        assertTrue(result.strippedParams.containsAll(listOf("si", "utm_source", "fbclid")))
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
}
