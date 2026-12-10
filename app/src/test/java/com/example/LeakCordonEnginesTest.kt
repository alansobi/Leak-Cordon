package com.example

import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.TrafficLogEntity
import com.example.engine.AssetRuleLoader
import com.example.engine.BankingAppDetector
import com.example.engine.CidrRange
import com.example.engine.DnsPacketParser
import com.example.engine.LinkSanitizerEngine
import com.example.engine.LocalRuleBundle
import com.example.engine.TrackerBlocklistEngine
import com.example.data.TrafficLogExporter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class LeakCordonEnginesTest {

    @Test
    fun `dns packet parser round-trips ipv4 udp dns query and builds nxdomain sinkhole`() {
        val rawQuery = DnsPacketParser.buildTestIpv4UdpDnsQuery("app-measurement.com")
        val parsed = DnsPacketParser.parseIpv4UdpDnsQuery(rawQuery, rawQuery.size)

        assertNotNull(parsed)
        assertEquals("app-measurement.com", parsed!!.domain)
        assertEquals("A", parsed.qTypeName)
        assertEquals(53, parsed.destPort)

        val response = DnsPacketParser.buildSinkholeDnsResponse(parsed)
        val flagsHigh = response[28 + 2].toInt() and 0xFF
        val flagsLow = response[28 + 3].toInt() and 0xFF
        assertTrue((flagsHigh and 0x80) != 0)
        assertEquals(3, flagsLow and 0x0F)
    }

    @Test
    fun `tracker blocklist evaluates whitelist, doh leak, host block, cname cloak, regex, and cidr range`() {
        val bundle = LocalRuleBundle(
            essentialWhitelist = setOf("mtalk.google.com", "npci.org.in"),
            blockedHosts = setOf("doubleclick.net", "unityads.unity3d.com"),
            regexAdPatterns = listOf(Regex("^([a-z0-9-]+\\.)?adserver[0-9-]*\\..+", RegexOption.IGNORE_CASE)),
            dohLeakDomains = setOf("dns.google", "cloudflare-dns.com"),
            cnameCloakRoots = setOf("eulerian.net"),
            cidrAdRanges = listOf(CidrRange.parse("104.192.208.0/20")!!)
        )

        val whitelisted = TrackerBlocklistEngine.evaluateDomain("mtalk.google.com", bundle)
        assertFalse(whitelisted.blocked)
        assertEquals(BlockReason.WHITELISTED, whitelisted.blockReason)

        val doh = TrackerBlocklistEngine.evaluateDomain("dns.google", bundle)
        assertTrue(doh.blocked)
        assertEquals(BlockReason.DOH_LEAK, doh.blockReason)

        val hostBlock = TrackerBlocklistEngine.evaluateDomain("googleads.g.doubleclick.net", bundle)
        assertTrue(hostBlock.blocked)
        assertEquals(BlockReason.HOST_BLOCK, hostBlock.blockReason)

        val cname = TrackerBlocklistEngine.evaluateDomain("metrics.eulerian.net", bundle)
        assertTrue(cname.blocked)
        assertEquals(BlockReason.CNAME_CLOAK, cname.blockReason)

        val regex = TrackerBlocklistEngine.evaluateDomain("adserver-42.cdn-example.com", bundle)
        assertTrue(regex.blocked)
        assertEquals(BlockReason.REGEX_AD_PATTERN, regex.blockReason)

        val cidr = TrackerBlocklistEngine.evaluateDomain("104.192.210.55", bundle)
        assertTrue(cidr.blocked)
        assertEquals(BlockReason.IP_AD_RANGE, cidr.blockReason)

        val overridden = TrackerBlocklistEngine.evaluateDomain(
            rawDomain = "doubleclick.net",
            ruleBundle = bundle,
            customRules = listOf(CustomDomainRuleEntity(domain = "doubleclick.net", ruleType = "ALLOW"))
        )
        assertFalse(overridden.blocked)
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
                blockReason = BlockReason.HOST_BLOCK.name
            )
        )
        val csv = TrafficLogExporter.buildCsvContent(logs)
        assertTrue(csv.contains("id,timestamp_epoch_ms,timestamp_iso"))
        assertTrue(csv.contains("\"ads.inmobi.com\""))
        assertTrue(csv.contains("\"HOST_BLOCK\""))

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

    @Test
    fun `banking detector identifies upi and government packages`() {
        assertTrue(BankingAppDetector.isBankingOrPaymentApp("com.google.android.apps.nbu.paisa.user", "GPay"))
        assertTrue(BankingAppDetector.isBankingOrPaymentApp("com.digilocker.android", "DigiLocker"))
        assertFalse(BankingAppDetector.isBankingOrPaymentApp("org.mozilla.firefox", "Firefox"))
    }
}
