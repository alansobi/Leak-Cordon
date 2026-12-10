package com.example

import com.example.data.db.CustomDomainRuleEntity
import com.example.engine.BankingAppDetector
import com.example.engine.DnsPacketParser
import com.example.engine.LinkSanitizerEngine
import com.example.engine.TrackerBlocklistEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
        // QR=1 and RCODE=3 (NXDOMAIN)
        val flagsHigh = response[28 + 2].toInt() and 0xFF
        val flagsLow = response[28 + 3].toInt() and 0xFF
        assertTrue((flagsHigh and 0x80) != 0)
        assertEquals(3, flagsLow and 0x0F)
    }

    @Test
    fun `tracker blocklist blocks known trackers and respects custom allow override`() {
        val blocked = TrackerBlocklistEngine.evaluateDomain("sub.app-measurement.com")
        assertTrue(blocked.blocked)
        assertEquals("Analytics", blocked.category)

        val clean = TrackerBlocklistEngine.evaluateDomain("wikipedia.org")
        assertFalse(clean.blocked)

        val overridden = TrackerBlocklistEngine.evaluateDomain(
            rawDomain = "app-measurement.com",
            customRules = listOf(CustomDomainRuleEntity(domain = "app-measurement.com", ruleType = "ALLOW"))
        )
        assertFalse(overridden.blocked)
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
    fun `banking detector identifies upi and banking packages`() {
        assertTrue(BankingAppDetector.isBankingOrPaymentApp("com.google.android.apps.nbu.paisa.user", "GPay"))
        assertTrue(BankingAppDetector.isBankingOrPaymentApp("com.example.mybank", "MyBank"))
        assertFalse(BankingAppDetector.isBankingOrPaymentApp("org.mozilla.firefox", "Firefox"))
    }
}
