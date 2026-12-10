package com.example

import com.example.data.BlockReason
import com.example.engine.LinkSanitizerEngine
import com.example.engine.LocalRuleBundle
import com.example.engine.RuleEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExampleUnitTest {

  @Test
  fun ruleEngineBlocksAdAndOemTelemetryAndAllowsWhitelist() {
    val engine = RuleEngine(
      ruleBundle = LocalRuleBundle(
        essentialWhitelist = setOf("mtalk.google.com"),
        blockedHosts = setOf("doubleclick.net"),
        oemTelemetryHosts = setOf("tracking.miui.com")
      ),
      oemTelemetryEnabledInitial = true
    )

    val adVerdict = engine.evaluateDomain("ads.doubleclick.net")
    assertTrue(adVerdict.blocked)
    assertEquals(BlockReason.HOST_BLOCK, adVerdict.blockReason)

    val oemVerdict = engine.evaluateDomain("tracking.miui.com")
    assertTrue(oemVerdict.blocked)
    assertEquals(BlockReason.OEM_TELEMETRY, oemVerdict.blockReason)

    val pushVerdict = engine.evaluateDomain("mtalk.google.com")
    assertFalse(pushVerdict.blocked)
    assertEquals(BlockReason.WHITELISTED, pushVerdict.blockReason)
  }

  @Test
  fun linkSanitizerStripsTrackingQueryParameters() {
    val dirtyUrl = "https://example.org/product?id=42&utm_source=newsletter&fbclid=xyz123&gclid=abc"
    val result = LinkSanitizerEngine.sanitizeTextOrUrl(dirtyUrl)

    assertNotNull(result)
    assertEquals("https://example.org/product?id=42", result!!.cleanUrl)
    assertTrue(result.strippedParams.containsAll(listOf("utm_source", "fbclid", "gclid")))
  }

  @Test
  fun appNameResourceMatchesLeakCordon() {
    val stringsFile = java.io.File("src/main/res/values/strings.xml")
    if (stringsFile.exists()) {
      val content = stringsFile.readText()
      assertTrue(content.contains("<string name=\"app_name\">Leak Cordon</string>"))
    }
  }
}
