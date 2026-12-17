package dev.vanguard.radio

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VanguardRadioDiscoveryTest {
  @Test
  fun acceptsOnlyVanguardDnsSdServiceType() {
    assertTrue(VanguardRadioDiscovery.matchesServiceType("_vanguard._tcp.local."))
    assertFalse(VanguardRadioDiscovery.matchesServiceType("_http._tcp.local."))
    assertFalse(VanguardRadioDiscovery.matchesServiceType("_vanguard._udp.local."))
  }

  @Test
  fun acceptsOnlyExpectedProtocolVersionAndPort() {
    val valid = mapOf("protocol" to "vanguard", "version" to "1", "port" to "39417")
    assertTrue(VanguardRadioDiscovery.matchesTxtRecord(valid))
    assertFalse(VanguardRadioDiscovery.matchesTxtRecord(valid + ("protocol" to "other")))
    assertFalse(VanguardRadioDiscovery.matchesTxtRecord(valid + ("version" to "2")))
    assertFalse(VanguardRadioDiscovery.matchesTxtRecord(valid + ("port" to "39418")))
    assertFalse(VanguardRadioDiscovery.matchesTxtRecord(mapOf("protocol" to "vanguard")))
  }
}
