package dev.vanguard.radio

/**
 * Unauthenticated discovery filter only. A matching TXT record is not a
 * Vanguard identity credential; the signed peer-session handshake remains
 * mandatory before application data is trusted.
 */
internal object VanguardRadioDiscovery {
  const val SERVICE_TYPE = "_vanguard._tcp"
  const val TCP_PORT = 39_417

  fun matchesServiceType(registrationType: String): Boolean =
    registrationType.startsWith(SERVICE_TYPE)

  fun matchesTxtRecord(record: Map<String, String>): Boolean =
    record["protocol"] == "vanguard" &&
      record["version"] == "1" &&
      record["port"] == TCP_PORT.toString()
}
