package com.example.engine

import java.nio.charset.StandardCharsets

data class InspectedHost(
    val hostname: String,
    val protocolLabel: String
)

/**
 * Passive zero-MITM TLS ClientHello SNI and cleartext HTTP Host header inspector.
 * Extracts the target domain directly from the client's first outbound TCP payload
 * so pre-cached DNS or hardcoded-IP ad connections are caught with exact app attribution.
 */
object TlsSniInspector {

    private val HTTP_METHOD_PREFIXES = listOf(
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    )

    fun extractHostname(payload: ByteArray): InspectedHost? {
        if (payload.isEmpty()) return null
        extractTlsSni(payload)?.let { return InspectedHost(it, "TLS_SNI") }
        extractHttpHost(payload)?.let { return InspectedHost(it, "HTTP_HOST") }
        return null
    }

    private fun extractTlsSni(data: ByteArray): String? {
        if (data.size < 43) return null
        // TLS Record: ContentType Handshake (0x16), Version 0x0300..0x0304
        if ((data[0].toInt() and 0xFF) != 0x16) return null
        if ((data[1].toInt() and 0xFF) != 0x03) return null
        val recordLen = readUInt16(data, 3)
        val recordLimit = (5 + recordLen).coerceAtMost(data.size)
        if (recordLimit < 10) return null

        // HandshakeType ClientHello (0x01)
        if ((data[5].toInt() and 0xFF) != 0x01) return null

        // Skip handshake header (4 bytes) + legacy_version (2 bytes) + random (32 bytes)
        var pos = 5 + 4 + 2 + 32
        if (pos + 1 > recordLimit) return null

        // Session ID
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > recordLimit) return null

        // Cipher Suites
        val cipherSuitesLen = readUInt16(data, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > recordLimit) return null

        // Compression Methods
        val compressionLen = data[pos].toInt() and 0xFF
        pos += 1 + compressionLen
        if (pos + 2 > recordLimit) return null

        // Extensions
        val extensionsLen = readUInt16(data, pos)
        pos += 2
        val extensionsEnd = (pos + extensionsLen).coerceAtMost(recordLimit)

        while (pos + 4 <= extensionsEnd) {
            val extType = readUInt16(data, pos)
            val extLen = readUInt16(data, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) break

            if (extType == 0x0000 && extLen >= 5) { // server_name extension
                val sniListLen = readUInt16(data, pos)
                var sniPos = pos + 2
                val sniEnd = (sniPos + sniListLen).coerceAtMost(pos + extLen)
                while (sniPos + 3 <= sniEnd) {
                    val nameType = data[sniPos].toInt() and 0xFF
                    val nameLen = readUInt16(data, sniPos + 1)
                    sniPos += 3
                    if (sniPos + nameLen > sniEnd) break
                    if (nameType == 0x00 && nameLen > 0) {
                        val host = String(data, sniPos, nameLen, StandardCharsets.US_ASCII)
                            .trim()
                            .trimEnd('.')
                            .lowercase()
                        if (host.contains('.') && !host.contains(' ')) {
                            return host
                        }
                    }
                    sniPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    private fun extractHttpHost(data: ByteArray): String? {
        val sampleLen = data.size.coerceAtMost(2048)
        val ascii = String(data, 0, sampleLen, StandardCharsets.ISO_8859_1)
        if (HTTP_METHOD_PREFIXES.none { ascii.startsWith(it) }) return null

        val lines = ascii.split("\r\n", "\n")
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            if (line.startsWith("Host:", ignoreCase = true)) {
                val rawHost = line.substring(5).trim()
                val hostWithoutPort = if (rawHost.startsWith("[")) {
                    rawHost.substringAfter("[").substringBefore("]")
                } else {
                    rawHost.substringBefore(":")
                }
                val clean = hostWithoutPort.trim().trimEnd('.').lowercase()
                if (clean.isNotEmpty() && !clean.contains(' ')) {
                    return clean
                }
            }
        }
        return null
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }
}
