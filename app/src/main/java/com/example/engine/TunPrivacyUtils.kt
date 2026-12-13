package com.example.engine

import java.security.SecureRandom
import java.util.Locale

data class TunSubnetConfig(
    val tunIpv4: String,
    val dnsIpv4: String,
    val ipv4PrefixLength: Int,
    val tunIpv6: String,
    val dnsIpv6: String,
    val ipv6PrefixLength: Int
) {
    fun reservedIpSet(): Set<String> = setOf(
        tunIpv4, dnsIpv4, tunIpv6, dnsIpv6, "127.0.0.1", "::1", "0.0.0.0", "::"
    )

    companion object {
        private val secureRandom = SecureRandom()

        /**
         * Generates fresh ephemeral RFC 1918 /30 IPv4 and RFC 4193 ULA /126 IPv6 addresses
         * on every VPN start so static 10.111.222.1 / fd00:111:222::1 addresses cannot fingerprint the app.
         */
        fun generateEphemeral(random: SecureRandom = secureRandom): TunSubnetConfig {
            var octet2: Int
            var octet3: Int
            do {
                octet2 = 16 + random.nextInt(224) // 10.16..239.x.x avoids 10.0.x.x common LANs
                octet3 = 1 + random.nextInt(250)
            } while (octet2 == 111 && octet3 == 222)

            // Choose an aligned /30 block (0, 4, 8, ..., 248); host .1 +1 = client, +2 = DNS
            val blockBase = random.nextInt(62) * 4
            val tunV4 = "10.$octet2.$octet3.${blockBase + 1}"
            val dnsV4 = "10.$octet2.$octet3.${blockBase + 2}"

            var g1: Int
            var g2: Int
            var g3: Int
            do {
                g1 = 0xFD00 or random.nextInt(0x100)
                g2 = random.nextInt(0x10000)
                g3 = random.nextInt(0x10000)
            } while (g1 == 0xFD00 && g2 == 0x0111 && g3 == 0x0222)
            val g4 = random.nextInt(0x10000)

            val prefix = String.format(Locale.US, "%04x:%04x:%04x:%04x", g1, g2, g3, g4)
            return TunSubnetConfig(
                tunIpv4 = tunV4,
                dnsIpv4 = dnsV4,
                ipv4PrefixLength = 30,
                tunIpv6 = "$prefix::1",
                dnsIpv6 = "$prefix::2",
                ipv6PrefixLength = 126
            )
        }
    }
}

object StunPacketDetector {
    private val STUN_PORTS = intArrayOf(3478, 5349, 19302)

    fun isStunPort(destPort: Int): Boolean {
        return destPort == STUN_PORTS[0] || destPort == STUN_PORTS[1] || destPort == STUN_PORTS[2]
    }

    /**
     * Checks whether a UDP packet targets standard STUN/TURN ports (3478, 5349, 19302) OR carries
     * the RFC 5389 STUN Magic Cookie (0x2112A442) at payload offset +4..+7.
     */
    fun isStunPacket(destPort: Int, packet: ByteArray, length: Int, ipHeaderLength: Int): Boolean {
        if (isStunPort(destPort)) return true
        val udpPayloadOffset = ipHeaderLength + 8
        val payloadLen = length - udpPayloadOffset
        if (payloadLen < 20) return false
        return (packet[udpPayloadOffset + 4].toInt() and 0xFF) == 0x21 &&
            (packet[udpPayloadOffset + 5].toInt() and 0xFF) == 0x12 &&
            (packet[udpPayloadOffset + 6].toInt() and 0xFF) == 0xA4 &&
            (packet[udpPayloadOffset + 7].toInt() and 0xFF) == 0x42
    }

    fun isStunPayload(destPort: Int, payload: ByteArray): Boolean {
        if (isStunPort(destPort)) return true
        if (payload.size < 20) return false
        return (payload[4].toInt() and 0xFF) == 0x21 &&
            (payload[5].toInt() and 0xFF) == 0x12 &&
            (payload[6].toInt() and 0xFF) == 0xA4 &&
            (payload[7].toInt() and 0xFF) == 0x42
    }
}

/**
 * RFC 1928 SOCKS5 no-auth handshake encoder/decoder used for local Orbot / custom SOCKS5 chaining.
 */
object Socks5WireCodec {
    fun buildGreeting(): ByteArray = byteArrayOf(0x05, 0x01, 0x00)

    fun isGreetingAccepted(reply: ByteArray, len: Int): Boolean {
        return len >= 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
    }

    fun buildConnectRequest(destIp: ByteArray, destPort: Int): ByteArray {
        return if (destIp.size == 16) {
            ByteArray(22).also { req ->
                req[0] = 0x05
                req[1] = 0x01 // CONNECT
                req[2] = 0x00
                req[3] = 0x04 // IPv6
                System.arraycopy(destIp, 0, req, 4, 16)
                req[20] = ((destPort ushr 8) and 0xFF).toByte()
                req[21] = (destPort and 0xFF).toByte()
            }
        } else {
            ByteArray(10).also { req ->
                req[0] = 0x05
                req[1] = 0x01 // CONNECT
                req[2] = 0x00
                req[3] = 0x01 // IPv4
                System.arraycopy(destIp, 0, req, 4, 4)
                req[8] = ((destPort ushr 8) and 0xFF).toByte()
                req[9] = (destPort and 0xFF).toByte()
            }
        }
    }

    fun expectedConnectReplyLength(buf: ByteArray, availableLen: Int): Int? {
        if (availableLen < 4) return null
        return when (buf[3].toInt() and 0xFF) {
            0x01 -> 10
            0x04 -> 22
            0x03 -> {
                if (availableLen < 5) null else 7 + (buf[4].toInt() and 0xFF)
            }
            else -> 10
        }
    }

    fun isConnectSucceeded(buf: ByteArray, len: Int): Boolean {
        return len >= 4 && buf[0] == 0x05.toByte() && buf[1] == 0x00.toByte()
    }
}
