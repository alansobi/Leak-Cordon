package com.example.engine

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

data class Ipv4PacketHeader(
    val protocol: Int,
    val sourceIp: ByteArray,
    val destIp: ByteArray,
    val sourcePort: Int,
    val destPort: Int
) {
    val destIpString: String
        get() = "${destIp[0].toInt() and 0xFF}.${destIp[1].toInt() and 0xFF}.${destIp[2].toInt() and 0xFF}.${destIp[3].toInt() and 0xFF}"

    val sourceIpString: String
        get() = "${sourceIp[0].toInt() and 0xFF}.${sourceIp[1].toInt() and 0xFF}.${sourceIp[2].toInt() and 0xFF}.${sourceIp[3].toInt() and 0xFF}"
}

data class ParsedDnsPacket(
    val sourceIp: ByteArray,
    val destIp: ByteArray,
    val sourcePort: Int,
    val destPort: Int,
    val transactionId: Int,
    val flags: Int,
    val domain: String,
    val qType: Int,
    val qClass: Int,
    val questionEndOffset: Int,
    val dnsPayloadOffset: Int
) {
    val qTypeName: String
        get() = when (qType) {
            1 -> "A"
            28 -> "AAAA"
            5 -> "CNAME"
            16 -> "TXT"
            65 -> "HTTPS"
            12 -> "PTR"
            else -> "TYPE$qType"
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedDnsPacket) return false
        return transactionId == other.transactionId &&
            domain == other.domain &&
            qType == other.qType &&
            sourcePort == other.sourcePort
    }

    override fun hashCode(): Int {
        var result = transactionId
        result = 31 * result + domain.hashCode()
        result = 31 * result + qType
        return result
    }
}

object DnsPacketParser {

    private const val PROTO_TCP = 6
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53

    fun extractIpv4Header(packet: ByteArray, length: Int): Ipv4PacketHeader? {
        if (length < 20) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val protocol = packet[9].toInt() and 0xFF
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        var srcPort = 0
        var dstPort = 0
        if ((protocol == PROTO_TCP || protocol == PROTO_UDP) && length >= ihl + 4) {
            srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        }

        return Ipv4PacketHeader(
            protocol = protocol,
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort
        )
    }

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 + 12) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != DNS_PORT) return null

        val dnsOffset = ihl + 8
        val txId = ((packet[dnsOffset].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 1].toInt() and 0xFF)
        val flags = ((packet[dnsOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 3].toInt() and 0xFF)

        if ((flags and 0x8000) != 0) return null

        val qdCount = ((packet[dnsOffset + 4].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val qNameResult = readDomainName(packet, length, dnsOffset + 12, dnsOffset) ?: return null
        val (domain, afterNameOffset) = qNameResult
        if (afterNameOffset + 4 > length) return null

        val qType = ((packet[afterNameOffset].toInt() and 0xFF) shl 8) or (packet[afterNameOffset + 1].toInt() and 0xFF)
        val qClass = ((packet[afterNameOffset + 2].toInt() and 0xFF) shl 8) or (packet[afterNameOffset + 3].toInt() and 0xFF)

        return ParsedDnsPacket(
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            transactionId = txId,
            flags = flags,
            domain = domain,
            qType = qType,
            qClass = qClass,
            questionEndOffset = afterNameOffset + 4,
            dnsPayloadOffset = dnsOffset
        )
    }

    fun buildTestIpv4UdpDnsQuery(
        domain: String,
        qType: Int = 1,
        transactionId: Int = 0x4C43,
        srcIp: ByteArray = byteArrayOf(10, 111, 222.toByte(), 1),
        dstIp: ByteArray = byteArrayOf(10, 111, 222.toByte(), 2),
        srcPort: Int = 51515
    ): ByteArray {
        val qname = encodeDomainName(domain)
        val dnsPayloadSize = 12 + qname.size + 4
        val udpLength = 8 + dnsPayloadSize
        val totalLength = 20 + udpLength

        val out = ByteArray(totalLength)
        out[0] = 0x45
        out[1] = 0x00
        out[2] = ((totalLength ushr 8) and 0xFF).toByte()
        out[3] = (totalLength and 0xFF).toByte()
        out[4] = 0x00
        out[5] = 0x01
        out[6] = 0x40
        out[7] = 0x00
        out[8] = 64
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        val ipChecksum = computeChecksum(out, 0, 20)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        out[20] = ((srcPort ushr 8) and 0xFF).toByte()
        out[21] = (srcPort and 0xFF).toByte()
        out[22] = 0x00
        out[23] = 53
        out[24] = ((udpLength ushr 8) and 0xFF).toByte()
        out[25] = (udpLength and 0xFF).toByte()

        val d = 28
        out[d] = ((transactionId ushr 8) and 0xFF).toByte()
        out[d + 1] = (transactionId and 0xFF).toByte()
        out[d + 2] = 0x01
        out[d + 3] = 0x00
        out[d + 4] = 0x00
        out[d + 5] = 0x01

        System.arraycopy(qname, 0, out, d + 12, qname.size)
        val qEnd = d + 12 + qname.size
        out[qEnd] = ((qType ushr 8) and 0xFF).toByte()
        out[qEnd + 1] = (qType and 0xFF).toByte()
        out[qEnd + 2] = 0x00
        out[qEnd + 3] = 0x01

        val udpChecksum = computeUdpChecksum(out, 12, 16, 20, udpLength)
        out[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
        out[27] = (udpChecksum and 0xFF).toByte()

        return out
    }

    fun buildSinkholeDnsResponse(query: ParsedDnsPacket): ByteArray {
        val qname = encodeDomainName(query.domain)
        val dnsPayloadSize = 12 + qname.size + 4
        val udpLength = 8 + dnsPayloadSize
        val totalLength = 20 + udpLength

        val out = ByteArray(totalLength)
        out[0] = 0x45
        out[1] = 0x00
        out[2] = ((totalLength ushr 8) and 0xFF).toByte()
        out[3] = (totalLength and 0xFF).toByte()
        out[4] = 0x00
        out[5] = 0x02
        out[6] = 0x40
        out[7] = 0x00
        out[8] = 64
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(query.destIp, 0, out, 12, 4)
        System.arraycopy(query.sourceIp, 0, out, 16, 4)
        val ipChecksum = computeChecksum(out, 0, 20)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        out[20] = ((query.destPort ushr 8) and 0xFF).toByte()
        out[21] = (query.destPort and 0xFF).toByte()
        out[22] = ((query.sourcePort ushr 8) and 0xFF).toByte()
        out[23] = (query.sourcePort and 0xFF).toByte()
        out[24] = ((udpLength ushr 8) and 0xFF).toByte()
        out[25] = (udpLength and 0xFF).toByte()

        val d = 28
        out[d] = ((query.transactionId ushr 8) and 0xFF).toByte()
        out[d + 1] = (query.transactionId and 0xFF).toByte()
        out[d + 2] = 0x81.toByte()
        out[d + 3] = 0x83.toByte()
        out[d + 4] = 0x00
        out[d + 5] = 0x01

        System.arraycopy(qname, 0, out, d + 12, qname.size)
        val qEnd = d + 12 + qname.size
        out[qEnd] = ((query.qType ushr 8) and 0xFF).toByte()
        out[qEnd + 1] = (query.qType and 0xFF).toByte()
        out[qEnd + 2] = ((query.qClass ushr 8) and 0xFF).toByte()
        out[qEnd + 3] = (query.qClass and 0xFF).toByte()

        val udpChecksum = computeUdpChecksum(out, 12, 16, 20, udpLength)
        out[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
        out[27] = (udpChecksum and 0xFF).toByte()

        return out
    }

    private fun readDomainName(
        packet: ByteArray,
        limit: Int,
        startOffset: Int,
        dnsBaseOffset: Int
    ): Pair<String, Int>? {
        val sb = StringBuilder()
        var pos = startOffset
        var jumped = false
        var endOffset = startOffset
        var hops = 0

        while (pos < limit && hops < 64) {
            hops++
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOffset = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= limit) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                if (!jumped) endOffset = pos + 2
                pos = dnsBaseOffset + ptr
                jumped = true
                continue
            }
            if (len > 63 || pos + 1 + len > limit) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(packet, pos + 1, len, StandardCharsets.US_ASCII))
            pos += 1 + len
            if (!jumped) endOffset = pos
        }
        return if (sb.isEmpty()) null else sb.toString().lowercase() to endOffset
    }

    private fun encodeDomainName(domain: String): ByteArray {
        val bos = ByteArrayOutputStream()
        domain.trimEnd('.').split('.').filter { it.isNotEmpty() }.forEach { label ->
            val bytes = label.toByteArray(StandardCharsets.US_ASCII)
            val len = bytes.size.coerceAtMost(63)
            bos.write(len)
            bos.write(bytes, 0, len)
        }
        bos.write(0)
        return bos.toByteArray()
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeUdpChecksum(
        packet: ByteArray,
        srcIpOffset: Int,
        dstIpOffset: Int,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        val pseudo = ByteBuffer.allocate(12 + udpLength)
        pseudo.put(packet, srcIpOffset, 4)
        pseudo.put(packet, dstIpOffset, 4)
        pseudo.put(0.toByte())
        pseudo.put(PROTO_UDP.toByte())
        pseudo.putShort(udpLength.toShort())
        pseudo.put(packet, udpOffset, udpLength)
        val arr = pseudo.array()
        arr[12 + 6] = 0
        arr[12 + 7] = 0
        val checksum = computeChecksum(arr, 0, arr.size)
        return if (checksum == 0) 0xFFFF else checksum
    }
}
