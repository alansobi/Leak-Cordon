package com.example.engine

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

data class IpPacketHeader(
    val ipVersion: Int,
    val protocol: Int,
    val headerLength: Int,
    val totalLength: Int,
    val sourceIp: ByteArray,
    val destIp: ByteArray,
    val sourcePort: Int,
    val destPort: Int,
    val tcpSeq: Long = 0L,
    val tcpAck: Long = 0L,
    val tcpFlags: Int = 0,
    val tcpHeaderLength: Int = 20,
    val tcpWindow: Int = 65535
) {
    val destIpString: String
        get() = formatIp(destIp)

    val sourceIpString: String
        get() = formatIp(sourceIp)

    val tcpPayloadLength: Int
        get() {
            if (protocol != 6) return 0
            return (totalLength - headerLength - tcpHeaderLength).coerceAtLeast(0)
        }

    val udpPayloadLength: Int
        get() {
            if (protocol != 17) return 0
            return (totalLength - headerLength - 8).coerceAtLeast(0)
        }

    companion object {
        fun formatIp(bytes: ByteArray): String {
            return if (bytes.size == 4) {
                "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
            } else if (bytes.size == 16) {
                runCatching { InetAddress.getByAddress(bytes).hostAddress ?: "::" }.getOrDefault("::")
            } else {
                ""
            }
        }
    }
}

data class ParsedDnsPacket(
    val ipVersion: Int = 4,
    val isTcp: Boolean = false,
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
    val dnsPayloadOffset: Int,
    val rawDnsPayload: ByteArray = ByteArray(0)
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
}

object DnsPacketParser {

    const val PROTO_ICMPV4 = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58
    private const val DNS_PORT = 53
    val CLEAN_UPSTREAM_DNS_LIST = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
    val CLEAN_UPSTREAM_DNS_V6_LIST = listOf("2606:4700:4700::1111", "2001:4860:4860::8888")

    fun extractIpHeader(packet: ByteArray, length: Int): IpPacketHeader? {
        if (length < 20) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> extractIpv4Header(packet, length)
            6 -> extractIpv6Header(packet, length)
            else -> null
        }
    }

    private fun extractIpv4Header(packet: ByteArray, length: Int): IpPacketHeader? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val totalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val protocol = packet[9].toInt() and 0xFF
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        var srcPort = 0
        var dstPort = 0
        var seq = 0L
        var ack = 0L
        var tcpFlags = 0
        var tcpHeaderLen = 20
        var tcpWin = 65535

        if ((protocol == PROTO_TCP || protocol == PROTO_UDP) && length >= ihl + 4) {
            srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        }
        if (protocol == PROTO_TCP && length >= ihl + 14) {
            seq = readUInt32(packet, ihl + 4)
            ack = readUInt32(packet, ihl + 8)
            tcpHeaderLen = (((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
            tcpFlags = packet[ihl + 13].toInt() and 0xFF
            if (length >= ihl + 16) {
                tcpWin = ((packet[ihl + 14].toInt() and 0xFF) shl 8) or (packet[ihl + 15].toInt() and 0xFF)
            }
        }

        return IpPacketHeader(
            ipVersion = 4,
            protocol = protocol,
            headerLength = ihl,
            totalLength = totalLen.coerceAtMost(length),
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            tcpSeq = seq,
            tcpAck = ack,
            tcpFlags = tcpFlags,
            tcpHeaderLength = tcpHeaderLen,
            tcpWindow = tcpWin
        )
    }

    private fun extractIpv6Header(packet: ByteArray, length: Int): IpPacketHeader? {
        if (length < 40) return null
        val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        var nextHeader = packet[6].toInt() and 0xFF
        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)

        // Walk IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, Auth=51, DestOpts=60)
        var l4Offset = 40
        var extCount = 0
        while (extCount < 8 && l4Offset + 2 <= length) {
            when (nextHeader) {
                0, 43, 60 -> {
                    val hdrNext = packet[l4Offset].toInt() and 0xFF
                    val extLenBytes = ((packet[l4Offset + 1].toInt() and 0xFF) + 1) * 8
                    if (extLenBytes < 8 || l4Offset + extLenBytes > length) return null
                    nextHeader = hdrNext
                    l4Offset += extLenBytes
                }
                44 -> {
                    if (l4Offset + 8 > length) return null
                    nextHeader = packet[l4Offset].toInt() and 0xFF
                    l4Offset += 8
                }
                51 -> {
                    val hdrNext = packet[l4Offset].toInt() and 0xFF
                    val ahLenBytes = ((packet[l4Offset + 1].toInt() and 0xFF) + 2) * 4
                    if (ahLenBytes < 12 || l4Offset + ahLenBytes > length) return null
                    nextHeader = hdrNext
                    l4Offset += ahLenBytes
                }
                else -> break
            }
            extCount++
        }

        var srcPort = 0
        var dstPort = 0
        var seq = 0L
        var ack = 0L
        var tcpFlags = 0
        var tcpHeaderLen = 20
        var tcpWin = 65535

        if ((nextHeader == PROTO_TCP || nextHeader == PROTO_UDP) && length >= l4Offset + 4) {
            srcPort = ((packet[l4Offset].toInt() and 0xFF) shl 8) or (packet[l4Offset + 1].toInt() and 0xFF)
            dstPort = ((packet[l4Offset + 2].toInt() and 0xFF) shl 8) or (packet[l4Offset + 3].toInt() and 0xFF)
        }
        if (nextHeader == PROTO_TCP && length >= l4Offset + 14) {
            seq = readUInt32(packet, l4Offset + 4)
            ack = readUInt32(packet, l4Offset + 8)
            tcpHeaderLen = (((packet[l4Offset + 12].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
            tcpFlags = packet[l4Offset + 13].toInt() and 0xFF
            if (length >= l4Offset + 16) {
                tcpWin = ((packet[l4Offset + 14].toInt() and 0xFF) shl 8) or (packet[l4Offset + 15].toInt() and 0xFF)
            }
        }

        return IpPacketHeader(
            ipVersion = 6,
            protocol = nextHeader,
            headerLength = l4Offset,
            totalLength = (40 + payloadLen).coerceAtMost(length),
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            tcpSeq = seq,
            tcpAck = ack,
            tcpFlags = tcpFlags,
            tcpHeaderLength = tcpHeaderLen,
            tcpWindow = tcpWin
        )
    }

    fun extractTransportPayload(packet: ByteArray, length: Int, header: IpPacketHeader): ByteArray {
        val safeTotal = header.totalLength.coerceAtMost(length)
        val offset = when (header.protocol) {
            PROTO_TCP -> header.headerLength + header.tcpHeaderLength
            PROTO_UDP -> header.headerLength + 8
            else -> return ByteArray(0)
        }
        if (offset >= safeTotal) return ByteArray(0)
        return packet.copyOfRange(offset, safeTotal)
    }

    /**
     * Parses both IPv4 and IPv6 UDP/TCP DNS queries on port 53.
     */
    fun parseDnsQuery(packet: ByteArray, length: Int): ParsedDnsPacket? {
        val ipHeader = extractIpHeader(packet, length) ?: return null
        if (ipHeader.destPort != DNS_PORT) return null

        val dnsOffset = when (ipHeader.protocol) {
            PROTO_UDP -> ipHeader.headerLength + 8
            PROTO_TCP -> {
                val tcpOffset = ipHeader.headerLength
                if (length < tcpOffset + 20) return null
                val dataOffset = ((packet[tcpOffset + 12].toInt() ushr 4) and 0x0F) * 4
                // TCP DNS payloads are prefixed by a 2-byte length field
                tcpOffset + dataOffset + 2
            }
            else -> return null
        }

        if (length < dnsOffset + 12) return null

        val txId = ((packet[dnsOffset].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 1].toInt() and 0xFF)
        val flags = ((packet[dnsOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 3].toInt() and 0xFF)
        if ((flags and 0x8000) != 0) return null // must be query

        val qdCount = ((packet[dnsOffset + 4].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val qNameResult = readDomainName(packet, length, dnsOffset + 12, dnsOffset) ?: return null
        val (domain, afterNameOffset) = qNameResult
        if (afterNameOffset + 4 > length) return null

        val qType = ((packet[afterNameOffset].toInt() and 0xFF) shl 8) or (packet[afterNameOffset + 1].toInt() and 0xFF)
        val qClass = ((packet[afterNameOffset + 2].toInt() and 0xFF) shl 8) or (packet[afterNameOffset + 3].toInt() and 0xFF)

        return ParsedDnsPacket(
            ipVersion = ipHeader.ipVersion,
            isTcp = ipHeader.protocol == PROTO_TCP,
            sourceIp = ipHeader.sourceIp,
            destIp = ipHeader.destIp,
            sourcePort = ipHeader.sourcePort,
            destPort = ipHeader.destPort,
            transactionId = txId,
            flags = flags,
            domain = domain,
            qType = qType,
            qClass = qClass,
            questionEndOffset = afterNameOffset + 4,
            dnsPayloadOffset = dnsOffset,
            rawDnsPayload = packet.copyOfRange(dnsOffset, length)
        )
    }

    // Backwards-compatible helper used across diagnostic probe and tests
    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedDnsPacket? {
        val parsed = parseDnsQuery(packet, length) ?: return null
        return if (parsed.ipVersion == 4 && !parsed.isTcp) parsed else null
    }

    /**
     * Layer 3 CNAME uncloaker: parses all RRs in the Answer section of an upstream DNS reply,
     * follows every CNAME (TYPE=5) chain (including 0xC0 compression pointers with cycle protection),
     * and returns the ordered list of canonical domains for inspection.
     */
    fun extractCnameChain(dnsPayload: ByteArray, length: Int = dnsPayload.size): List<String> {
        if (length < 12) return emptyList()
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        val anCount = ((dnsPayload[6].toInt() and 0xFF) shl 8) or (dnsPayload[7].toInt() and 0xFF)
        if (anCount == 0) return emptyList()

        var pos = 12
        val qnames = ArrayList<String>(qdCount.coerceAtMost(8))
        repeat(qdCount) {
            val res = readDomainName(dnsPayload, length, pos, 0) ?: return emptyList()
            qnames.add(res.first)
            pos = res.second + 4
            if (pos > length) return emptyList()
        }

        val edges = LinkedHashMap<String, MutableList<String>>()
        val allTargets = mutableListOf<String>()
        repeat(anCount) {
            if (pos >= length) return@repeat
            val nameRes = readDomainName(dnsPayload, length, pos, 0) ?: return@repeat
            val ownerName = nameRes.first
            pos = nameRes.second
            if (pos + 10 > length) return@repeat

            val rrType = ((dnsPayload[pos].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
            val rdLength = ((dnsPayload[pos + 8].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLength > length) return@repeat

            if (rrType == 5) { // CNAME
                readDomainName(dnsPayload, pos + rdLength, pos, 0)?.let { (target, _) ->
                    edges.getOrPut(ownerName) { mutableListOf() }.add(target)
                    allTargets.add(target)
                }
            }
            pos += rdLength
        }

        if (allTargets.isEmpty()) return emptyList()

        val orderedChain = LinkedHashSet<String>()
        val visitedNodes = HashSet<String>()
        val queue = ArrayDeque<String>()
        qnames.forEach { queue.addLast(it) }

        while (queue.isNotEmpty() && visitedNodes.size < 32) {
            val current = queue.removeFirst()
            if (!visitedNodes.add(current)) continue
            edges[current]?.forEach { nextTarget ->
                orderedChain.add(nextTarget)
                if (nextTarget !in visitedNodes) {
                    queue.addLast(nextTarget)
                }
            }
        }
        // Include any additional Answer CNAME targets not directly rooted at QNAME
        allTargets.forEach { orderedChain.add(it) }
        return orderedChain.toList()
    }

    fun parseDnsResponseCnames(dnsPayload: ByteArray, length: Int = dnsPayload.size): List<String> =
        extractCnameChain(dnsPayload, length)

    /**
     * Rewrites a blocked DNS query/response into a local sinkhole reply (`0.0.0.0` for `A`,
     * `::` for `AAAA`, TTL `60s`) wrapped in UDP/IPv4 or IPv6 headers ready for tun0.
     */
    fun rewriteDnsResponseAsBlocked(query: ParsedDnsPacket, zeroIpAnswer: Boolean = true): ByteArray =
        buildSinkholeDnsResponse(query, zeroIpAnswer)

    /**
     * Crafts an instant local sinkhole DNS response (0.0.0.0 for A, :: for AAAA, or NXDOMAIN)
     * wrapped in valid IPv4 or IPv6 + UDP headers so blocked ad requests resolve immediately without hanging.
     */
    fun buildSinkholeDnsResponse(query: ParsedDnsPacket, zeroIpAnswer: Boolean = true): ByteArray {
        val dnsPayload = buildSinkholeDnsPayload(query, zeroIpAnswer)
        return wrapDnsPayloadInUdpIp(query, dnsPayload)
    }

    /**
     * Builds an RFC-compliant SERVFAIL (RCODE = 2) DNS response for allowed domains when upstream
     * resolvers are temporarily unreachable so browsers do not cache 0.0.0.0.
     */
    fun buildServFailDnsResponse(query: ParsedDnsPacket): ByteArray {
        val qname = encodeDomainName(query.domain)
        val bos = ByteArrayOutputStream()
        bos.write((query.transactionId ushr 8) and 0xFF)
        bos.write(query.transactionId and 0xFF)
        bos.write(0x81) // QR=1, RD=1
        bos.write(0x82) // RA=1, RCODE=2 (SERVFAIL)
        bos.write(0x00); bos.write(0x01) // QDCOUNT=1
        bos.write(0x00); bos.write(0x00) // ANCOUNT=0
        bos.write(0x00); bos.write(0x00)
        bos.write(0x00); bos.write(0x00)
        bos.write(qname)
        bos.write((query.qType ushr 8) and 0xFF)
        bos.write(query.qType and 0xFF)
        bos.write((query.qClass ushr 8) and 0xFF)
        bos.write(query.qClass and 0xFF)
        return wrapDnsPayloadInUdpIp(query, bos.toByteArray())
    }

    fun buildSinkholeDnsPayload(query: ParsedDnsPacket, zeroIpAnswer: Boolean = true): ByteArray {
        val qname = encodeDomainName(query.domain)
        val includeZeroRecord = zeroIpAnswer && (query.qType == 1 || query.qType == 28)

        val bos = ByteArrayOutputStream()
        // Transaction ID
        bos.write((query.transactionId ushr 8) and 0xFF)
        bos.write(query.transactionId and 0xFF)
        // Flags: QR=1, RD=1, RA=1, RCODE=0 (if zero-IP answer) else 3 (NXDOMAIN)
        bos.write(0x81)
        bos.write(if (includeZeroRecord) 0x80 else 0x83)
        // QDCOUNT = 1
        bos.write(0x00)
        bos.write(0x01)
        // ANCOUNT = 1 or 0
        bos.write(0x00)
        bos.write(if (includeZeroRecord) 0x01 else 0x00)
        // NSCOUNT = 0, ARCOUNT = 0
        bos.write(0x00); bos.write(0x00)
        bos.write(0x00); bos.write(0x00)

        // Question
        bos.write(qname)
        bos.write((query.qType ushr 8) and 0xFF)
        bos.write(query.qType and 0xFF)
        bos.write((query.qClass ushr 8) and 0xFF)
        bos.write(query.qClass and 0xFF)

        // Answer: pointer 0xC00C to QNAME -> 0.0.0.0 (A) or :: (AAAA)
        if (includeZeroRecord) {
            bos.write(0xC0)
            bos.write(0x0C)
            bos.write((query.qType ushr 8) and 0xFF)
            bos.write(query.qType and 0xFF)
            bos.write(0x00)
            bos.write(0x01) // IN
            // TTL = 60s
            bos.write(0x00); bos.write(0x00); bos.write(0x00); bos.write(60)
            if (query.qType == 1) {
                bos.write(0x00); bos.write(0x04)
                bos.write(0); bos.write(0); bos.write(0); bos.write(0)
            } else {
                bos.write(0x00); bos.write(0x10)
                repeat(16) { bos.write(0) }
            }
        }
        return bos.toByteArray()
    }

    fun wrapDnsPayloadInUdpIp(query: ParsedDnsPacket, dnsPayload: ByteArray): ByteArray {
        return wrapUdpPayloadInIpPacket(
            ipVersion = query.ipVersion,
            srcIp = query.destIp,
            dstIp = query.sourceIp,
            srcPort = query.destPort,
            dstPort = query.sourcePort,
            payload = dnsPayload
        )
    }

    fun wrapUdpPayloadInIpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        return if (ipVersion == 6) {
            val totalLength = 40 + udpLength
            val out = ByteArray(totalLength)
            out[0] = 0x60
            out[4] = ((udpLength ushr 8) and 0xFF).toByte()
            out[5] = (udpLength and 0xFF).toByte()
            out[6] = PROTO_UDP.toByte()
            out[7] = 64
            System.arraycopy(srcIp, 0, out, 8, 16)
            System.arraycopy(dstIp, 0, out, 24, 16)
            out[40] = ((srcPort ushr 8) and 0xFF).toByte()
            out[41] = (srcPort and 0xFF).toByte()
            out[42] = ((dstPort ushr 8) and 0xFF).toByte()
            out[43] = (dstPort and 0xFF).toByte()
            out[44] = ((udpLength ushr 8) and 0xFF).toByte()
            out[45] = (udpLength and 0xFF).toByte()
            System.arraycopy(payload, 0, out, 48, payload.size)
            val checksum = computeTransportChecksumV6(out, 8, 24, 40, udpLength, PROTO_UDP)
            out[46] = ((checksum ushr 8) and 0xFF).toByte()
            out[47] = (checksum and 0xFF).toByte()
            out
        } else {
            val totalLength = 20 + udpLength
            val out = ByteArray(totalLength)
            out[0] = 0x45
            out[2] = ((totalLength ushr 8) and 0xFF).toByte()
            out[3] = (totalLength and 0xFF).toByte()
            out[5] = 0x02
            out[6] = 0x40
            out[8] = 64
            out[9] = PROTO_UDP.toByte()
            System.arraycopy(srcIp, 0, out, 12, 4)
            System.arraycopy(dstIp, 0, out, 16, 4)
            val ipChecksum = computeChecksum(out, 0, 20)
            out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
            out[11] = (ipChecksum and 0xFF).toByte()

            out[20] = ((srcPort ushr 8) and 0xFF).toByte()
            out[21] = (srcPort and 0xFF).toByte()
            out[22] = ((dstPort ushr 8) and 0xFF).toByte()
            out[23] = (dstPort and 0xFF).toByte()
            out[24] = ((udpLength ushr 8) and 0xFF).toByte()
            out[25] = (udpLength and 0xFF).toByte()
            System.arraycopy(payload, 0, out, 28, payload.size)
            val udpChecksum = computeTransportChecksumV4(out, 12, 16, 20, udpLength, PROTO_UDP)
            out[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
            out[27] = (udpChecksum and 0xFF).toByte()
            out
        }
    }

    /**
     * Builds an arbitrary IPv4 or IPv6 TCP segment (SYN-ACK, ACK, PSH-ACK, FIN-ACK, or RST-ACK).
     */
    fun buildTcpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray? = null,
        mssOption: Int? = null
    ): ByteArray {
        val tcpHeaderLen = if (mssOption != null) 24 else 20
        val payloadLen = payload?.size ?: 0
        val tcpTotalLen = tcpHeaderLen + payloadLen
        val clampedWindow = windowSize.coerceIn(0, 65535)

        val out: ByteArray
        val tcpOffset: Int
        if (ipVersion == 6) {
            val totalLength = 40 + tcpTotalLen
            out = ByteArray(totalLength)
            out[0] = 0x60
            out[4] = ((tcpTotalLen ushr 8) and 0xFF).toByte()
            out[5] = (tcpTotalLen and 0xFF).toByte()
            out[6] = PROTO_TCP.toByte()
            out[7] = 64
            System.arraycopy(srcIp, 0, out, 8, 16)
            System.arraycopy(dstIp, 0, out, 24, 16)
            tcpOffset = 40
        } else {
            val totalLength = 20 + tcpTotalLen
            out = ByteArray(totalLength)
            out[0] = 0x45
            out[2] = ((totalLength ushr 8) and 0xFF).toByte()
            out[3] = (totalLength and 0xFF).toByte()
            out[6] = 0x40
            out[8] = 64
            out[9] = PROTO_TCP.toByte()
            System.arraycopy(srcIp, 0, out, 12, 4)
            System.arraycopy(dstIp, 0, out, 16, 4)
            val ipChecksum = computeChecksum(out, 0, 20)
            out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
            out[11] = (ipChecksum and 0xFF).toByte()
            tcpOffset = 20
        }

        out[tcpOffset] = ((srcPort ushr 8) and 0xFF).toByte()
        out[tcpOffset + 1] = (srcPort and 0xFF).toByte()
        out[tcpOffset + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        out[tcpOffset + 3] = (dstPort and 0xFF).toByte()
        writeUInt32(out, tcpOffset + 4, seqNum and 0xFFFFFFFFL)
        writeUInt32(out, tcpOffset + 8, ackNum and 0xFFFFFFFFL)
        out[tcpOffset + 12] = if (mssOption != null) 0x60 else 0x50
        out[tcpOffset + 13] = (flags and 0xFF).toByte()
        out[tcpOffset + 14] = ((clampedWindow ushr 8) and 0xFF).toByte()
        out[tcpOffset + 15] = (clampedWindow and 0xFF).toByte()

        if (mssOption != null) {
            out[tcpOffset + 20] = 0x02 // Kind: MSS
            out[tcpOffset + 21] = 0x04 // Length: 4
            out[tcpOffset + 22] = ((mssOption ushr 8) and 0xFF).toByte()
            out[tcpOffset + 23] = (mssOption and 0xFF).toByte()
        }

        if (payload != null && payload.isNotEmpty()) {
            System.arraycopy(payload, 0, out, tcpOffset + tcpHeaderLen, payload.size)
        }

        val tcpChecksum = if (ipVersion == 6) {
            computeTransportChecksumV6(out, 8, 24, 40, tcpTotalLen, PROTO_TCP)
        } else {
            computeTransportChecksumV4(out, 12, 16, 20, tcpTotalLen, PROTO_TCP)
        }
        out[tcpOffset + 16] = ((tcpChecksum ushr 8) and 0xFF).toByte()
        out[tcpOffset + 17] = (tcpChecksum and 0xFF).toByte()
        return out
    }

    /**
     * Builds an immediate ICMPv4/ICMPv6 Port Unreachable packet for blocked UDP/QUIC sockets
     * so blocked apps fail immediately rather than hanging for UDP timeouts.
     */
    fun buildIcmpPortUnreachable(
        originalPacket: ByteArray,
        length: Int,
        header: IpPacketHeader
    ): ByteArray? {
        if (length < header.headerLength) return null
        return if (header.ipVersion == 6) {
            val embeddedLen = length.coerceAtMost(1232)
            val icmpLen = 8 + embeddedLen
            val totalLen = 40 + icmpLen
            val out = ByteArray(totalLen)
            out[0] = 0x60
            out[4] = ((icmpLen ushr 8) and 0xFF).toByte()
            out[5] = (icmpLen and 0xFF).toByte()
            out[6] = PROTO_ICMPV6.toByte()
            out[7] = 64
            System.arraycopy(header.destIp, 0, out, 8, 16)
            System.arraycopy(header.sourceIp, 0, out, 24, 16)
            out[40] = 0x01 // Destination Unreachable
            out[41] = 0x04 // Port Unreachable
            System.arraycopy(originalPacket, 0, out, 48, embeddedLen)
            val checksum = computeTransportChecksumV6(out, 8, 24, 40, icmpLen, PROTO_ICMPV6)
            out[42] = ((checksum ushr 8) and 0xFF).toByte()
            out[43] = (checksum and 0xFF).toByte()
            out
        } else {
            val embeddedLen = length.coerceAtMost(header.headerLength + 8)
            val icmpLen = 8 + embeddedLen
            val totalLen = 20 + icmpLen
            val out = ByteArray(totalLen)
            out[0] = 0x45
            out[2] = ((totalLen ushr 8) and 0xFF).toByte()
            out[3] = (totalLen and 0xFF).toByte()
            out[6] = 0x40
            out[8] = 64
            out[9] = PROTO_ICMPV4.toByte()
            System.arraycopy(header.destIp, 0, out, 12, 4)
            System.arraycopy(header.sourceIp, 0, out, 16, 4)
            val ipChecksum = computeChecksum(out, 0, 20)
            out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
            out[11] = (ipChecksum and 0xFF).toByte()

            out[20] = 0x03 // Destination Unreachable
            out[21] = 0x03 // Port Unreachable
            System.arraycopy(originalPacket, 0, out, 28, embeddedLen)
            val icmpChecksum = computeChecksum(out, 20, icmpLen)
            out[22] = ((icmpChecksum ushr 8) and 0xFF).toByte()
            out[23] = (icmpChecksum and 0xFF).toByte()
            out
        }
    }

    /**
     * Builds an immediate TCP RST+ACK packet for IPv4 or IPv6 so blocked HTTP/HTTPS ad sockets
     * close cleanly without hanging or leaving blank white ad containers.
     */
    fun buildTcpRstResponse(header: IpPacketHeader): ByteArray? {
        if (header.protocol != PROTO_TCP) return null
        val isSyn = (header.tcpFlags and 0x02) != 0
        val ackNum = (header.tcpSeq + (if (isSyn) 1L else header.tcpPayloadLength.coerceAtLeast(1).toLong())) and 0xFFFFFFFFL
        val seqNum = header.tcpAck and 0xFFFFFFFFL
        return buildTcpPacket(
            ipVersion = header.ipVersion,
            srcIp = header.destIp,
            dstIp = header.sourceIp,
            srcPort = header.destPort,
            dstPort = header.sourcePort,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = 0x14 // RST + ACK
        )
    }

    fun rewriteDnsTransactionId(dnsResponse: ByteArray, transactionId: Int): ByteArray {
        if (dnsResponse.size < 2) return dnsResponse
        val copy = dnsResponse.copyOf()
        copy[0] = ((transactionId ushr 8) and 0xFF).toByte()
        copy[1] = (transactionId and 0xFF).toByte()
        return copy
    }

    /**
     * Forwards an allowed DNS query to system ISP DNS first (lowest latency) and falls back
     * to clean public resolvers. Protected via VpnService.protect so upstream traffic bypasses tun0.
     */
    fun forwardDnsQueryWithFallback(
        dnsQueryPayload: ByteArray,
        systemDnsServers: List<String>,
        protectSocket: (DatagramSocket) -> Boolean,
        preferIpv6: Boolean = false
    ): ByteArray? {
        val fallbackPool = if (preferIpv6) {
            CLEAN_UPSTREAM_DNS_V6_LIST + CLEAN_UPSTREAM_DNS_LIST
        } else {
            CLEAN_UPSTREAM_DNS_LIST + CLEAN_UPSTREAM_DNS_V6_LIST
        }
        val candidates = (systemDnsServers + fallbackPool).distinct()
        for (dnsIp in candidates) {
            val response = runCatching {
                DatagramSocket().use { socket ->
                    if (!protectSocket(socket)) return@use null
                    socket.soTimeout = 600
                    val addr = InetAddress.getByName(dnsIp)
                    val outPkt = DatagramPacket(dnsQueryPayload, dnsQueryPayload.size, addr, DNS_PORT)
                    socket.send(outPkt)
                    val recvBuf = ByteArray(4096)
                    val inPkt = DatagramPacket(recvBuf, recvBuf.size)
                    socket.receive(inPkt)
                    recvBuf.copyOfRange(0, inPkt.length)
                }
            }.getOrNull()
            if (response != null && response.size >= 12) return response
        }
        return null
    }

    /**
     * Routes DNS-over-TCP (RFC 1035 2-byte length framing) through a local SOCKS5 proxy (e.g., Orbot 127.0.0.1:9050)
     * so DNS queries exit alongside proxied TCP traffic instead of leaking over ISP UDP DNS.
     */
    fun forwardDnsViaSocks5(
        dnsQueryPayload: ByteArray,
        socksHost: String,
        socksPort: Int,
        protectTcpSocket: (java.net.Socket) -> Boolean
    ): ByteArray? {
        for (targetDnsIp in CLEAN_UPSTREAM_DNS_LIST) {
            val reply = runCatching {
                java.net.Socket().use { sock ->
                    if (!protectTcpSocket(sock)) return@use null
                    sock.soTimeout = 2500
                    sock.tcpNoDelay = true
                    sock.connect(java.net.InetSocketAddress(socksHost, socksPort), 1500)
                    val out = sock.getOutputStream()
                    val inp = sock.getInputStream()

                    // SOCKS5 Greeting
                    out.write(Socks5WireCodec.buildGreeting())
                    out.flush()
                    val greetReply = ByteArray(2)
                    if (inp.read(greetReply) < 2 || !Socks5WireCodec.isGreetingAccepted(greetReply, 2)) {
                        return@use null
                    }

                    // SOCKS5 CONNECT to target DNS port 53
                    val dnsBytes = InetAddress.getByName(targetDnsIp).address
                    out.write(Socks5WireCodec.buildConnectRequest(dnsBytes, DNS_PORT))
                    out.flush()
                    val head = ByteArray(4)
                    if (inp.read(head) < 4 || head[1] != 0x00.toByte()) return@use null
                    val addrLen = when (head[3].toInt() and 0xFF) {
                        0x01 -> 4 + 2
                        0x04 -> 16 + 2
                        0x03 -> {
                            val dLen = inp.read()
                            if (dLen < 0) return@use null
                            dLen + 2
                        }
                        else -> 6
                    }
                    val skipBuf = ByteArray(addrLen)
                    var skipped = 0
                    while (skipped < addrLen) {
                        val r = inp.read(skipBuf, skipped, addrLen - skipped)
                        if (r <= 0) return@use null
                        skipped += r
                    }

                    // RFC 1035 TCP DNS framing (2-byte big-endian length + query)
                    val lenPrefix = byteArrayOf(
                        ((dnsQueryPayload.size ushr 8) and 0xFF).toByte(),
                        (dnsQueryPayload.size and 0xFF).toByte()
                    )
                    out.write(lenPrefix)
                    out.write(dnsQueryPayload)
                    out.flush()

                    val lenHdr = ByteArray(2)
                    var readLen = 0
                    while (readLen < 2) {
                        val r = inp.read(lenHdr, readLen, 2 - readLen)
                        if (r <= 0) return@use null
                        readLen += r
                    }
                    val respLen = ((lenHdr[0].toInt() and 0xFF) shl 8) or (lenHdr[1].toInt() and 0xFF)
                    if (respLen < 12 || respLen > 4096) return@use null
                    val resp = ByteArray(respLen)
                    var totalRead = 0
                    while (totalRead < respLen) {
                        val r = inp.read(resp, totalRead, respLen - totalRead)
                        if (r <= 0) return@use null
                        totalRead += r
                    }
                    resp
                }
            }.getOrNull()
            if (reply != null) return reply
        }
        return null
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
        out[2] = ((totalLength ushr 8) and 0xFF).toByte()
        out[3] = (totalLength and 0xFF).toByte()
        out[5] = 0x01
        out[6] = 0x40
        out[8] = 64
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        val ipChecksum = computeChecksum(out, 0, 20)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        out[20] = ((srcPort ushr 8) and 0xFF).toByte()
        out[21] = (srcPort and 0xFF).toByte()
        out[23] = 53
        out[24] = ((udpLength ushr 8) and 0xFF).toByte()
        out[25] = (udpLength and 0xFF).toByte()

        val d = 28
        out[d] = ((transactionId ushr 8) and 0xFF).toByte()
        out[d + 1] = (transactionId and 0xFF).toByte()
        out[d + 2] = 0x01
        out[d + 5] = 0x01

        System.arraycopy(qname, 0, out, d + 12, qname.size)
        val qEnd = d + 12 + qname.size
        out[qEnd] = ((qType ushr 8) and 0xFF).toByte()
        out[qEnd + 1] = (qType and 0xFF).toByte()
        out[qEnd + 3] = 0x01

        val udpChecksum = computeTransportChecksumV4(out, 12, 16, 20, udpLength, PROTO_UDP)
        out[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
        out[27] = (udpChecksum and 0xFF).toByte()

        return out
    }

    fun buildTestIpv6UdpDnsQuery(
        domain: String,
        qType: Int = 28,
        transactionId: Int = 0x6C63
    ): ByteArray {
        val qname = encodeDomainName(domain)
        val dnsPayloadSize = 12 + qname.size + 4
        val udpLength = 8 + dnsPayloadSize
        val totalLength = 40 + udpLength

        val srcIp = InetAddress.getByName("fd00:111:222::1").address
        val dstIp = InetAddress.getByName("fd00:111:222::2").address

        val out = ByteArray(totalLength)
        out[0] = 0x60
        out[4] = ((udpLength ushr 8) and 0xFF).toByte()
        out[5] = (udpLength and 0xFF).toByte()
        out[6] = PROTO_UDP.toByte()
        out[7] = 64
        System.arraycopy(srcIp, 0, out, 8, 16)
        System.arraycopy(dstIp, 0, out, 24, 16)

        out[40] = 0xC9.toByte()
        out[41] = 0x10
        out[43] = 53
        out[44] = ((udpLength ushr 8) and 0xFF).toByte()
        out[45] = (udpLength and 0xFF).toByte()

        val d = 48
        out[d] = ((transactionId ushr 8) and 0xFF).toByte()
        out[d + 1] = (transactionId and 0xFF).toByte()
        out[d + 2] = 0x01
        out[d + 5] = 0x01
        System.arraycopy(qname, 0, out, d + 12, qname.size)
        val qEnd = d + 12 + qname.size
        out[qEnd] = ((qType ushr 8) and 0xFF).toByte()
        out[qEnd + 1] = (qType and 0xFF).toByte()
        out[qEnd + 3] = 0x01

        val checksum = computeTransportChecksumV6(out, 8, 24, 40, udpLength, PROTO_UDP)
        out[46] = ((checksum ushr 8) and 0xFF).toByte()
        out[47] = (checksum and 0xFF).toByte()
        return out
    }

    private fun writeTcpRstHeader(
        out: ByteArray,
        offset: Int,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long
    ) {
        out[offset] = ((srcPort ushr 8) and 0xFF).toByte()
        out[offset + 1] = (srcPort and 0xFF).toByte()
        out[offset + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        out[offset + 3] = (dstPort and 0xFF).toByte()
        writeUInt32(out, offset + 4, seqNum)
        writeUInt32(out, offset + 8, ackNum)
        out[offset + 12] = 0x50 // Data offset = 5 (20 bytes)
        out[offset + 13] = 0x14 // RST (0x04) + ACK (0x10)
    }

    private fun readUInt32(data: ByteArray, offset: Int): Long {
        return ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)
    }

    private fun writeUInt32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value ushr 24) and 0xFF).toByte()
        data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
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
        val visitedOffsets = HashSet<Int>(8)

        while (pos in dnsBaseOffset until limit && hops < 64) {
            if (!visitedOffsets.add(pos)) return null
            hops++
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOffset = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= limit) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                val targetPos = dnsBaseOffset + ptr
                if (targetPos < dnsBaseOffset || targetPos >= limit) return null
                if (!jumped) endOffset = pos + 2
                pos = targetPos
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

    private fun computeTransportChecksumV4(
        packet: ByteArray,
        srcIpOffset: Int,
        dstIpOffset: Int,
        transportOffset: Int,
        transportLength: Int,
        protocol: Int
    ): Int {
        val pseudo = ByteBuffer.allocate(12 + transportLength)
        pseudo.put(packet, srcIpOffset, 4)
        pseudo.put(packet, dstIpOffset, 4)
        pseudo.put(0.toByte())
        pseudo.put(protocol.toByte())
        pseudo.putShort(transportLength.toShort())
        pseudo.put(packet, transportOffset, transportLength)
        val arr = pseudo.array()
        val csumIdx = if (protocol == PROTO_TCP) 12 + 16 else 12 + 6
        arr[csumIdx] = 0
        arr[csumIdx + 1] = 0
        val checksum = computeChecksum(arr, 0, arr.size)
        return if (protocol == PROTO_UDP && checksum == 0) 0xFFFF else checksum
    }

    private fun computeTransportChecksumV6(
        packet: ByteArray,
        srcIpOffset: Int,
        dstIpOffset: Int,
        transportOffset: Int,
        transportLength: Int,
        protocol: Int
    ): Int {
        val pseudo = ByteBuffer.allocate(40 + transportLength)
        pseudo.put(packet, srcIpOffset, 16)
        pseudo.put(packet, dstIpOffset, 16)
        pseudo.putInt(transportLength)
        pseudo.put(0.toByte())
        pseudo.put(0.toByte())
        pseudo.put(0.toByte())
        pseudo.put(protocol.toByte())
        pseudo.put(packet, transportOffset, transportLength)
        val arr = pseudo.array()
        val csumIdx = when (protocol) {
            PROTO_TCP -> 40 + 16
            PROTO_ICMPV6 -> 40 + 2
            else -> 40 + 6
        }
        arr[csumIdx] = 0
        arr[csumIdx + 1] = 0
        val checksum = computeChecksum(arr, 0, arr.size)
        return if (protocol == PROTO_UDP && checksum == 0) 0xFFFF else checksum
    }
}
