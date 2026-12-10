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
    val tcpFlags: Int = 0
) {
    val destIpString: String
        get() = formatIp(destIp)

    val sourceIpString: String
        get() = formatIp(sourceIp)

    val tcpPayloadLength: Int
        get() {
            if (protocol != 6) return 0
            val tcpHeaderLen = 20 // minimum; caller can compute actual if needed
            return (totalLength - headerLength - tcpHeaderLen).coerceAtLeast(0)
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

    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    val CLEAN_UPSTREAM_DNS_LIST = listOf("9.9.9.9", "1.1.1.1", "94.140.14.14")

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

        if ((protocol == PROTO_TCP || protocol == PROTO_UDP) && length >= ihl + 4) {
            srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        }
        if (protocol == PROTO_TCP && length >= ihl + 14) {
            seq = readUInt32(packet, ihl + 4)
            ack = readUInt32(packet, ihl + 8)
            tcpFlags = packet[ihl + 13].toInt() and 0xFF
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
            tcpFlags = tcpFlags
        )
    }

    private fun extractIpv6Header(packet: ByteArray, length: Int): IpPacketHeader? {
        if (length < 40) return null
        val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val nextHeader = packet[6].toInt() and 0xFF
        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)

        var srcPort = 0
        var dstPort = 0
        var seq = 0L
        var ack = 0L
        var tcpFlags = 0

        if ((nextHeader == PROTO_TCP || nextHeader == PROTO_UDP) && length >= 44) {
            srcPort = ((packet[40].toInt() and 0xFF) shl 8) or (packet[41].toInt() and 0xFF)
            dstPort = ((packet[42].toInt() and 0xFF) shl 8) or (packet[43].toInt() and 0xFF)
        }
        if (nextHeader == PROTO_TCP && length >= 54) {
            seq = readUInt32(packet, 44)
            ack = readUInt32(packet, 48)
            tcpFlags = packet[53].toInt() and 0xFF
        }

        return IpPacketHeader(
            ipVersion = 6,
            protocol = nextHeader,
            headerLength = 40,
            totalLength = (40 + payloadLen).coerceAtMost(length),
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            tcpSeq = seq,
            tcpAck = ack,
            tcpFlags = tcpFlags
        )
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
     * Layer 3 CNAME extractor: parses DNS wire-format response packets and returns all CNAME targets
     * found in the Answer section so RuleEngine can unmask first-party CNAME cloaks.
     */
    fun parseDnsResponseCnames(dnsPayload: ByteArray, length: Int = dnsPayload.size): List<String> {
        if (length < 12) return emptyList()
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        val anCount = ((dnsPayload[6].toInt() and 0xFF) shl 8) or (dnsPayload[7].toInt() and 0xFF)
        if (anCount == 0) return emptyList()

        var pos = 12
        repeat(qdCount) {
            val res = readDomainName(dnsPayload, length, pos, 0) ?: return emptyList()
            pos = res.second + 4
            if (pos > length) return emptyList()
        }

        val cnames = mutableListOf<String>()
        repeat(anCount) {
            if (pos >= length) return cnames
            val nameRes = readDomainName(dnsPayload, length, pos, 0) ?: return cnames
            pos = nameRes.second
            if (pos + 10 > length) return cnames

            val rrType = ((dnsPayload[pos].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
            val rdLength = ((dnsPayload[pos + 8].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLength > length) return cnames

            if (rrType == 5) { // CNAME
                readDomainName(dnsPayload, pos + rdLength, pos, 0)?.let { (target, _) ->
                    cnames.add(target)
                }
            }
            pos += rdLength
        }
        return cnames
    }

    /**
     * Crafts an instant local sinkhole DNS response (0.0.0.0 for A, :: for AAAA, or NXDOMAIN)
     * wrapped in valid IPv4 or IPv6 + UDP headers so blocked ad requests resolve immediately without hanging.
     */
    fun buildSinkholeDnsResponse(query: ParsedDnsPacket, zeroIpAnswer: Boolean = true): ByteArray {
        val dnsPayload = buildSinkholeDnsPayload(query, zeroIpAnswer)
        return wrapDnsPayloadInUdpIp(query, dnsPayload)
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
        val udpLength = 8 + dnsPayload.size
        return if (query.ipVersion == 6) {
            val totalLength = 40 + udpLength
            val out = ByteArray(totalLength)
            out[0] = 0x60
            out[4] = ((udpLength ushr 8) and 0xFF).toByte()
            out[5] = (udpLength and 0xFF).toByte()
            out[6] = PROTO_UDP.toByte()
            out[7] = 64
            System.arraycopy(query.destIp, 0, out, 8, 16)
            System.arraycopy(query.sourceIp, 0, out, 24, 16)
            out[40] = ((query.destPort ushr 8) and 0xFF).toByte()
            out[41] = (query.destPort and 0xFF).toByte()
            out[42] = ((query.sourcePort ushr 8) and 0xFF).toByte()
            out[43] = (query.sourcePort and 0xFF).toByte()
            out[44] = ((udpLength ushr 8) and 0xFF).toByte()
            out[45] = (udpLength and 0xFF).toByte()
            System.arraycopy(dnsPayload, 0, out, 48, dnsPayload.size)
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
            System.arraycopy(dnsPayload, 0, out, 28, dnsPayload.size)
            val udpChecksum = computeTransportChecksumV4(out, 12, 16, 20, udpLength, PROTO_UDP)
            out[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
            out[27] = (udpChecksum and 0xFF).toByte()
            out
        }
    }

    /**
     * Builds an immediate TCP RST+ACK packet for IPv4 or IPv6 so blocked HTTP/HTTPS ad sockets
     * close cleanly without hanging or leaving blank white ad containers.
     */
    fun buildTcpRstResponse(header: IpPacketHeader): ByteArray? {
        if (header.protocol != PROTO_TCP) return null
        val tcpLen = 20
        val isSyn = (header.tcpFlags and 0x02) != 0
        val ackNum = (header.tcpSeq + (if (isSyn) 1L else header.tcpPayloadLength.coerceAtLeast(1).toLong())) and 0xFFFFFFFFL
        val seqNum = header.tcpAck and 0xFFFFFFFFL

        return if (header.ipVersion == 6) {
            val totalLength = 40 + tcpLen
            val out = ByteArray(totalLength)
            out[0] = 0x60
            out[4] = 0x00
            out[5] = tcpLen.toByte()
            out[6] = PROTO_TCP.toByte()
            out[7] = 64
            System.arraycopy(header.destIp, 0, out, 8, 16)
            System.arraycopy(header.sourceIp, 0, out, 24, 16)

            writeTcpRstHeader(out, 40, header.destPort, header.sourcePort, seqNum, ackNum)
            val checksum = computeTransportChecksumV6(out, 8, 24, 40, tcpLen, PROTO_TCP)
            out[56] = ((checksum ushr 8) and 0xFF).toByte()
            out[57] = (checksum and 0xFF).toByte()
            out
        } else {
            val totalLength = 20 + tcpLen
            val out = ByteArray(totalLength)
            out[0] = 0x45
            out[2] = ((totalLength ushr 8) and 0xFF).toByte()
            out[3] = (totalLength and 0xFF).toByte()
            out[6] = 0x40
            out[8] = 64
            out[9] = PROTO_TCP.toByte()
            System.arraycopy(header.destIp, 0, out, 12, 4)
            System.arraycopy(header.sourceIp, 0, out, 16, 4)
            val ipChecksum = computeChecksum(out, 0, 20)
            out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
            out[11] = (ipChecksum and 0xFF).toByte()

            writeTcpRstHeader(out, 20, header.destPort, header.sourcePort, seqNum, ackNum)
            val checksum = computeTransportChecksumV4(out, 12, 16, 20, tcpLen, PROTO_TCP)
            out[36] = ((checksum ushr 8) and 0xFF).toByte()
            out[37] = (checksum and 0xFF).toByte()
            out
        }
    }

    /**
     * Forwards an allowed DNS query to clean upstream DNS with automatic fallback to system DNS.
     * Protected via VpnService.protect so upstream traffic bypasses tun0.
     */
    fun forwardDnsQueryWithFallback(
        dnsQueryPayload: ByteArray,
        systemDnsServers: List<String>,
        protectSocket: (DatagramSocket) -> Boolean
    ): ByteArray? {
        val candidates = (CLEAN_UPSTREAM_DNS_LIST + systemDnsServers).distinct()
        for (dnsIp in candidates) {
            val response = runCatching {
                DatagramSocket().use { socket ->
                    if (!protectSocket(socket)) return@use null
                    socket.soTimeout = 1800
                    val addr = InetAddress.getByName(dnsIp)
                    val outPkt = DatagramPacket(dnsQueryPayload, dnsQueryPayload.size, addr, DNS_PORT)
                    socket.send(outPkt)
                    val recvBuf = ByteArray(4096)
                    val inPkt = DatagramPacket(recvBuf, recvBuf.size)
                    socket.receive(inPkt)
                    recvBuf.copyOfRange(0, inPkt.length)
                }
            }.getOrNull()
            if (response != null) return response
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
        val csumIdx = if (protocol == PROTO_TCP) 40 + 16 else 40 + 6
        arr[csumIdx] = 0
        arr[csumIdx + 1] = 0
        val checksum = computeChecksum(arr, 0, arr.size)
        return if (protocol == PROTO_UDP && checksum == 0) 0xFFFF else checksum
    }
}
