package com.example.vpn

import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode
import com.example.engine.DnsPacketParser
import com.example.engine.IpPacketHeader
import com.example.engine.RuleEngine
import com.example.engine.Socks5WireCodec
import com.example.engine.TlsSniInspector
import java.io.Closeable
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * Non-blocking Java NIO TCP + UDP user-space tunnel forwarder.
 * Enables full-route (0.0.0.0/0 + ::/0) firewall enforcement without breaking browser speed,
 * while inspecting the first outbound TLS SNI / HTTP Host on port 443/80 with exact app attribution.
 */
class TunSessionProxy(
    private val protectSocket: (Socket) -> Boolean,
    private val protectDatagramSocket: (DatagramSocket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
    private val getSettings: () -> FirewallSettings,
    private val getRuleEngine: () -> RuleEngine,
    private val getCustomRules: () -> List<CustomDomainRuleEntity>,
    private val isScreenOff: () -> Boolean,
    private val onEventLog: (
        appName: String,
        packageName: String,
        domain: String,
        queryType: String,
        isBlocked: Boolean,
        blockReason: BlockReason,
        companyName: String?,
        trackerCategory: String?
    ) -> Unit
) : Closeable {

    companion object {
        private const val TCP_MSS = 1440
        private const val MAX_TCP_SESSIONS = 1024
        private const val MAX_UDP_SESSIONS = 1024
        private const val MAX_OUTBOUND_QUEUE_BYTES = 2 * 1024 * 1024
        private const val SOCKET_BUFFER_BYTES = 2 * 1024 * 1024

        private const val FLAG_FIN = 0x01
        private const val FLAG_SYN = 0x02
        private const val FLAG_RST = 0x04
        private const val FLAG_PSH = 0x08
        private const val FLAG_ACK = 0x10

        private const val TCP_CONNECT_TIMEOUT_MS = 12_000L
        private const val TCP_IDLE_TIMEOUT_MS = 300_000L
        private const val TCP_CLOSING_LINGER_MS = 4_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
    }

    private enum class TcpState {
        CONNECTING,
        SOCKS5_GREETING,
        SOCKS5_REQUEST,
        ESTABLISHED,
        CLOSING
    }

    private sealed class ProxySession {
        abstract val keyStr: String
        abstract var lastActivityMs: Long
        abstract fun closeQuietly()
    }

    private class TcpSession(
        override val keyStr: String,
        val ipVersion: Int,
        val tunClientIp: ByteArray,
        val remoteIp: ByteArray,
        val tunClientPort: Int,
        val remotePort: Int,
        val initialClientSeq: Long,
        var expectedClientSeq: Long,
        var ourSeq: Long,
        var lastClientAck: Long,
        var clientWindow: Int,
        val channel: SocketChannel,
        val appName: String,
        val packageName: String,
        val isAppAdBlockEnabled: Boolean,
        val useSocks5Proxy: Boolean = false
    ) : ProxySession() {
        var selectionKey: SelectionKey? = null
        var state: TcpState = TcpState.CONNECTING
        var inspectedHost: Boolean = false
        var clientFinReceived: Boolean = false
        var remoteFinSent: Boolean = false
        var closingSinceMs: Long = 0L
        val outboundQueue = ArrayDeque<ByteBuffer>()
        var queuedBytes: Int = 0
        val socksReplyBuf = ByteArray(64)
        var socksReplyLen: Int = 0
        override var lastActivityMs: Long = System.currentTimeMillis()

        override fun closeQuietly() {
            runCatching { selectionKey?.cancel() }
            runCatching { channel.close() }
            outboundQueue.clear()
            queuedBytes = 0
        }
    }

    private class UdpSession(
        override val keyStr: String,
        val ipVersion: Int,
        val tunClientIp: ByteArray,
        val remoteIp: ByteArray,
        val tunClientPort: Int,
        val remotePort: Int,
        val channel: DatagramChannel
    ) : ProxySession() {
        var selectionKey: SelectionKey? = null
        override var lastActivityMs: Long = System.currentTimeMillis()

        override fun closeQuietly() {
            runCatching { selectionKey?.cancel() }
            runCatching { channel.close() }
        }
    }

    private val closed = AtomicBoolean(false)
    private val wakeupPending = AtomicBoolean(false)
    private val selector: Selector = Selector.open()
    private val pendingTasks = ConcurrentLinkedQueue<() -> Unit>()
    private val tcpSessions = ConcurrentHashMap<String, TcpSession>()
    private val udpSessions = ConcurrentHashMap<String, UdpSession>()
    private val tcpReadBuf = ByteArray(TCP_MSS)
    private val udpReadBuf = ByteBuffer.allocateDirect(2048)

    private val selectorThread: Thread = thread(
        start = true,
        isDaemon = true,
        name = "LeakCordon-TunProxy"
    ) {
        runSelectorLoop()
    }

    fun handleTcpPacket(
        header: IpPacketHeader,
        rawPacket: ByteArray,
        length: Int,
        ownerPkg: String,
        appLabel: String,
        isAppAdBlockEnabled: Boolean
    ) {
        if (closed.get()) return
        val payload = DnsPacketParser.extractTransportPayload(rawPacket, length, header)
        val keyStr = sessionKey("T", header)
        enqueueTask {
            processTcpOnSelector(
                keyStr = keyStr,
                header = header,
                payload = payload,
                ownerPkg = ownerPkg,
                appLabel = appLabel,
                isAppAdBlockEnabled = isAppAdBlockEnabled
            )
        }
    }

    fun handleUdpPacket(
        header: IpPacketHeader,
        rawPacket: ByteArray,
        length: Int
    ) {
        if (closed.get()) return
        val payload = DnsPacketParser.extractTransportPayload(rawPacket, length, header)
        if (payload.isEmpty()) return
        val keyStr = sessionKey("U", header)
        enqueueTask {
            processUdpOnSelector(keyStr, header, payload)
        }
    }

    private fun enqueueTask(task: () -> Unit) {
        if (closed.get()) return
        pendingTasks.add(task)
        if (wakeupPending.compareAndSet(false, true)) {
            selector.wakeup()
        }
    }

    private fun runSelectorLoop() {
        var lastSweepMs = System.currentTimeMillis()
        try {
            while (!closed.get()) {
                wakeupPending.set(false)
                drainPendingTasks()
                if (closed.get()) break

                selector.select(2000L)
                if (closed.get()) break

                wakeupPending.set(false)
                drainPendingTasks()

                val iter = selector.selectedKeys().iterator()
                while (iter.hasNext()) {
                    val key = iter.next()
                    iter.remove()
                    if (!key.isValid) continue

                    val attachment = key.attachment()
                    when (attachment) {
                        is TcpSession -> handleTcpKey(key, attachment)
                        is UdpSession -> handleUdpKey(key, attachment)
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastSweepMs >= 2000L) {
                    lastSweepMs = now
                    sweepExpiredSessions(now)
                }
            }
        } catch (_: Throwable) {
            // Selector stopped cleanly on close or unrecoverable channel failure
        } finally {
            closeAllSessions()
            runCatching { selector.close() }
        }
    }

    private fun drainPendingTasks() {
        var count = 0
        while (count < 1024) {
            val task = pendingTasks.poll() ?: break
            runCatching { task() }
            count++
        }
    }

    private fun processTcpOnSelector(
        keyStr: String,
        header: IpPacketHeader,
        payload: ByteArray,
        ownerPkg: String,
        appLabel: String,
        isAppAdBlockEnabled: Boolean
    ) {
        val flags = header.tcpFlags
        val isSyn = (flags and FLAG_SYN) != 0 && (flags and FLAG_ACK) == 0
        val isRst = (flags and FLAG_RST) != 0
        val isFin = (flags and FLAG_FIN) != 0
        val isAck = (flags and FLAG_ACK) != 0

        val existing = tcpSessions[keyStr]

        if (isRst) {
            existing?.let {
                tcpSessions.remove(keyStr)
                it.closeQuietly()
            }
            return
        }

        if (isSyn) {
            if (existing != null) {
                // Retransmitted SYN for the exact in-progress handshake -> ignore silently
                if (existing.initialClientSeq == header.tcpSeq && existing.state != TcpState.CLOSING) {
                    existing.lastActivityMs = System.currentTimeMillis()
                    return
                }
                tcpSessions.remove(keyStr)
                existing.closeQuietly()
            }
            openNewTcpSession(keyStr, header, ownerPkg, appLabel, isAppAdBlockEnabled)
            return
        }

        val session = existing ?: run {
            // Unknown mid-stream packet: reset promptly so client reconnects cleanly
            sendTcpPacket(
                ipVersion = header.ipVersion,
                srcIp = header.destIp,
                dstIp = header.sourceIp,
                srcPort = header.destPort,
                dstPort = header.sourcePort,
                seqNum = header.tcpAck and 0xFFFFFFFFL,
                ackNum = (header.tcpSeq + payload.size.coerceAtLeast(1)) and 0xFFFFFFFFL,
                flags = FLAG_RST or FLAG_ACK
            )
            return
        }

        session.lastActivityMs = System.currentTimeMillis()

        if (isAck) {
            val ackDelta = (header.tcpAck - session.lastClientAck).toInt()
            if (ackDelta > 0) {
                session.lastClientAck = header.tcpAck and 0xFFFFFFFFL
            }
            session.clientWindow = header.tcpWindow.coerceAtLeast(0)
            updateTcpInterestOps(session)
        }

        if (session.state != TcpState.ESTABLISHED) {
            return
        }

        var inOrderPayloadConsumed = true
        var consumedSize = payload.size
        if (payload.isNotEmpty()) {
            val seqDiff = (header.tcpSeq - session.expectedClientSeq).toInt()
            val effectivePayload = when {
                seqDiff == 0 -> payload
                seqDiff < 0 -> {
                    val overlap = -seqDiff
                    if (overlap >= payload.size) {
                        // Already received; resend ACK so client advances
                        sendTcpAck(session)
                        inOrderPayloadConsumed = false
                        ByteArray(0)
                    } else {
                        payload.copyOfRange(overlap, payload.size)
                    }
                }
                else -> {
                    // Out-of-order segment; send dup ACK
                    sendTcpAck(session)
                    inOrderPayloadConsumed = false
                    ByteArray(0)
                }
            }

            if (effectivePayload.isNotEmpty()) {
                if (session.isAppAdBlockEnabled && !session.inspectedHost) {
                    session.inspectedHost = true
                    val inspected = TlsSniInspector.extractHostname(effectivePayload)
                    if (inspected != null) {
                        val settings = getSettings()
                        val paymentSafe = settings.isPaymentSafeModeCurrentlyActive()
                        val strictEffective = settings.strictTrackerBlocking ||
                            settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
                            settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD
                        val screenLock = isScreenOff() &&
                            (settings.screenOffLockdownEnabled || settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN)

                        val verdict = getRuleEngine().evaluateDomain(
                            rawDomain = inspected.hostname,
                            customRules = getCustomRules(),
                            strictMode = strictEffective,
                            paymentSafeMode = paymentSafe,
                            screenOffLockdown = screenLock
                        )
                        if (verdict.blocked) {
                            sendTcpRstForSession(session, (header.tcpSeq + payload.size) and 0xFFFFFFFFL)
                            tcpSessions.remove(keyStr)
                            session.closeQuietly()
                            onEventLog(
                                session.appName,
                                session.packageName,
                                verdict.domain,
                                inspected.protocolLabel,
                                true,
                                verdict.blockReason,
                                verdict.companyName,
                                verdict.trackerCategory
                            )
                            return
                        }
                    }
                }

                session.expectedClientSeq = (session.expectedClientSeq + effectivePayload.size) and 0xFFFFFFFFL
                consumedSize = effectivePayload.size

                if (session.queuedBytes + effectivePayload.size <= MAX_OUTBOUND_QUEUE_BYTES) {
                    session.outboundQueue.addLast(ByteBuffer.wrap(effectivePayload))
                    session.queuedBytes += effectivePayload.size
                    updateTcpInterestOps(session)
                } else {
                    sendTcpRstForSession(session, session.expectedClientSeq)
                    tcpSessions.remove(keyStr)
                    session.closeQuietly()
                    return
                }
                sendTcpAck(session)
            }
        } else {
            consumedSize = 0
        }

        if (isFin && inOrderPayloadConsumed) {
            val finMatchesNextSeq = ((header.tcpSeq + payload.size - session.expectedClientSeq).toInt() == 0)
            if (finMatchesNextSeq && !session.clientFinReceived) {
                session.clientFinReceived = true
                session.expectedClientSeq = (session.expectedClientSeq + 1L) and 0xFFFFFFFFL
                sendTcpAck(session)
                if (session.outboundQueue.isEmpty()) {
                    runCatching { session.channel.shutdownOutput() }
                    if (session.remoteFinSent) {
                        session.state = TcpState.CLOSING
                        session.closingSinceMs = System.currentTimeMillis()
                    }
                }
            }
        }
    }

    private fun openNewTcpSession(
        keyStr: String,
        header: IpPacketHeader,
        ownerPkg: String,
        appLabel: String,
        isAppAdBlockEnabled: Boolean
    ) {
        if (tcpSessions.size >= MAX_TCP_SESSIONS) {
            evictOldestTcpSession()
        }

        var channel: SocketChannel? = null
        try {
            channel = SocketChannel.open()
            channel.configureBlocking(false)
            runCatching {
                channel.socket().tcpNoDelay = true
                channel.socket().soTimeout = 0
                channel.socket().sendBufferSize = SOCKET_BUFFER_BYTES
                channel.socket().receiveBufferSize = SOCKET_BUFFER_BYTES
            }
            if (!protectSocket(channel.socket())) {
                runCatching { channel.close() }
                DnsPacketParser.buildTcpRstResponse(header)?.let(writeToTun)
                return
            }

            val settings = getSettings()
            val useSocks5 = settings.isSocks5ActiveValid()
            val remoteAddr = if (useSocks5) {
                InetSocketAddress(settings.socks5Host, settings.socks5Port)
            } else {
                InetSocketAddress(InetAddress.getByAddress(header.destIp), header.destPort)
            }
            val connectedNow = channel.connect(remoteAddr)

            val initialSeq = Random.nextInt(1_000_000, 1_500_000_000).toLong() and 0xFFFFFFFFL
            val session = TcpSession(
                keyStr = keyStr,
                ipVersion = header.ipVersion,
                tunClientIp = header.sourceIp.copyOf(),
                remoteIp = header.destIp.copyOf(),
                tunClientPort = header.sourcePort,
                remotePort = header.destPort,
                initialClientSeq = header.tcpSeq,
                expectedClientSeq = (header.tcpSeq + 1L) and 0xFFFFFFFFL,
                ourSeq = initialSeq,
                lastClientAck = initialSeq,
                clientWindow = header.tcpWindow.coerceAtLeast(1024),
                channel = channel,
                appName = appLabel,
                packageName = ownerPkg,
                isAppAdBlockEnabled = isAppAdBlockEnabled,
                useSocks5Proxy = useSocks5
            )

            tcpSessions[keyStr] = session
            if (connectedNow) {
                if (useSocks5) {
                    beginSocks5Greeting(session)
                } else {
                    finishTcpConnectAndSendSynAck(session)
                }
            } else {
                session.state = TcpState.CONNECTING
                session.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, session)
            }
        } catch (_: Throwable) {
            tcpSessions.remove(keyStr)
            runCatching { channel?.close() }
            DnsPacketParser.buildTcpRstResponse(header)?.let(writeToTun)
        }
    }

    private fun beginSocks5Greeting(session: TcpSession) {
        session.state = TcpState.SOCKS5_GREETING
        session.socksReplyLen = 0
        session.lastActivityMs = System.currentTimeMillis()
        val greeting = ByteBuffer.wrap(Socks5WireCodec.buildGreeting())
        session.channel.write(greeting)
        val existingKey = session.selectionKey
        if (existingKey != null && existingKey.isValid) {
            existingKey.interestOps(SelectionKey.OP_READ)
        } else {
            session.selectionKey = session.channel.register(selector, SelectionKey.OP_READ, session)
        }
    }

    private fun finishTcpConnectAndSendSynAck(session: TcpSession) {
        session.state = TcpState.ESTABLISHED
        session.lastActivityMs = System.currentTimeMillis()
        sendTcpPacket(
            ipVersion = session.ipVersion,
            srcIp = session.remoteIp,
            dstIp = session.tunClientIp,
            srcPort = session.remotePort,
            dstPort = session.tunClientPort,
            seqNum = session.ourSeq,
            ackNum = session.expectedClientSeq,
            flags = FLAG_SYN or FLAG_ACK,
            mssOption = TCP_MSS
        )
        session.ourSeq = (session.ourSeq + 1L) and 0xFFFFFFFFL
        val existingKey = session.selectionKey
        if (existingKey != null && existingKey.isValid) {
            existingKey.interestOps(SelectionKey.OP_READ)
        } else {
            session.selectionKey = session.channel.register(selector, SelectionKey.OP_READ, session)
        }
    }

    private fun handleTcpKey(key: SelectionKey, session: TcpSession) {
        try {
            if (key.isConnectable) {
                if (session.channel.finishConnect()) {
                    if (session.useSocks5Proxy) {
                        beginSocks5Greeting(session)
                    } else {
                        finishTcpConnectAndSendSynAck(session)
                    }
                }
                return
            }

            if (session.state == TcpState.SOCKS5_GREETING && key.isValid && key.isReadable) {
                val bb = ByteBuffer.wrap(session.socksReplyBuf, session.socksReplyLen, 2 - session.socksReplyLen)
                val read = session.channel.read(bb)
                if (read < 0) {
                    throw IllegalStateException("SOCKS5 proxy closed during greeting")
                }
                session.socksReplyLen += read
                if (session.socksReplyLen >= 2) {
                    if (!Socks5WireCodec.isGreetingAccepted(session.socksReplyBuf, session.socksReplyLen)) {
                        throw IllegalStateException("SOCKS5 proxy rejected no-auth method")
                    }
                    session.state = TcpState.SOCKS5_REQUEST
                    session.socksReplyLen = 0
                    val req = Socks5WireCodec.buildConnectRequest(session.remoteIp, session.remotePort)
                    session.channel.write(ByteBuffer.wrap(req))
                }
                return
            }

            if (session.state == TcpState.SOCKS5_REQUEST && key.isValid && key.isReadable) {
                val avail = session.socksReplyBuf.size - session.socksReplyLen
                val bb = ByteBuffer.wrap(session.socksReplyBuf, session.socksReplyLen, avail)
                val read = session.channel.read(bb)
                if (read < 0) {
                    throw IllegalStateException("SOCKS5 proxy closed during connect")
                }
                session.socksReplyLen += read
                val expectedLen = Socks5WireCodec.expectedConnectReplyLength(session.socksReplyBuf, session.socksReplyLen)
                if (expectedLen != null && session.socksReplyLen >= expectedLen) {
                    if (!Socks5WireCodec.isConnectSucceeded(session.socksReplyBuf, session.socksReplyLen)) {
                        throw IllegalStateException("SOCKS5 connect refused")
                    }
                    finishTcpConnectAndSendSynAck(session)
                }
                return
            }

            if (key.isValid && key.isWritable) {
                drainTcpOutbound(session)
            }

            if (key.isValid && key.isReadable) {
                pumpTcpInbound(session)
            }
        } catch (_: Throwable) {
            sendTcpRstForSession(session, session.expectedClientSeq)
            tcpSessions.remove(session.keyStr)
            session.closeQuietly()
        }
    }

    private fun drainTcpOutbound(session: TcpSession) {
        while (session.outboundQueue.isNotEmpty()) {
            val head = session.outboundQueue.peekFirst() ?: break
            val before = head.remaining()
            val written = session.channel.write(head)
            if (written > 0) {
                session.queuedBytes = (session.queuedBytes - written).coerceAtLeast(0)
                session.lastActivityMs = System.currentTimeMillis()
            }
            if (head.hasRemaining()) {
                break // Kernel TCP send buffer full
            } else if (before > 0 || !head.hasRemaining()) {
                session.outboundQueue.pollFirst()
            }
        }

        if (session.outboundQueue.isEmpty() && session.clientFinReceived) {
            runCatching { session.channel.shutdownOutput() }
            if (session.remoteFinSent) {
                session.state = TcpState.CLOSING
                session.closingSinceMs = System.currentTimeMillis()
            }
        }
        updateTcpInterestOps(session)
    }

    private fun pumpTcpInbound(session: TcpSession) {
        var iterations = 0
        while (iterations < 32) {
            iterations++
            val unacked = ((session.ourSeq - session.lastClientAck).toInt()).coerceAtLeast(0)
            val availableWindow = (session.clientWindow - unacked).coerceAtLeast(0)
            if (availableWindow <= 0) {
                updateTcpInterestOps(session)
                return
            }

            val toRead = minOf(TCP_MSS, availableWindow)
            val bb = ByteBuffer.wrap(tcpReadBuf, 0, toRead)
            val read = session.channel.read(bb)
            if (read == 0) break

            if (read < 0) {
                if (!session.remoteFinSent) {
                    session.remoteFinSent = true
                    sendTcpPacket(
                        ipVersion = session.ipVersion,
                        srcIp = session.remoteIp,
                        dstIp = session.tunClientIp,
                        srcPort = session.remotePort,
                        dstPort = session.tunClientPort,
                        seqNum = session.ourSeq,
                        ackNum = session.expectedClientSeq,
                        flags = FLAG_FIN or FLAG_ACK
                    )
                    session.ourSeq = (session.ourSeq + 1L) and 0xFFFFFFFFL
                }
                if (session.clientFinReceived && session.outboundQueue.isEmpty()) {
                    session.state = TcpState.CLOSING
                    session.closingSinceMs = System.currentTimeMillis()
                }
                updateTcpInterestOps(session)
                return
            }

            val payload = tcpReadBuf.copyOfRange(0, read)
            sendTcpPacket(
                ipVersion = session.ipVersion,
                srcIp = session.remoteIp,
                dstIp = session.tunClientIp,
                srcPort = session.remotePort,
                dstPort = session.tunClientPort,
                seqNum = session.ourSeq,
                ackNum = session.expectedClientSeq,
                flags = FLAG_PSH or FLAG_ACK,
                payload = payload
            )
            session.ourSeq = (session.ourSeq + read.toLong()) and 0xFFFFFFFFL
            session.lastActivityMs = System.currentTimeMillis()
        }
    }

    private fun updateTcpInterestOps(session: TcpSession) {
        val key = session.selectionKey ?: return
        if (!key.isValid) return
        if (session.state == TcpState.CONNECTING) {
            key.interestOps(SelectionKey.OP_CONNECT)
            return
        }
        if (session.state == TcpState.SOCKS5_GREETING || session.state == TcpState.SOCKS5_REQUEST) {
            key.interestOps(SelectionKey.OP_READ)
            return
        }

        var ops = 0
        if (session.outboundQueue.isNotEmpty()) {
            ops = ops or SelectionKey.OP_WRITE
        }
        val unacked = ((session.ourSeq - session.lastClientAck).toInt()).coerceAtLeast(0)
        val hasWindow = session.clientWindow - unacked > 0
        if (!session.remoteFinSent && hasWindow) {
            ops = ops or SelectionKey.OP_READ
        }
        key.interestOps(ops)
    }

    private fun processUdpOnSelector(
        keyStr: String,
        header: IpPacketHeader,
        payload: ByteArray
    ) {
        // When SOCKS5/Orbot TCP exit mode is enabled, drop non-DNS UDP (e.g., QUIC/443) so browsers fail over to TCP over SOCKS5.
        if (getSettings().isSocks5ActiveValid()) {
            return
        }
        var session = udpSessions[keyStr]
        if (session == null) {
            if (udpSessions.size >= MAX_UDP_SESSIONS) {
                evictOldestUdpSession()
            }
            var channel: DatagramChannel? = null
            try {
                channel = DatagramChannel.open()
                channel.configureBlocking(false)
                runCatching {
                    channel.socket().sendBufferSize = SOCKET_BUFFER_BYTES
                    channel.socket().receiveBufferSize = SOCKET_BUFFER_BYTES
                }
                if (!protectDatagramSocket(channel.socket())) {
                    runCatching { channel.close() }
                    return
                }
                val remoteAddr = InetSocketAddress(InetAddress.getByAddress(header.destIp), header.destPort)
                channel.connect(remoteAddr)

                session = UdpSession(
                    keyStr = keyStr,
                    ipVersion = header.ipVersion,
                    tunClientIp = header.sourceIp.copyOf(),
                    remoteIp = header.destIp.copyOf(),
                    tunClientPort = header.sourcePort,
                    remotePort = header.destPort,
                    channel = channel
                )
                session.selectionKey = channel.register(selector, SelectionKey.OP_READ, session)
                udpSessions[keyStr] = session
            } catch (_: Throwable) {
                runCatching { channel?.close() }
                return
            }
        }

        session.lastActivityMs = System.currentTimeMillis()
        runCatching {
            session.channel.write(ByteBuffer.wrap(payload))
        }.onFailure {
            udpSessions.remove(keyStr)
            session.closeQuietly()
        }
    }

    private fun handleUdpKey(key: SelectionKey, session: UdpSession) {
        if (!key.isReadable) return
        try {
            var count = 0
            while (count < 32) {
                count++
                udpReadBuf.clear()
                val read = session.channel.read(udpReadBuf)
                if (read <= 0) break
                udpReadBuf.flip()
                val payload = ByteArray(read)
                udpReadBuf.get(payload)
                session.lastActivityMs = System.currentTimeMillis()
                val replyPacket = DnsPacketParser.wrapUdpPayloadInIpPacket(
                    ipVersion = session.ipVersion,
                    srcIp = session.remoteIp,
                    dstIp = session.tunClientIp,
                    srcPort = session.remotePort,
                    dstPort = session.tunClientPort,
                    payload = payload
                )
                writeToTun(replyPacket)
            }
        } catch (_: Throwable) {
            udpSessions.remove(session.keyStr)
            session.closeQuietly()
        }
    }

    private fun sendTcpAck(session: TcpSession) {
        sendTcpPacket(
            ipVersion = session.ipVersion,
            srcIp = session.remoteIp,
            dstIp = session.tunClientIp,
            srcPort = session.remotePort,
            dstPort = session.tunClientPort,
            seqNum = session.ourSeq,
            ackNum = session.expectedClientSeq,
            flags = FLAG_ACK
        )
    }

    private fun sendTcpRstForSession(session: TcpSession, ackNum: Long) {
        sendTcpPacket(
            ipVersion = session.ipVersion,
            srcIp = session.remoteIp,
            dstIp = session.tunClientIp,
            srcPort = session.remotePort,
            dstPort = session.tunClientPort,
            seqNum = session.ourSeq,
            ackNum = ackNum,
            flags = FLAG_RST or FLAG_ACK
        )
    }

    private fun sendTcpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        payload: ByteArray? = null,
        mssOption: Int? = null
    ) {
        val pkt = DnsPacketParser.buildTcpPacket(
            ipVersion = ipVersion,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = flags,
            windowSize = 65535,
            payload = payload,
            mssOption = mssOption
        )
        writeToTun(pkt)
    }

    private fun sweepExpiredSessions(now: Long) {
        val tcpIter = tcpSessions.entries.iterator()
        while (tcpIter.hasNext()) {
            val entry = tcpIter.next()
            val s = entry.value
            val expired = when (s.state) {
                TcpState.CONNECTING, TcpState.SOCKS5_GREETING, TcpState.SOCKS5_REQUEST ->
                    now - s.lastActivityMs > TCP_CONNECT_TIMEOUT_MS
                TcpState.CLOSING -> now - s.closingSinceMs > TCP_CLOSING_LINGER_MS
                TcpState.ESTABLISHED -> {
                    val idle = now - s.lastActivityMs > TCP_IDLE_TIMEOUT_MS
                    val remoteOrphaned = s.remoteFinSent && (now - s.lastActivityMs > 15_000L)
                    idle || remoteOrphaned
                }
            }
            if (expired) {
                tcpIter.remove()
                s.closeQuietly()
            }
        }

        val udpIter = udpSessions.entries.iterator()
        while (udpIter.hasNext()) {
            val entry = udpIter.next()
            val u = entry.value
            if (now - u.lastActivityMs > UDP_IDLE_TIMEOUT_MS) {
                udpIter.remove()
                u.closeQuietly()
            }
        }
    }

    private fun evictOldestTcpSession() {
        val oldest = tcpSessions.values.minByOrNull { it.lastActivityMs } ?: return
        tcpSessions.remove(oldest.keyStr)
        oldest.closeQuietly()
    }

    private fun evictOldestUdpSession() {
        val oldest = udpSessions.values.minByOrNull { it.lastActivityMs } ?: return
        udpSessions.remove(oldest.keyStr)
        oldest.closeQuietly()
    }

    private fun closeAllSessions() {
        tcpSessions.values.forEach { it.closeQuietly() }
        tcpSessions.clear()
        udpSessions.values.forEach { it.closeQuietly() }
        udpSessions.clear()
        pendingTasks.clear()
    }

    private fun sessionKey(prefix: String, header: IpPacketHeader): String {
        return "$prefix|${header.ipVersion}|${header.sourceIpString}:${header.sourcePort}->${header.destIpString}:${header.destPort}"
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { selector.wakeup() }
        runCatching { selectorThread.join(400L) }
    }
}
