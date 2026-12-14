package com.example.engine

import java.io.Closeable
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Pooled DNS-over-TLS (DoT, RFC 7858, TCP port 853) upstream forwarder.
 *
 * - Protects raw TCP sockets via VpnService.protect() BEFORE connecting so upstream TLS traffic
 *   never loops back into tun0.
 * - Sets explicit TLS SNI (SNIHostName) and HTTPS endpoint identification (SAN verification).
 * - Pools persistent keep-alive TLS sockets using checkout/checkin so concurrent DNS queries
 *   reuse TLS sessions safely without interleaved framing, transparently retrying on stale EOF.
 */
class DnsOverTlsForwarder(
    private val sslSocketFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val idleTtlMs: Long = DEFAULT_IDLE_TTL_MS
) : Closeable {

    private data class PooledConnection(
        val socket: SSLSocket,
        val input: InputStream,
        val output: OutputStream,
        var lastUsedMs: Long
    ) {
        fun closeQuietly() {
            runCatching { socket.close() }
        }
    }

    private val pool = ConcurrentHashMap<String, ArrayDeque<PooledConnection>>()

    @Volatile
    private var closed = false

    fun forwardQuery(
        dnsQueryPayload: ByteArray,
        sniHostname: String,
        candidateIps: List<String>,
        protectSocket: (Socket) -> Boolean,
        preferIpv6: Boolean = false
    ): ByteArray? {
        if (closed || dnsQueryPayload.size < 12 || sniHostname.isBlank() || candidateIps.isEmpty()) {
            return null
        }

        val orderedIps = orderCandidateIps(candidateIps, preferIpv6)
        for (ip in orderedIps) {
            if (closed) return null
            val response = tryEndpointWithRetry(
                dnsQueryPayload = dnsQueryPayload,
                sniHostname = sniHostname,
                targetIp = ip,
                protectSocket = protectSocket
            )
            if (response != null) {
                return response
            }
        }
        return null
    }

    fun resetPool() {
        val keys = pool.keys.toList()
        for (key in keys) {
            val deque = pool.remove(key) ?: continue
            synchronized(deque) {
                while (deque.isNotEmpty()) {
                    deque.removeFirst().closeQuietly()
                }
            }
        }
    }

    override fun close() {
        closed = true
        resetPool()
    }

    private fun tryEndpointWithRetry(
        dnsQueryPayload: ByteArray,
        sniHostname: String,
        targetIp: String,
        protectSocket: (Socket) -> Boolean
    ): ByteArray? {
        val poolKey = "$sniHostname|$targetIp"
        val pooled = checkoutConnection(poolKey)
        if (pooled != null) {
            val reply = executeOnConnection(pooled, dnsQueryPayload)
            if (reply != null) {
                checkinConnection(poolKey, pooled)
                return reply
            }
            pooled.closeQuietly()
        }

        val fresh = openConnection(sniHostname, targetIp, protectSocket) ?: return null
        val reply = executeOnConnection(fresh, dnsQueryPayload)
        if (reply != null) {
            checkinConnection(poolKey, fresh)
            return reply
        }
        fresh.closeQuietly()
        return null
    }

    private fun checkoutConnection(poolKey: String): PooledConnection? {
        val deque = pool[poolKey] ?: return null
        val now = System.currentTimeMillis()
        synchronized(deque) {
            while (deque.isNotEmpty()) {
                val conn = deque.removeLast()
                val stale = (now - conn.lastUsedMs) > idleTtlMs ||
                    conn.socket.isClosed ||
                    !conn.socket.isConnected ||
                    conn.socket.isInputShutdown ||
                    conn.socket.isOutputShutdown
                if (!stale) {
                    return conn
                }
                conn.closeQuietly()
            }
        }
        return null
    }

    private fun checkinConnection(poolKey: String, conn: PooledConnection) {
        if (closed || conn.socket.isClosed) {
            conn.closeQuietly()
            return
        }
        if (pool.size >= MAX_POOL_KEYS && !pool.containsKey(poolKey)) {
            resetPool()
        }
        val deque = pool.computeIfAbsent(poolKey) { ArrayDeque(MAX_SOCKETS_PER_KEY) }
        conn.lastUsedMs = System.currentTimeMillis()
        var evicted: PooledConnection? = null
        synchronized(deque) {
            if (deque.size >= MAX_SOCKETS_PER_KEY) {
                evicted = deque.removeFirst()
            }
            deque.addLast(conn)
        }
        evicted?.closeQuietly()
    }

    private fun openConnection(
        sniHostname: String,
        targetIp: String,
        protectSocket: (Socket) -> Boolean
    ): PooledConnection? {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return runCatching {
            val addr = InetAddress.getByName(targetIp)
            val raw = Socket()
            rawSocket = raw
            if (!protectSocket(raw)) {
                raw.close()
                return null
            }
            raw.tcpNoDelay = true
            raw.soTimeout = readTimeoutMs
            raw.connect(InetSocketAddress(addr, DOT_PORT), connectTimeoutMs)

            val wrapped = sslSocketFactory.createSocket(raw, sniHostname, DOT_PORT, true) as SSLSocket
            sslSocket = wrapped
            wrapped.soTimeout = readTimeoutMs
            val params = wrapped.sslParameters
            params.serverNames = listOf(SNIHostName(sniHostname))
            params.endpointIdentificationAlgorithm = "HTTPS"
            wrapped.sslParameters = params
            wrapped.startHandshake()

            PooledConnection(
                socket = wrapped,
                input = wrapped.inputStream,
                output = wrapped.outputStream,
                lastUsedMs = System.currentTimeMillis()
            )
        }.getOrElse {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket?.close() }
            null
        }
    }

    private fun executeOnConnection(conn: PooledConnection, dnsQueryPayload: ByteArray): ByteArray? {
        return runCatching {
            val framed = encodeLengthPrefixedQuery(dnsQueryPayload)
            conn.output.write(framed)
            conn.output.flush()
            readLengthPrefixedResponse(conn.input)
        }.getOrNull()
    }

    companion object {
        const val DOT_PORT = 853
        private const val DEFAULT_CONNECT_TIMEOUT_MS = 2500
        private const val DEFAULT_READ_TIMEOUT_MS = 3500
        private const val DEFAULT_IDLE_TTL_MS = 40_000L
        private const val MAX_SOCKETS_PER_KEY = 6
        private const val MAX_POOL_KEYS = 16

        fun orderCandidateIps(candidateIps: List<String>, preferIpv6: Boolean): List<String> {
            val clean = candidateIps.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (clean.size <= 1) return clean
            val (v6, v4) = clean.partition { it.contains(':') }
            return if (preferIpv6) v6 + v4 else v4 + v6
        }

        fun encodeLengthPrefixedQuery(dnsQueryPayload: ByteArray): ByteArray {
            val len = dnsQueryPayload.size
            val out = ByteArray(2 + len)
            out[0] = ((len ushr 8) and 0xFF).toByte()
            out[1] = (len and 0xFF).toByte()
            System.arraycopy(dnsQueryPayload, 0, out, 2, len)
            return out
        }

        fun readLengthPrefixedResponse(input: InputStream): ByteArray? {
            val lenHdr = ByteArray(2)
            readFully(input, lenHdr, 2)
            val respLen = ((lenHdr[0].toInt() and 0xFF) shl 8) or (lenHdr[1].toInt() and 0xFF)
            if (respLen < 12 || respLen > 8192) return null
            val resp = ByteArray(respLen)
            readFully(input, resp, respLen)
            return resp
        }

        private fun readFully(input: InputStream, dest: ByteArray, length: Int) {
            var offset = 0
            while (offset < length) {
                val read = input.read(dest, offset, length - offset)
                if (read <= 0) throw EOFException("Unexpected EOF reading DoT frame")
                offset += read
            }
        }
    }
}
