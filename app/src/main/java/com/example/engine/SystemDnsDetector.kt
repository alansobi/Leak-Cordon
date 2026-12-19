package com.example.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import com.example.data.prefs.DnsUpstreamMode
import com.example.data.prefs.FirewallPreferences
import com.example.data.prefs.FirewallSettings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

data class SystemDnsSnapshot(
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String? = null,
    val systemDnsServers: List<String> = emptyList(),
    val resolvedPrivateDnsIps: List<String> = emptyList(),
    val networkTransportLabel: String = "UNKNOWN",
    val updatedAtMs: Long = 0L
) {
    /**
     * Normalized 4-byte IPv4 / 16-byte IPv6 addresses of the system Private DNS hostname,
     * lazily cached for zero-allocation port-853 allowlist inspection on the packet loop.
     */
    val resolvedPrivateDnsIpBytes: List<ByteArray> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        resolvedPrivateDnsIps.mapNotNull { ip ->
            runCatching { InetAddress.getByName(ip).address }.getOrNull()
        }
    }
}

sealed class DnsUpstreamPlan {
    abstract val sourceLabel: String

    data class DoT(
        val sniHostname: String,
        val candidateIps: List<String>,
        val fallbackPlainDnsIps: List<String>,
        override val sourceLabel: String
    ) : DnsUpstreamPlan()

    data class PlainUdp(
        val servers: List<String>,
        override val sourceLabel: String
    ) : DnsUpstreamPlan()
}

/**
 * Monitors the active non-VPN physical network via ConnectivityManager to detect:
 * 1) Android System Private DNS (LinkProperties.isPrivateDnsActive & privateDnsServerName on API 28+)
 * 2) Underlying physical interface DNS servers (linkProperties.dnsServers)
 * 3) Off-TUN IP resolution for Private DNS / Custom DoT hostnames via physical Network.getAllByName()
 *    plus protected UDP/53 bootstrap resolution.
 */
class SystemDnsDetector(context: Context) {

    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _snapshot = MutableStateFlow(SystemDnsSnapshot())
    val snapshot: StateFlow<SystemDnsSnapshot> = _snapshot.asStateFlow()

    @Volatile
    private var activePhysicalNetwork: Network? = null

    private val hostnameIpCache = ConcurrentHashMap<String, List<String>>()
    private val refCount = AtomicInteger(0)

    private val physicalCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refreshForNetworkImmediately(network, connectivityManager?.getLinkProperties(network))
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refreshNow()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshForNetworkImmediately(network, linkProperties)
        }

        override fun onLost(network: Network) {
            refreshNow()
        }
    }

    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshNow()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refreshNow()
        }

        override fun onLost(network: Network) {
            refreshNow()
        }
    }

    fun startMonitoring() {
        if (refCount.getAndIncrement() == 0) {
            val cm = connectivityManager
            if (cm != null) {
                runCatching {
                    val req = NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build()
                    cm.registerNetworkCallback(req, physicalCallback)
                }
                runCatching { cm.registerDefaultNetworkCallback(defaultCallback) }
            }
        }
        refreshNow()
    }

    fun stopMonitoring() {
        val remaining = refCount.decrementAndGet()
        if (remaining <= 0) {
            refCount.set(0)
            val cm = connectivityManager ?: return
            runCatching { cm.unregisterNetworkCallback(physicalCallback) }
            runCatching { cm.unregisterNetworkCallback(defaultCallback) }
        }
    }

    fun refreshNow(excludedVirtualIps: Set<String> = emptySet()): SystemDnsSnapshot {
        val cm = connectivityManager ?: return _snapshot.value
        val candidate = findBestPhysicalNetwork(cm)
        activePhysicalNetwork = candidate?.network

        if (candidate == null) {
            val emptySnap = SystemDnsSnapshot(
                isPrivateDnsActive = false,
                privateDnsServerName = null,
                systemDnsServers = emptyList(),
                resolvedPrivateDnsIps = emptyList(),
                networkTransportLabel = "OFFLINE",
                updatedAtMs = System.currentTimeMillis()
            )
            _snapshot.value = emptySnap
            return emptySnap
        }

        val props = candidate.linkProperties
        val dnsList = props.dnsServers.mapNotNull { addr ->
            addr.hostAddress
                ?.substringBefore('%')
                ?.takeIf { it.isNotBlank() && !addr.isLoopbackAddress && it !in excludedVirtualIps }
        }.distinct()

        val privateDnsActive: Boolean
        val privateDnsHost: String?
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            privateDnsActive = props.isPrivateDnsActive
            privateDnsHost = props.privateDnsServerName
                ?.let(FirewallPreferences::sanitizeDotHostname)
                ?.takeIf { it.isNotEmpty() }
        } else {
            privateDnsActive = false
            privateDnsHost = null
        }

        val immediateIps = if (privateDnsHost != null) {
            ((hostnameIpCache[privateDnsHost].orEmpty()) + bootstrapIpsForHostname(privateDnsHost)).distinct()
        } else {
            emptyList()
        }

        val updated = SystemDnsSnapshot(
            isPrivateDnsActive = privateDnsActive,
            privateDnsServerName = privateDnsHost,
            systemDnsServers = dnsList,
            resolvedPrivateDnsIps = immediateIps,
            networkTransportLabel = candidate.transportLabel,
            updatedAtMs = System.currentTimeMillis()
        )
        _snapshot.value = updated

        if (privateDnsHost != null) {
            val net = candidate.network
            scope.launch {
                resolveAndPublish(privateDnsHost, net, dnsList)
            }
        }
        return updated
    }

    /**
     * Synchronously detects the active non-VPN network's Private DNS hostname and resolves all
     * IPv4/IPv6 addresses via [Network.getAllByName] before returning, eliminating transient
     * "Failed to connect to the private DNS server" popups when establishing the VPN tunnel.
     */
    suspend fun resolveAndCachePrivateDnsNow(
        excludedVirtualIps: Set<String> = emptySet()
    ): SystemDnsSnapshot = withContext(Dispatchers.IO) {
        val cm = connectivityManager ?: return@withContext _snapshot.value
        val candidate = findBestPhysicalNetwork(cm)
        activePhysicalNetwork = candidate?.network

        if (candidate == null) {
            val emptySnap = SystemDnsSnapshot(
                isPrivateDnsActive = false,
                privateDnsServerName = null,
                systemDnsServers = emptyList(),
                resolvedPrivateDnsIps = emptyList(),
                networkTransportLabel = "OFFLINE",
                updatedAtMs = System.currentTimeMillis()
            )
            _snapshot.value = emptySnap
            return@withContext emptySnap
        }

        val props = candidate.linkProperties
        val dnsList = extractFilteredDnsServers(props, excludedVirtualIps)
        val (privateDnsActive, privateDnsHost) = extractPrivateDnsInfo(props)

        val resolvedIps = if (privateDnsHost != null) {
            val fresh = resolveHostnameOffTunnel(privateDnsHost, candidate.network, dnsList)
            val cached = hostnameIpCache[privateDnsHost].orEmpty()
            val merged = (fresh + cached + bootstrapIpsForHostname(privateDnsHost)).distinct()
            if (merged.isNotEmpty()) {
                hostnameIpCache[privateDnsHost] = merged
            }
            merged
        } else {
            emptyList()
        }

        val updated = SystemDnsSnapshot(
            isPrivateDnsActive = privateDnsActive,
            privateDnsServerName = privateDnsHost,
            systemDnsServers = dnsList,
            resolvedPrivateDnsIps = resolvedIps,
            networkTransportLabel = candidate.transportLabel,
            updatedAtMs = System.currentTimeMillis()
        )
        _snapshot.value = updated
        updated
    }

    private fun refreshForNetworkImmediately(network: Network, linkProperties: LinkProperties?) {
        val cm = connectivityManager ?: return
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            refreshNow()
            return
        }
        val props = linkProperties ?: runCatching { cm.getLinkProperties(network) }.getOrNull() ?: return
        val dnsList = extractFilteredDnsServers(props, emptySet())
        val (privateDnsActive, privateDnsHost) = extractPrivateDnsInfo(props)
        val transportLabel = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "MOBILE"
            else -> "OTHER"
        }
        activePhysicalNetwork = network

        val immediateIps = if (privateDnsHost != null) {
            ((hostnameIpCache[privateDnsHost].orEmpty()) + bootstrapIpsForHostname(privateDnsHost)).distinct()
        } else {
            emptyList()
        }
        _snapshot.value = SystemDnsSnapshot(
            isPrivateDnsActive = privateDnsActive,
            privateDnsServerName = privateDnsHost,
            systemDnsServers = dnsList,
            resolvedPrivateDnsIps = immediateIps,
            networkTransportLabel = transportLabel,
            updatedAtMs = System.currentTimeMillis()
        )

        if (privateDnsHost != null) {
            scope.launch {
                resolveAndPublish(privateDnsHost, network, dnsList)
            }
        }
    }

    private fun resolveAndPublish(privateDnsHost: String, net: Network, dnsList: List<String>) {
        val resolved = resolveHostnameOffTunnel(privateDnsHost, net, dnsList)
        if (resolved.isNotEmpty()) {
            val merged = (resolved + bootstrapIpsForHostname(privateDnsHost)).distinct()
            hostnameIpCache[privateDnsHost] = merged
            val latest = _snapshot.value
            if (latest.privateDnsServerName == privateDnsHost && latest.resolvedPrivateDnsIps != merged) {
                _snapshot.value = latest.copy(
                    resolvedPrivateDnsIps = merged,
                    updatedAtMs = System.currentTimeMillis()
                )
            }
        }
    }

    private fun extractFilteredDnsServers(props: LinkProperties, excludedVirtualIps: Set<String>): List<String> {
        return props.dnsServers.mapNotNull { addr ->
            addr.hostAddress
                ?.substringBefore('%')
                ?.takeIf { it.isNotBlank() && !addr.isLoopbackAddress && it !in excludedVirtualIps }
        }.distinct()
    }

    private fun extractPrivateDnsInfo(props: LinkProperties): Pair<Boolean, String?> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val host = props.privateDnsServerName
                ?.let(FirewallPreferences::sanitizeDotHostname)
                ?.takeIf { it.isNotEmpty() }
            props.isPrivateDnsActive to host
        } else {
            false to null
        }
    }

    /**
     * Resolves a custom or Private DNS DoT hostname directly over the physical non-VPN Network
     * (falling back to protected UDP/53 bootstrap queries or well-known bootstrap IPs).
     */
    fun resolveDotTargetIps(
        hostname: String,
        protectUdpSocket: ((DatagramSocket) -> Boolean)? = null
    ): List<String> {
        val clean = FirewallPreferences.sanitizeDotHostname(hostname)
        if (clean.isEmpty()) return emptyList()

        // If the user typed a literal IP address, use it directly
        if (CidrRange.ipv4StringToInt(clean) != null || clean.contains(':')) {
            return listOf(clean)
        }

        val bootstrap = bootstrapIpsForHostname(clean)
        val cached = hostnameIpCache[clean]
        if (!cached.isNullOrEmpty()) {
            return (cached + bootstrap).distinct()
        }

        val resolved = resolveHostnameOffTunnel(
            hostname = clean,
            physicalNetwork = activePhysicalNetwork,
            fallbackDnsServers = _snapshot.value.systemDnsServers,
            protectUdpSocket = protectUdpSocket
        )
        val merged = (resolved + bootstrap).distinct()
        if (merged.isNotEmpty()) {
            hostnameIpCache[clean] = merged
        }
        return merged
    }

    private fun resolveHostnameOffTunnel(
        hostname: String,
        physicalNetwork: Network?,
        fallbackDnsServers: List<String>,
        protectUdpSocket: ((DatagramSocket) -> Boolean)? = null
    ): List<String> {
        // 1. Bind resolution directly to the physical non-VPN Network (never touches tun0)
        if (physicalNetwork != null) {
            val viaNetwork = runCatching {
                physicalNetwork.getAllByName(hostname).mapNotNull { addr ->
                    addr.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }
                }
            }.getOrDefault(emptyList())
            if (viaNetwork.isNotEmpty()) return viaNetwork.distinct()
        }

        // 2. Protected UDP/53 A-record bootstrap lookup if a socket protector is available
        if (protectUdpSocket != null) {
            val dnsCandidates = (fallbackDnsServers + listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")).distinct()
            val wireQuery = DnsPacketParser.buildTestIpv4UdpDnsQuery(hostname, qType = 1)
            val dnsPayload = wireQuery.copyOfRange(28, wireQuery.size)
            for (dnsIp in dnsCandidates) {
                val ips = runCatching {
                    DatagramSocket().use { sock ->
                        if (!protectUdpSocket(sock)) return@use emptyList()
                        sock.soTimeout = 1000
                        val server = InetAddress.getByName(dnsIp)
                        sock.send(DatagramPacket(dnsPayload, dnsPayload.size, server, 53))
                        val buf = ByteArray(1500)
                        val pkt = DatagramPacket(buf, buf.size)
                        sock.receive(pkt)
                        extractARecordIpsFromDnsReply(buf, pkt.length)
                    }
                }.getOrDefault(emptyList())
                if (ips.isNotEmpty()) return ips
            }
        }
        return emptyList()
    }

    private data class RankedPhysicalNetwork(
        val network: Network,
        val linkProperties: LinkProperties,
        val transportLabel: String,
        val score: Int
    )

    private fun findBestPhysicalNetwork(cm: ConnectivityManager): RankedPhysicalNetwork? {
        return runCatching {
            @Suppress("DEPRECATION")
            cm.allNetworks.mapNotNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
                val props = cm.getLinkProperties(net) ?: return@mapNotNull null

                val validated = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
                val notSuspended = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
                ) 40 else 0
                val (transportScore, label) = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20 to "WIFI"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 15 to "ETHERNET"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10 to "MOBILE"
                    else -> 5 to "OTHER"
                }
                val hasPrivateDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                    !props.privateDnsServerName.isNullOrBlank()
                ) 5 else 0
                RankedPhysicalNetwork(
                    network = net,
                    linkProperties = props,
                    transportLabel = label,
                    score = validated + notSuspended + transportScore + hasPrivateDns
                )
            }.maxByOrNull { it.score }
        }.getOrNull()
    }

    companion object {
        private val BOOTSTRAP_DOT_MAP: Map<String, List<String>> = mapOf(
            "dns.google" to listOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
            "dns.google.com" to listOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
            "one.one.one.one" to listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            "1dot1dot1dot1.cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            "cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            "security.cloudflare-dns.com" to listOf("1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"),
            "family.cloudflare-dns.com" to listOf("1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"),
            "dns.quad9.net" to listOf("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
            "dns9.quad9.net" to listOf("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
            "dns11.quad9.net" to listOf("9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11"),
            "dns.adguard-dns.com" to listOf("94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
            "dns.adguard.com" to listOf("94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
            "dns-family.adguard.com" to listOf("94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"),
            "family.adguard-dns.com" to listOf("94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"),
            "dns-unfiltered.adguard.com" to listOf("94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff"),
            "unfiltered.adguard-dns.com" to listOf("94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff"),
            "dns.nextdns.io" to listOf("45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"),
            "doh.opendns.com" to listOf("208.67.222.222", "208.67.220.220"),
            "dns.opendns.com" to listOf("208.67.222.222", "208.67.220.220")
        )

        fun bootstrapIpsForHostname(hostname: String): List<String> {
            val clean = FirewallPreferences.sanitizeDotHostname(hostname)
            BOOTSTRAP_DOT_MAP[clean]?.let { return it }
            if (clean.endsWith(".dns.nextdns.io")) {
                return BOOTSTRAP_DOT_MAP["dns.nextdns.io"].orEmpty()
            }
            if (clean.endsWith(".cloudflare-gateway.com")) {
                return listOf("172.64.36.1", "172.64.36.2")
            }
            return emptyList()
        }

        /**
         * Pure resolver mapping user settings + detected system Private DNS state into a concrete
         * DoT or plain UDP forwarding plan. Safe to call directly in JVM unit tests.
         */
        fun resolveUpstreamPlan(
            settings: FirewallSettings,
            systemSnapshot: SystemDnsSnapshot,
            customResolvedIps: List<String> = emptyList()
        ): DnsUpstreamPlan {
            return when (settings.dnsUpstreamMode) {
                DnsUpstreamMode.CLOUDFLARE -> DnsUpstreamPlan.DoT(
                    sniHostname = "one.one.one.one",
                    candidateIps = listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
                    fallbackPlainDnsIps = emptyList(),
                    sourceLabel = "Upstream: Cloudflare DoT (1.1.1.1)"
                )

                DnsUpstreamMode.QUAD9 -> DnsUpstreamPlan.DoT(
                    sniHostname = "dns.quad9.net",
                    candidateIps = listOf("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
                    fallbackPlainDnsIps = emptyList(),
                    sourceLabel = "Upstream: Quad9 DoT (9.9.9.9)"
                )

                DnsUpstreamMode.GOOGLE -> DnsUpstreamPlan.DoT(
                    sniHostname = "dns.google",
                    candidateIps = listOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
                    fallbackPlainDnsIps = emptyList(),
                    sourceLabel = "Upstream: Google DoT (8.8.8.8)"
                )

                DnsUpstreamMode.CUSTOM_DOT -> {
                    val host = FirewallPreferences.sanitizeDotHostname(settings.customDotHostname)
                    if (host.isNotEmpty()) {
                        val ips = (customResolvedIps + bootstrapIpsForHostname(host)).distinct()
                        DnsUpstreamPlan.DoT(
                            sniHostname = host,
                            candidateIps = ips,
                            fallbackPlainDnsIps = emptyList(),
                            sourceLabel = "Upstream: Custom DoT ($host)"
                        )
                    } else {
                        resolveAutoSystemPlan(systemSnapshot)
                    }
                }

                DnsUpstreamMode.AUTO_SYSTEM -> resolveAutoSystemPlan(systemSnapshot)
            }
        }

        private fun resolveAutoSystemPlan(systemSnapshot: SystemDnsSnapshot): DnsUpstreamPlan {
            val privHost = systemSnapshot.privateDnsServerName
            if (!privHost.isNullOrBlank()) {
                val ips = (systemSnapshot.resolvedPrivateDnsIps + bootstrapIpsForHostname(privHost)).distinct()
                return DnsUpstreamPlan.DoT(
                    sniHostname = privHost,
                    candidateIps = ips,
                    fallbackPlainDnsIps = systemSnapshot.systemDnsServers,
                    sourceLabel = "Synced with System Private DNS ($privHost)"
                )
            }
            val sysDns = systemSnapshot.systemDnsServers
            val label = when {
                systemSnapshot.isPrivateDnsActive && sysDns.isNotEmpty() ->
                    "System Auto DNS (${sysDns.first()})"
                sysDns.isNotEmpty() ->
                    "Synced with System DNS (${sysDns.first()})"
                else ->
                    "Auto System DNS (Clean Fallback)"
            }
            return DnsUpstreamPlan.PlainUdp(
                servers = sysDns,
                sourceLabel = label
            )
        }

        private fun extractARecordIpsFromDnsReply(buf: ByteArray, len: Int): List<String> {
            if (len < 12) return emptyList()
            val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
            val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
            if (anCount <= 0) return emptyList()

            var off = 12
            repeat(qdCount) {
                off = skipDnsName(buf, len, off)
                if (off < 0 || off + 4 > len) return emptyList()
                off += 4
            }

            val ips = ArrayList<String>(anCount)
            repeat(anCount) {
                off = skipDnsName(buf, len, off)
                if (off < 0 || off + 10 > len) return ips
                val type = ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
                val rdLen = ((buf[off + 8].toInt() and 0xFF) shl 8) or (buf[off + 9].toInt() and 0xFF)
                off += 10
                if (off + rdLen > len) return ips
                if (type == 1 && rdLen == 4) {
                    val ipBytes = buf.copyOfRange(off, off + 4)
                    runCatching { InetAddress.getByAddress(ipBytes).hostAddress }
                        .getOrNull()
                        ?.let(ips::add)
                } else if (type == 28 && rdLen == 16) {
                    val ipBytes = buf.copyOfRange(off, off + 16)
                    runCatching { InetAddress.getByAddress(ipBytes).hostAddress }
                        .getOrNull()
                        ?.let(ips::add)
                }
                off += rdLen
            }
            return ips
        }

        private fun skipDnsName(buf: ByteArray, len: Int, startOffset: Int): Int {
            var off = startOffset
            var guard = 0
            while (off < len && guard++ < 128) {
                val labelLen = buf[off].toInt() and 0xFF
                if (labelLen == 0) return off + 1
                if ((labelLen and 0xC0) == 0xC0) {
                    return if (off + 2 <= len) off + 2 else -1
                }
                off += 1 + labelLen
            }
            return -1
        }
    }
}
