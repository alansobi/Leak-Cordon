package com.example.vpn

import android.util.Log

interface NativeTunnelCallbacks {
    fun protectSocketFd(fd: Int): Boolean
    fun resolveFlowPolicy(
        protocol: Int,
        ipVersion: Int,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int
    ): Long
    fun evaluateSniOrHost(uid: Int, domain: String, isTls: Boolean): Boolean
    fun handleDnsPacket(rawPacket: ByteArray, length: Int)
    fun notifyEventBlocked(uid: Int, domainOrIp: String, protocolLabel: String, reasonCode: Int)
}

/**
 * JNI wrapper for the native C++17 epoll + pre-allocated ring-arena TUN forwarder.
 * Gracefully degrades to false when compiled without Android NDK (e.g., local preview containers)
 * so the upgraded zero-allocation Kotlin fast-path engine handles traffic seamlessly.
 */
object NativeEpollBridge {

    private const val TAG = "NativeEpollBridge"

    @Volatile
    var isNativeLoaded: Boolean = false
        private set

    init {
        isNativeLoaded = runCatching {
            System.loadLibrary("leakcordon_native")
            true
        }.getOrElse { err ->
            Log.i(TAG, "Native C++ epoll library not packaged (${err.message}); using Kotlin fast-path engine")
            false
        }
    }

    fun isAvailable(): Boolean = isNativeLoaded

    fun runNativeTunnel(
        tunFd: Int,
        stunBlock: Boolean,
        socks5Enabled: Boolean,
        socksHost: String,
        socksPort: Int,
        callbacks: NativeTunnelCallbacks
    ): Boolean {
        if (!isNativeLoaded) return false
        return nativeInitAndRun(
            tunFd = tunFd,
            stunBlock = stunBlock,
            socks5Enabled = socks5Enabled,
            socksHost = socksHost,
            socksPort = socksPort,
            callbacks = callbacks
        )
    }

    fun writePacket(packet: ByteArray) {
        if (isNativeLoaded) {
            nativeWritePacket(packet)
        }
    }

    fun updateRuntimeFlags(stunBlock: Boolean, clearConntrack: Boolean) {
        if (isNativeLoaded) {
            nativeUpdateRuntimeFlags(stunBlock, clearConntrack)
        }
    }

    fun stopNativeTunnel() {
        if (isNativeLoaded) {
            nativeStop()
        }
    }

    private external fun nativeInitAndRun(
        tunFd: Int,
        stunBlock: Boolean,
        socks5Enabled: Boolean,
        socksHost: String,
        socksPort: Int,
        callbacks: NativeTunnelCallbacks
    ): Boolean

    private external fun nativeWritePacket(packet: ByteArray)

    private external fun nativeUpdateRuntimeFlags(stunBlock: Boolean, clearConntrack: Boolean)

    private external fun nativeStop()
}
