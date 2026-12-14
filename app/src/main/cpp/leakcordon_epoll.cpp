#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <android/log.h>
#include <atomic>
#include <mutex>
#include <vector>

#define LOG_TAG "LeakCordonNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace {

constexpr int kMaxEpollEvents = 128;
constexpr size_t kArenaSlots = 1024;
constexpr size_t kArenaSlotBytes = 2048;
constexpr size_t kConntrackBuckets = 4096;
constexpr int kMaxTcpFlows = 1024;
constexpr int kMaxUdpFlows = 1024;
constexpr size_t kMaxTcpOutQueue = 2 * 1024 * 1024;
constexpr int kSocketBufBytes = 2 * 1024 * 1024;
constexpr int kTcpMss = 1440;

constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

constexpr int kReasonStun = 4;

enum class ConntrackVerdict : uint8_t {
    UNKNOWN = 0,
    ALLOWED = 1,
    BLOCKED_SILENT = 2,
    BLOCKED_RST = 3
};

struct FiveTuple {
    uint8_t ipVersion;
    uint8_t protocol;
    uint16_t srcPort;
    uint16_t dstPort;
    uint8_t srcIp[16];
    uint8_t dstIp[16];

    bool equals(const FiveTuple& other) const {
        return ipVersion == other.ipVersion &&
               protocol == other.protocol &&
               srcPort == other.srcPort &&
               dstPort == other.dstPort &&
               memcmp(srcIp, other.srcIp, 16) == 0 &&
               memcmp(dstIp, other.dstIp, 16) == 0;
    }

    uint32_t hash() const {
        uint32_t h = 2166136261u;
        h = (h ^ ipVersion) * 16777619u;
        h = (h ^ protocol) * 16777619u;
        h = (h ^ (srcPort >> 8)) * 16777619u;
        h = (h ^ (srcPort & 0xFF)) * 16777619u;
        h = (h ^ (dstPort >> 8)) * 16777619u;
        h = (h ^ (dstPort & 0xFF)) * 16777619u;
        const size_t ipLen = (ipVersion == 6) ? 16 : 4;
        for (size_t i = 0; i < ipLen; ++i) {
            h = (h ^ srcIp[i]) * 16777619u;
            h = (h ^ dstIp[i]) * 16777619u;
        }
        return h;
    }
};

struct ConntrackSlot {
    bool occupied = false;
    FiveTuple key{};
    ConntrackVerdict verdict = ConntrackVerdict::UNKNOWN;
    int32_t uid = -1;
    bool adBlockEnabled = true;
    uint64_t lastSeenMs = 0;
};

struct PacketArena {
    std::vector<uint8_t> storage;

    bool init() {
        storage.resize(kArenaSlots * kArenaSlotBytes, 0);
        return !storage.empty();
    }

    uint8_t* slotPtr(size_t index) {
        return storage.data() + ((index % kArenaSlots) * kArenaSlotBytes);
    }
};

struct EpollToken {
    enum class Kind : uint8_t {
        TUN = 0,
        WAKE = 1,
        TCP_SOCK = 2,
        UDP_SOCK = 3
    };
    Kind kind;
    void* ptr;
};

enum class TcpFlowState : uint8_t {
    CONNECTING = 0,
    SOCKS5_GREETING = 1,
    SOCKS5_REQUEST = 2,
    ESTABLISHED = 3,
    CLOSING = 4
};

struct TcpFlow {
    bool active = false;
    FiveTuple key{};
    int sockFd = -1;
    int32_t uid = -1;
    bool adBlockEnabled = true;
    TcpFlowState state = TcpFlowState::CONNECTING;
    bool inspectedHost = false;
    bool clientFinReceived = false;
    bool remoteFinSent = false;
    uint32_t initialClientSeq = 0;
    uint32_t expectedClientSeq = 0;
    uint32_t ourSeq = 0;
    uint32_t lastClientAck = 0;
    uint32_t clientWindow = 65535;
    uint64_t lastActivityMs = 0;
    uint64_t closingSinceMs = 0;
    std::vector<uint8_t> outBuf;
    size_t outOffset = 0;
    uint8_t socksReplyBuf[264]{};
    size_t socksReplyLen = 0;
    EpollToken token{EpollToken::Kind::TCP_SOCK, nullptr};
};

struct UdpFlow {
    bool active = false;
    FiveTuple key{};
    int sockFd = -1;
    uint64_t lastActivityMs = 0;
    EpollToken token{EpollToken::Kind::UDP_SOCK, nullptr};
};

uint64_t nowMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

uint16_t readU16(const uint8_t* p, size_t off) {
    return (static_cast<uint16_t>(p[off]) << 8) | static_cast<uint16_t>(p[off + 1]);
}

uint32_t readU32(const uint8_t* p, size_t off) {
    return (static_cast<uint32_t>(p[off]) << 24) |
           (static_cast<uint32_t>(p[off + 1]) << 16) |
           (static_cast<uint32_t>(p[off + 2]) << 8) |
           static_cast<uint32_t>(p[off + 3]);
}

void writeU16(uint8_t* p, size_t off, uint16_t v) {
    p[off] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[off + 1] = static_cast<uint8_t>(v & 0xFF);
}

void writeU32(uint8_t* p, size_t off, uint32_t v) {
    p[off] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[off + 1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[off + 2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[off + 3] = static_cast<uint8_t>(v & 0xFF);
}

uint16_t foldChecksum(uint32_t sum) {
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint32_t sumBytes(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += static_cast<uint32_t>(data[i]) << 8;
    }
    return sum;
}

uint16_t computeTransportChecksum(
    uint8_t ipVersion,
    const uint8_t* srcIp,
    const uint8_t* dstIp,
    uint8_t proto,
    const uint8_t* transport,
    size_t transportLen
) {
    uint32_t sum = 0;
    if (ipVersion == 6) {
        sum += sumBytes(srcIp, 16);
        sum += sumBytes(dstIp, 16);
        sum += static_cast<uint32_t>(transportLen >> 16);
        sum += static_cast<uint32_t>(transportLen & 0xFFFFu);
        sum += proto;
    } else {
        sum += sumBytes(srcIp, 4);
        sum += sumBytes(dstIp, 4);
        sum += proto;
        sum += static_cast<uint32_t>(transportLen);
    }
    sum += sumBytes(transport, transportLen);
    uint16_t csum = foldChecksum(sum);
    if (proto == kProtoUdp && csum == 0) return 0xFFFFu;
    return csum;
}

bool setNonBlocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

void tuneSocketBuffers(int fd, bool isTcp) {
    int buf = kSocketBufBytes;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    if (isTcp) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
}

void formatIpString(uint8_t ipVersion, const uint8_t* ip, char* out, size_t outLen) {
    if (ipVersion == 6) {
        inet_ntop(AF_INET6, ip, out, static_cast<socklen_t>(outLen));
    } else {
        inet_ntop(AF_INET, ip, out, static_cast<socklen_t>(outLen));
    }
}

bool isStunPacket(uint16_t dstPort, const uint8_t* payload, size_t len) {
    if (dstPort == 3478 || dstPort == 5349 || dstPort == 19302) {
        return true;
    }
    // RFC 5389 STUN Magic Cookie 0x2112A442 at payload offset 4..7
    if (len >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xA4 && payload[7] == 0x42) {
        return true;
    }
    return false;
}

bool extractTlsSni(const uint8_t* data, size_t len, char* hostOut, size_t hostCap) {
    if (len < 43) return false;
    if (data[0] != 0x16 || data[1] != 0x03) return false;
    size_t recLen = readU16(data, 3);
    size_t limit = 5 + recLen;
    if (limit > len) limit = len;
    if (limit < 10 || data[5] != 0x01) return false;

    size_t pos = 5 + 4 + 2 + 32;
    if (pos + 1 > limit) return false;
    size_t sessLen = data[pos];
    pos += 1 + sessLen;
    if (pos + 2 > limit) return false;

    size_t cipherLen = readU16(data, pos);
    pos += 2 + cipherLen;
    if (pos + 1 > limit) return false;

    size_t compLen = data[pos];
    pos += 1 + compLen;
    if (pos + 2 > limit) return false;

    size_t extTotal = readU16(data, pos);
    pos += 2;
    size_t extEnd = pos + extTotal;
    if (extEnd > limit) extEnd = limit;

    while (pos + 4 <= extEnd) {
        uint16_t extType = readU16(data, pos);
        uint16_t extLen = readU16(data, pos + 2);
        pos += 4;
        if (pos + extLen > extEnd) break;
        if (extType == 0x0000 && extLen >= 5) {
            uint16_t listLen = readU16(data, pos);
            size_t sp = pos + 2;
            size_t se = pos + 2 + listLen;
            if (se > pos + extLen) se = pos + extLen;
            while (sp + 3 <= se) {
                uint8_t nameType = data[sp];
                uint16_t nameLen = readU16(data, sp + 1);
                sp += 3;
                if (sp + nameLen > se) break;
                if (nameType == 0x00 && nameLen > 0 && nameLen < hostCap) {
                    memcpy(hostOut, data + sp, nameLen);
                    hostOut[nameLen] = '\0';
                    return true;
                }
                sp += nameLen;
            }
        }
        pos += extLen;
    }
    return false;
}

class NativeEngine {
public:
    std::atomic<bool> running{false};
    std::atomic<bool> stunBlockEnabled{true};
    std::atomic<bool> socks5Enabled{false};
    std::mutex configMutex;
    char socks5Host[128]{"127.0.0.1"};
    int socks5Port = 9050;

    JavaVM* jvm = nullptr;
    jobject callbackRef = nullptr;
    jmethodID midProtectFd = nullptr;
    jmethodID midResolveFlow = nullptr;
    jmethodID midEvalSni = nullptr;
    jmethodID midHandleDns = nullptr;
    jmethodID midNotifyBlocked = nullptr;

    int tunFd = -1;
    int epollFd = -1;
    int wakeFd = -1;
    std::mutex tunWriteMutex;

    PacketArena arena;
    std::vector<ConntrackSlot> conntrack;
    std::vector<TcpFlow> tcpFlows;
    std::vector<UdpFlow> udpFlows;
    std::atomic<uint32_t> seqRand{0x4C431000u};

    void clearConntrack() {
        for (auto& slot : conntrack) {
            slot.occupied = false;
        }
    }

    ConntrackSlot* lookupConntrack(const FiveTuple& key) {
        size_t idx = key.hash() & (kConntrackBuckets - 1);
        for (size_t probe = 0; probe < 8; ++probe) {
            auto& slot = conntrack[(idx + probe) & (kConntrackBuckets - 1)];
            if (!slot.occupied) return nullptr;
            if (slot.key.equals(key)) return &slot;
        }
        return nullptr;
    }

    void upsertConntrack(const FiveTuple& key, ConntrackVerdict verdict, int32_t uid, bool adBlock) {
        size_t idx = key.hash() & (kConntrackBuckets - 1);
        ConntrackSlot* oldest = &conntrack[idx];
        for (size_t probe = 0; probe < 8; ++probe) {
            auto& slot = conntrack[(idx + probe) & (kConntrackBuckets - 1)];
            if (!slot.occupied || slot.key.equals(key)) {
                slot.occupied = true;
                slot.key = key;
                slot.verdict = verdict;
                slot.uid = uid;
                slot.adBlockEnabled = adBlock;
                slot.lastSeenMs = nowMs();
                return;
            }
            if (slot.lastSeenMs < oldest->lastSeenMs) {
                oldest = &slot;
            }
        }
        oldest->occupied = true;
        oldest->key = key;
        oldest->verdict = verdict;
        oldest->uid = uid;
        oldest->adBlockEnabled = adBlock;
        oldest->lastSeenMs = nowMs();
    }

    bool writeTunPacket(const uint8_t* pkt, size_t len) {
        if (tunFd < 0 || len == 0) return false;
        std::lock_guard<std::mutex> lock(tunWriteMutex);
        ssize_t written = write(tunFd, pkt, len);
        return written == static_cast<ssize_t>(len);
    }

    void sendTcpPacket(
        uint8_t ipVersion,
        const uint8_t* srcIp,
        const uint8_t* dstIp,
        uint16_t srcPort,
        uint16_t dstPort,
        uint32_t seqNum,
        uint32_t ackNum,
        uint8_t flags,
        const uint8_t* payload,
        size_t payloadLen,
        uint16_t mssOpt
    ) {
        uint8_t* buf = arena.slotPtr(0);
        size_t tcpHeaderLen = (mssOpt > 0) ? 24 : 20;
        size_t tcpLen = tcpHeaderLen + payloadLen;
        size_t ipHeaderLen = (ipVersion == 6) ? 40 : 20;
        size_t totalLen = ipHeaderLen + tcpLen;
        if (totalLen > kArenaSlotBytes) return;

        memset(buf, 0, ipHeaderLen + tcpHeaderLen);
        if (ipVersion == 6) {
            buf[0] = 0x60;
            writeU16(buf, 4, static_cast<uint16_t>(tcpLen));
            buf[6] = kProtoTcp;
            buf[7] = 64;
            memcpy(buf + 8, srcIp, 16);
            memcpy(buf + 24, dstIp, 16);
        } else {
            buf[0] = 0x45;
            writeU16(buf, 2, static_cast<uint16_t>(totalLen));
            buf[6] = 0x40;
            buf[8] = 64;
            buf[9] = kProtoTcp;
            memcpy(buf + 12, srcIp, 4);
            memcpy(buf + 16, dstIp, 4);
            uint16_t ipCsum = foldChecksum(sumBytes(buf, 20));
            writeU16(buf, 10, ipCsum);
        }

        uint8_t* tcp = buf + ipHeaderLen;
        writeU16(tcp, 0, srcPort);
        writeU16(tcp, 2, dstPort);
        writeU32(tcp, 4, seqNum);
        writeU32(tcp, 8, ackNum);
        tcp[12] = (mssOpt > 0) ? 0x60 : 0x50;
        tcp[13] = flags;
        writeU16(tcp, 14, 65535);
        if (mssOpt > 0) {
            tcp[20] = 0x02;
            tcp[21] = 0x04;
            writeU16(tcp, 22, mssOpt);
        }
        if (payload != nullptr && payloadLen > 0) {
            memcpy(tcp + tcpHeaderLen, payload, payloadLen);
        }
        uint16_t csum = computeTransportChecksum(ipVersion, srcIp, dstIp, kProtoTcp, tcp, tcpLen);
        writeU16(tcp, 16, csum);

        writeTunPacket(buf, totalLen);
    }

    void sendUdpPacket(
        uint8_t ipVersion,
        const uint8_t* srcIp,
        const uint8_t* dstIp,
        uint16_t srcPort,
        uint16_t dstPort,
        const uint8_t* payload,
        size_t payloadLen
    ) {
        uint8_t* buf = arena.slotPtr(1);
        size_t udpLen = 8 + payloadLen;
        size_t ipHeaderLen = (ipVersion == 6) ? 40 : 20;
        size_t totalLen = ipHeaderLen + udpLen;
        if (totalLen > kArenaSlotBytes) return;

        memset(buf, 0, ipHeaderLen + 8);
        if (ipVersion == 6) {
            buf[0] = 0x60;
            writeU16(buf, 4, static_cast<uint16_t>(udpLen));
            buf[6] = kProtoUdp;
            buf[7] = 64;
            memcpy(buf + 8, srcIp, 16);
            memcpy(buf + 24, dstIp, 16);
        } else {
            buf[0] = 0x45;
            writeU16(buf, 2, static_cast<uint16_t>(totalLen));
            buf[6] = 0x40;
            buf[8] = 64;
            buf[9] = kProtoUdp;
            memcpy(buf + 12, srcIp, 4);
            memcpy(buf + 16, dstIp, 4);
            uint16_t ipCsum = foldChecksum(sumBytes(buf, 20));
            writeU16(buf, 10, ipCsum);
        }

        uint8_t* udp = buf + ipHeaderLen;
        writeU16(udp, 0, srcPort);
        writeU16(udp, 2, dstPort);
        writeU16(udp, 4, static_cast<uint16_t>(udpLen));
        if (payload != nullptr && payloadLen > 0) {
            memcpy(udp + 8, payload, payloadLen);
        }
        uint16_t csum = computeTransportChecksum(ipVersion, srcIp, dstIp, kProtoUdp, udp, udpLen);
        writeU16(udp, 6, csum);

        writeTunPacket(buf, totalLen);
    }

    void closeTcpFlow(TcpFlow& flow) {
        if (!flow.active) return;
        if (flow.sockFd >= 0) {
            epoll_ctl(epollFd, EPOLL_CTL_DEL, flow.sockFd, nullptr);
            close(flow.sockFd);
            flow.sockFd = -1;
        }
        flow.active = false;
        flow.outBuf.clear();
        flow.outOffset = 0;
    }

    void closeUdpFlow(UdpFlow& flow) {
        if (!flow.active) return;
        if (flow.sockFd >= 0) {
            epoll_ctl(epollFd, EPOLL_CTL_DEL, flow.sockFd, nullptr);
            close(flow.sockFd);
            flow.sockFd = -1;
        }
        flow.active = false;
    }

    TcpFlow* findTcpFlow(const FiveTuple& key) {
        for (auto& f : tcpFlows) {
            if (f.active && f.key.equals(key)) return &f;
        }
        return nullptr;
    }

    UdpFlow* findUdpFlow(const FiveTuple& key) {
        for (auto& f : udpFlows) {
            if (f.active && f.key.equals(key)) return &f;
        }
        return nullptr;
    }

    bool jniProtectFd(JNIEnv* env, int fd) {
        if (!callbackRef || !midProtectFd) return false;
        return env->CallBooleanMethod(callbackRef, midProtectFd, static_cast<jint>(fd)) == JNI_TRUE;
    }

    int64_t jniResolveFlow(JNIEnv* env, const FiveTuple& key) {
        if (!callbackRef || !midResolveFlow) return 0;
        const size_t ipLen = (key.ipVersion == 6) ? 16 : 4;
        jbyteArray srcArr = env->NewByteArray(static_cast<jsize>(ipLen));
        jbyteArray dstArr = env->NewByteArray(static_cast<jsize>(ipLen));
        env->SetByteArrayRegion(srcArr, 0, static_cast<jsize>(ipLen), reinterpret_cast<const jbyte*>(key.srcIp));
        env->SetByteArrayRegion(dstArr, 0, static_cast<jsize>(ipLen), reinterpret_cast<const jbyte*>(key.dstIp));
        jlong res = env->CallLongMethod(
            callbackRef,
            midResolveFlow,
            static_cast<jint>(key.protocol),
            static_cast<jint>(key.ipVersion),
            srcArr,
            static_cast<jint>(key.srcPort),
            dstArr,
            static_cast<jint>(key.dstPort)
        );
        env->DeleteLocalRef(srcArr);
        env->DeleteLocalRef(dstArr);
        return static_cast<int64_t>(res);
    }

    bool jniEvalHostAllowed(JNIEnv* env, int32_t uid, const char* host, bool isTls) {
        if (!callbackRef || !midEvalSni) return true;
        jstring jHost = env->NewStringUTF(host);
        jboolean res = env->CallBooleanMethod(callbackRef, midEvalSni, static_cast<jint>(uid), jHost, isTls ? JNI_TRUE : JNI_FALSE);
        env->DeleteLocalRef(jHost);
        return res == JNI_TRUE;
    }

    void jniNotifyBlocked(JNIEnv* env, int32_t uid, const char* dom, const char* lbl, int reason) {
        if (!callbackRef || !midNotifyBlocked) return;
        jstring jDom = env->NewStringUTF(dom);
        jstring jLbl = env->NewStringUTF(lbl);
        env->CallVoidMethod(callbackRef, midNotifyBlocked, static_cast<jint>(uid), jDom, jLbl, static_cast<jint>(reason));
        env->DeleteLocalRef(jDom);
        env->DeleteLocalRef(jLbl);
    }

    void jniHandleDns(JNIEnv* env, const uint8_t* raw, size_t len) {
        if (!callbackRef || !midHandleDns) return;
        jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
        env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(raw));
        env->CallVoidMethod(callbackRef, midHandleDns, arr, static_cast<jint>(len));
        env->DeleteLocalRef(arr);
    }

    void updateTcpInterest(TcpFlow& flow) {
        if (!flow.active || flow.sockFd < 0) return;
        uint32_t events = EPOLLERR | EPOLLHUP | EPOLLRDHUP;
        if (flow.state == TcpFlowState::CONNECTING) {
            events |= EPOLLOUT;
        } else {
            events |= EPOLLIN;
            if (flow.outOffset < flow.outBuf.size() ||
                flow.state == TcpFlowState::SOCKS5_GREETING ||
                flow.state == TcpFlowState::SOCKS5_REQUEST) {
                events |= EPOLLOUT;
            }
        }
        epoll_event ev{};
        ev.events = events;
        ev.data.ptr = &flow.token;
        epoll_ctl(epollFd, EPOLL_CTL_MOD, flow.sockFd, &ev);
    }

    void sendTcpSynAck(TcpFlow& flow) {
        flow.state = TcpFlowState::ESTABLISHED;
        flow.lastActivityMs = nowMs();
        sendTcpPacket(
            flow.key.ipVersion,
            flow.key.dstIp,
            flow.key.srcIp,
            flow.key.dstPort,
            flow.key.srcPort,
            flow.ourSeq,
            flow.expectedClientSeq,
            kTcpSyn | kTcpAck,
            nullptr,
            0,
            kTcpMss
        );
        flow.ourSeq += 1u;
        updateTcpInterest(flow);
    }

    bool startSocks5Greeting(TcpFlow& flow) {
        uint8_t greet[3] = {0x05, 0x01, 0x00};
        ssize_t w = send(flow.sockFd, greet, sizeof(greet), MSG_NOSIGNAL);
        if (w != 3) {
            return false;
        }
        flow.state = TcpFlowState::SOCKS5_GREETING;
        flow.socksReplyLen = 0;
        updateTcpInterest(flow);
        return true;
    }

    bool sendSocks5ConnectRequest(TcpFlow& flow) {
        uint8_t req[24]{};
        size_t reqLen = 0;
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        if (flow.key.ipVersion == 6) {
            req[3] = 0x04;
            memcpy(req + 4, flow.key.dstIp, 16);
            writeU16(req, 20, flow.key.dstPort);
            reqLen = 22;
        } else {
            req[3] = 0x01;
            memcpy(req + 4, flow.key.dstIp, 4);
            writeU16(req, 8, flow.key.dstPort);
            reqLen = 10;
        }
        ssize_t w = send(flow.sockFd, req, reqLen, MSG_NOSIGNAL);
        if (w != static_cast<ssize_t>(reqLen)) {
            return false;
        }
        flow.state = TcpFlowState::SOCKS5_REQUEST;
        flow.socksReplyLen = 0;
        updateTcpInterest(flow);
        return true;
    }

    void handleTcpSocketEvent(TcpFlow& flow, uint32_t events) {
        if (!flow.active) return;

        if (events & (EPOLLERR | EPOLLHUP)) {
            sendTcpPacket(
                flow.key.ipVersion,
                flow.key.dstIp,
                flow.key.srcIp,
                flow.key.dstPort,
                flow.key.srcPort,
                flow.ourSeq,
                flow.expectedClientSeq,
                kTcpRst | kTcpAck,
                nullptr,
                0,
                0
            );
            closeTcpFlow(flow);
            return;
        }

        if (flow.state == TcpFlowState::CONNECTING && (events & EPOLLOUT)) {
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(flow.sockFd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
                sendTcpPacket(
                    flow.key.ipVersion,
                    flow.key.dstIp,
                    flow.key.srcIp,
                    flow.key.dstPort,
                    flow.key.srcPort,
                    flow.ourSeq,
                    flow.expectedClientSeq,
                    kTcpRst | kTcpAck,
                    nullptr,
                    0,
                    0
                );
                closeTcpFlow(flow);
                return;
            }
            if (socks5Enabled.load(std::memory_order_acquire)) {
                if (!startSocks5Greeting(flow)) {
                    closeTcpFlow(flow);
                }
            } else {
                sendTcpSynAck(flow);
            }
            return;
        }

        if (flow.state == TcpFlowState::SOCKS5_GREETING && (events & EPOLLIN)) {
            uint8_t tmp[4];
            ssize_t r = recv(flow.sockFd, tmp, 2 - flow.socksReplyLen, 0);
            if (r <= 0) {
                closeTcpFlow(flow);
                return;
            }
            memcpy(flow.socksReplyBuf + flow.socksReplyLen, tmp, static_cast<size_t>(r));
            flow.socksReplyLen += static_cast<size_t>(r);
            if (flow.socksReplyLen >= 2) {
                if (flow.socksReplyBuf[0] != 0x05 || flow.socksReplyBuf[1] != 0x00 || !sendSocks5ConnectRequest(flow)) {
                    closeTcpFlow(flow);
                }
            }
            return;
        }

        if (flow.state == TcpFlowState::SOCKS5_REQUEST && (events & EPOLLIN)) {
            ssize_t r = recv(flow.sockFd, flow.socksReplyBuf + flow.socksReplyLen, sizeof(flow.socksReplyBuf) - flow.socksReplyLen, 0);
            if (r <= 0) {
                closeTcpFlow(flow);
                return;
            }
            flow.socksReplyLen += static_cast<size_t>(r);
            if (flow.socksReplyLen >= 4) {
                uint8_t atyp = flow.socksReplyBuf[3];
                size_t needed = 10;
                if (atyp == 0x01) {
                    needed = 10;
                } else if (atyp == 0x04) {
                    needed = 22;
                } else if (atyp == 0x03) {
                    if (flow.socksReplyLen < 5) return;
                    needed = 7u + static_cast<size_t>(flow.socksReplyBuf[4]);
                }
                if (needed > sizeof(flow.socksReplyBuf)) {
                    closeTcpFlow(flow);
                    return;
                }
                if (flow.socksReplyLen >= needed) {
                    if (flow.socksReplyBuf[0] != 0x05 || flow.socksReplyBuf[1] != 0x00) {
                        sendTcpPacket(
                            flow.key.ipVersion,
                            flow.key.dstIp,
                            flow.key.srcIp,
                            flow.key.dstPort,
                            flow.key.srcPort,
                            flow.ourSeq,
                            flow.expectedClientSeq,
                            kTcpRst | kTcpAck,
                            nullptr,
                            0,
                            0
                        );
                        closeTcpFlow(flow);
                        return;
                    }
                    sendTcpSynAck(flow);
                }
            }
            return;
        }

        if ((events & EPOLLOUT) && flow.outOffset < flow.outBuf.size()) {
            ssize_t w = send(
                flow.sockFd,
                flow.outBuf.data() + flow.outOffset,
                flow.outBuf.size() - flow.outOffset,
                MSG_NOSIGNAL
            );
            if (w > 0) {
                flow.outOffset += static_cast<size_t>(w);
                flow.lastActivityMs = nowMs();
                if (flow.outOffset >= flow.outBuf.size()) {
                    flow.outBuf.clear();
                    flow.outOffset = 0;
                    if (flow.clientFinReceived) {
                        shutdown(flow.sockFd, SHUT_WR);
                    }
                }
            }
        }

        if (events & EPOLLIN) {
            uint8_t* recvBuf = arena.slotPtr(2);
            for (int iter = 0; iter < 16; ++iter) {
                uint32_t unacked = flow.ourSeq - flow.lastClientAck;
                if (unacked >= flow.clientWindow) break;
                size_t maxRead = kTcpMss;
                if (flow.clientWindow - unacked < maxRead) {
                    maxRead = flow.clientWindow - unacked;
                }
                ssize_t r = recv(flow.sockFd, recvBuf, maxRead, 0);
                if (r > 0) {
                    flow.lastActivityMs = nowMs();
                    sendTcpPacket(
                        flow.key.ipVersion,
                        flow.key.dstIp,
                        flow.key.srcIp,
                        flow.key.dstPort,
                        flow.key.srcPort,
                        flow.ourSeq,
                        flow.expectedClientSeq,
                        kTcpPsh | kTcpAck,
                        recvBuf,
                        static_cast<size_t>(r),
                        0
                    );
                    flow.ourSeq += static_cast<uint32_t>(r);
                } else if (r == 0) {
                    if (!flow.remoteFinSent) {
                        flow.remoteFinSent = true;
                        sendTcpPacket(
                            flow.key.ipVersion,
                            flow.key.dstIp,
                            flow.key.srcIp,
                            flow.key.dstPort,
                            flow.key.srcPort,
                            flow.ourSeq,
                            flow.expectedClientSeq,
                            kTcpFin | kTcpAck,
                            nullptr,
                            0,
                            0
                        );
                        flow.ourSeq += 1u;
                    }
                    if (flow.clientFinReceived && flow.outOffset >= flow.outBuf.size()) {
                        flow.state = TcpFlowState::CLOSING;
                        flow.closingSinceMs = nowMs();
                    }
                    break;
                } else {
                    break;
                }
            }
        }

        updateTcpInterest(flow);
    }

    void handleUdpSocketEvent(UdpFlow& flow, uint32_t events) {
        if (!flow.active || !(events & EPOLLIN)) return;
        uint8_t* recvBuf = arena.slotPtr(3);
        for (int iter = 0; iter < 16; ++iter) {
            ssize_t r = recv(flow.sockFd, recvBuf, kArenaSlotBytes - 64, 0);
            if (r <= 0) break;
            flow.lastActivityMs = nowMs();
            sendUdpPacket(
                flow.key.ipVersion,
                flow.key.dstIp,
                flow.key.srcIp,
                flow.key.dstPort,
                flow.key.srcPort,
                recvBuf,
                static_cast<size_t>(r)
            );
        }
    }

    void processTunPacket(JNIEnv* env, const uint8_t* pkt, size_t len) {
        if (len < 20) return;
        uint8_t version = (pkt[0] >> 4) & 0x0Fu;
        FiveTuple key{};
        key.ipVersion = version;
        size_t ipHeaderLen = 0;
        size_t totalLen = 0;

        if (version == 4) {
            ipHeaderLen = (pkt[0] & 0x0Fu) * 4u;
            if (ipHeaderLen < 20 || len < ipHeaderLen + 8) return;
            totalLen = readU16(pkt, 2);
            if (totalLen > len) totalLen = len;
            key.protocol = pkt[9];
            memcpy(key.srcIp, pkt + 12, 4);
            memcpy(key.dstIp, pkt + 16, 4);
        } else if (version == 6) {
            if (len < 40) return;
            totalLen = 40 + readU16(pkt, 4);
            if (totalLen > len) totalLen = len;
            uint8_t nextHdr = pkt[6];
            size_t l4Offset = 40;
            for (int ext = 0; ext < 8 && l4Offset + 2 <= totalLen; ++ext) {
                if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) {
                    uint8_t hdrNext = pkt[l4Offset];
                    size_t extBytes = (static_cast<size_t>(pkt[l4Offset + 1]) + 1u) * 8u;
                    if (extBytes < 8 || l4Offset + extBytes > totalLen) return;
                    nextHdr = hdrNext;
                    l4Offset += extBytes;
                } else if (nextHdr == 44) {
                    if (l4Offset + 8 > totalLen) return;
                    nextHdr = pkt[l4Offset];
                    l4Offset += 8;
                } else if (nextHdr == 51) {
                    uint8_t hdrNext = pkt[l4Offset];
                    size_t ahBytes = (static_cast<size_t>(pkt[l4Offset + 1]) + 2u) * 4u;
                    if (ahBytes < 12 || l4Offset + ahBytes > totalLen) return;
                    nextHdr = hdrNext;
                    l4Offset += ahBytes;
                } else {
                    break;
                }
            }
            ipHeaderLen = l4Offset;
            if (totalLen < ipHeaderLen + 8) return;
            key.protocol = nextHdr;
            memcpy(key.srcIp, pkt + 8, 16);
            memcpy(key.dstIp, pkt + 24, 16);
        } else {
            return;
        }

        if (key.protocol != kProtoTcp && key.protocol != kProtoUdp) return;
        key.srcPort = readU16(pkt, ipHeaderLen);
        key.dstPort = readU16(pkt, ipHeaderLen + 2);

        const uint8_t* payload = nullptr;
        size_t payloadLen = 0;
        uint8_t tcpFlags = 0;
        uint32_t tcpSeq = 0;
        uint32_t tcpAck = 0;
        uint32_t tcpWindow = 65535;

        if (key.protocol == kProtoTcp) {
            if (totalLen < ipHeaderLen + 20) return;
            size_t tcpHeaderLen = ((pkt[ipHeaderLen + 12] >> 4) & 0x0Fu) * 4u;
            if (tcpHeaderLen < 20 || totalLen < ipHeaderLen + tcpHeaderLen) return;
            tcpSeq = readU32(pkt, ipHeaderLen + 4);
            tcpAck = readU32(pkt, ipHeaderLen + 8);
            tcpFlags = pkt[ipHeaderLen + 13];
            tcpWindow = readU16(pkt, ipHeaderLen + 14);
            payload = pkt + ipHeaderLen + tcpHeaderLen;
            payloadLen = totalLen - ipHeaderLen - tcpHeaderLen;
        } else {
            if (totalLen < ipHeaderLen + 8) return;
            payload = pkt + ipHeaderLen + 8;
            payloadLen = totalLen - ipHeaderLen - 8;
        }

        // Slow-path exception: Port 53 DNS (UDP and TCP DNS payloads) goes to 4-layer RuleEngine;
        // bare TCP/53 SYN/control segments get RST+ACK so callers fall back cleanly to UDP/53.
        if (key.dstPort == 53) {
            if (key.protocol == kProtoUdp || payloadLen > 14) {
                jniHandleDns(env, pkt, len);
            } else {
                uint32_t rstAck = tcpSeq + 1u;
                sendTcpPacket(key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort, tcpAck, rstAck, kTcpRst | kTcpAck, nullptr, 0, 0);
            }
            return;
        }

        // Fast WebRTC/STUN UDP drop (ports 3478/5349/19302 OR Magic Cookie 0x2112A442)
        if (key.protocol == kProtoUdp &&
            stunBlockEnabled.load(std::memory_order_acquire) &&
            isStunPacket(key.dstPort, payload, payloadLen)) {
            int32_t stunUid = -1;
            ConntrackSlot* existingCt = lookupConntrack(key);
            if (existingCt != nullptr) {
                stunUid = existingCt->uid;
            } else {
                int64_t packed = jniResolveFlow(env, key);
                stunUid = static_cast<int32_t>(packed >> 32);
            }
            char ipBuf[64]{};
            formatIpString(key.ipVersion, key.dstIp, ipBuf, sizeof(ipBuf));
            jniNotifyBlocked(env, stunUid, ipBuf, "STUN:UDP", kReasonStun);
            return;
        }

        // If SOCKS5/Orbot mode is active, drop non-DNS UDP (e.g. QUIC/443) so browsers cleanly use TCP->SOCKS5
        if (key.protocol == kProtoUdp && socks5Enabled.load(std::memory_order_acquire)) {
            return;
        }

        // 5-tuple Conntrack lookup (~98% established flows skip UID/policy JNI crossings)
        int32_t uid = -1;
        bool adBlockEnabled = true;
        ConntrackSlot* ct = lookupConntrack(key);
        if (ct != nullptr) {
            ct->lastSeenMs = nowMs();
            if (ct->verdict == ConntrackVerdict::BLOCKED_RST) {
                if (key.protocol == kProtoTcp) {
                    uint32_t rstAck = tcpSeq + ((tcpFlags & kTcpSyn) ? 1u : static_cast<uint32_t>(payloadLen > 0 ? payloadLen : 1));
                    sendTcpPacket(key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort, tcpAck, rstAck, kTcpRst | kTcpAck, nullptr, 0, 0);
                }
                return;
            } else if (ct->verdict == ConntrackVerdict::BLOCKED_SILENT) {
                return;
            }
            uid = ct->uid;
            adBlockEnabled = ct->adBlockEnabled;
        } else {
            int64_t packed = jniResolveFlow(env, key);
            uid = static_cast<int32_t>(packed >> 32);
            int code = static_cast<int>(packed & 0xFFFF);
            adBlockEnabled = ((packed & 0x10000LL) != 0);
            if (code == 2) {
                upsertConntrack(key, ConntrackVerdict::BLOCKED_RST, uid, adBlockEnabled);
                if (key.protocol == kProtoTcp) {
                    uint32_t rstAck = tcpSeq + ((tcpFlags & kTcpSyn) ? 1u : static_cast<uint32_t>(payloadLen > 0 ? payloadLen : 1));
                    sendTcpPacket(key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort, tcpAck, rstAck, kTcpRst | kTcpAck, nullptr, 0, 0);
                }
                return;
            } else if (code == 1 || code == 3) {
                upsertConntrack(key, ConntrackVerdict::BLOCKED_SILENT, uid, adBlockEnabled);
                return;
            }
            upsertConntrack(key, ConntrackVerdict::ALLOWED, uid, adBlockEnabled);
        }

        if (key.protocol == kProtoUdp) {
            if (payloadLen == 0) return;
            UdpFlow* uFlow = findUdpFlow(key);
            if (uFlow == nullptr) {
                for (auto& slot : udpFlows) {
                    if (!slot.active) {
                        uFlow = &slot;
                        break;
                    }
                }
                if (uFlow == nullptr) return;

                int domain = (key.ipVersion == 6) ? AF_INET6 : AF_INET;
                int fd = socket(domain, SOCK_DGRAM | SOCK_NONBLOCK, 0);
                if (fd < 0) return;
                if (!jniProtectFd(env, fd)) {
                    close(fd);
                    return;
                }
                tuneSocketBuffers(fd, false);

                sockaddr_storage sa{};
                socklen_t saLen = 0;
                if (key.ipVersion == 6) {
                    auto* s6 = reinterpret_cast<sockaddr_in6*>(&sa);
                    s6->sin6_family = AF_INET6;
                    s6->sin6_port = htons(key.dstPort);
                    memcpy(&s6->sin6_addr, key.dstIp, 16);
                    saLen = sizeof(sockaddr_in6);
                } else {
                    auto* s4 = reinterpret_cast<sockaddr_in*>(&sa);
                    s4->sin_family = AF_INET;
                    s4->sin_port = htons(key.dstPort);
                    memcpy(&s4->sin_addr, key.dstIp, 4);
                    saLen = sizeof(sockaddr_in);
                }
                if (connect(fd, reinterpret_cast<sockaddr*>(&sa), saLen) < 0) {
                    close(fd);
                    return;
                }

                uFlow->active = true;
                uFlow->key = key;
                uFlow->sockFd = fd;
                uFlow->lastActivityMs = nowMs();
                uFlow->token = EpollToken{EpollToken::Kind::UDP_SOCK, uFlow};

                epoll_event ev{};
                ev.events = EPOLLIN | EPOLLERR;
                ev.data.ptr = &uFlow->token;
                epoll_ctl(epollFd, EPOLL_CTL_ADD, fd, &ev);
            }
            uFlow->lastActivityMs = nowMs();
            send(uFlow->sockFd, payload, payloadLen, MSG_NOSIGNAL);
            return;
        }

        // TCP State Handling
        TcpFlow* tFlow = findTcpFlow(key);
        const bool isSyn = (tcpFlags & kTcpSyn) && !(tcpFlags & kTcpAck);
        const bool isRst = (tcpFlags & kTcpRst) != 0;
        const bool isFin = (tcpFlags & kTcpFin) != 0;
        const bool isAck = (tcpFlags & kTcpAck) != 0;

        if (isRst) {
            if (tFlow) closeTcpFlow(*tFlow);
            return;
        }

        if (isSyn) {
            if (tFlow) {
                if (tFlow->initialClientSeq == tcpSeq && tFlow->state != TcpFlowState::CLOSING) {
                    tFlow->lastActivityMs = nowMs();
                    return;
                }
                closeTcpFlow(*tFlow);
            }
            for (auto& slot : tcpFlows) {
                if (!slot.active) {
                    tFlow = &slot;
                    break;
                }
            }
            if (!tFlow) return;

            sockaddr_storage targetSa{};
            socklen_t targetLen = 0;
            int domain = AF_INET;

            if (socks5Enabled.load(std::memory_order_acquire)) {
                std::lock_guard<std::mutex> lock(configMutex);
                auto* s4 = reinterpret_cast<sockaddr_in*>(&targetSa);
                s4->sin_family = AF_INET;
                s4->sin_port = htons(static_cast<uint16_t>(socks5Port));
                inet_pton(AF_INET, socks5Host, &s4->sin_addr);
                targetLen = sizeof(sockaddr_in);
                domain = AF_INET;
            } else if (key.ipVersion == 6) {
                domain = AF_INET6;
                auto* s6 = reinterpret_cast<sockaddr_in6*>(&targetSa);
                s6->sin6_family = AF_INET6;
                s6->sin6_port = htons(key.dstPort);
                memcpy(&s6->sin6_addr, key.dstIp, 16);
                targetLen = sizeof(sockaddr_in6);
            } else {
                domain = AF_INET;
                auto* s4 = reinterpret_cast<sockaddr_in*>(&targetSa);
                s4->sin_family = AF_INET;
                s4->sin_port = htons(key.dstPort);
                memcpy(&s4->sin_addr, key.dstIp, 4);
                targetLen = sizeof(sockaddr_in);
            }

            int fd = socket(domain, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) return;
            if (!jniProtectFd(env, fd)) {
                close(fd);
                return;
            }
            tuneSocketBuffers(fd, true);

            int rc = connect(fd, reinterpret_cast<sockaddr*>(&targetSa), targetLen);
            bool connectedNow = (rc == 0);
            if (rc < 0 && errno != EINPROGRESS) {
                close(fd);
                sendTcpPacket(key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort, 0, tcpSeq + 1, kTcpRst | kTcpAck, nullptr, 0, 0);
                return;
            }

            uint32_t initSeq = seqRand.fetch_add(7919u, std::memory_order_relaxed);
            tFlow->active = true;
            tFlow->key = key;
            tFlow->sockFd = fd;
            tFlow->uid = uid;
            tFlow->adBlockEnabled = adBlockEnabled;
            tFlow->inspectedHost = false;
            tFlow->clientFinReceived = false;
            tFlow->remoteFinSent = false;
            tFlow->initialClientSeq = tcpSeq;
            tFlow->expectedClientSeq = tcpSeq + 1u;
            tFlow->ourSeq = initSeq;
            tFlow->lastClientAck = initSeq;
            tFlow->clientWindow = (tcpWindow > 1024) ? tcpWindow : 1024;
            tFlow->lastActivityMs = nowMs();
            tFlow->closingSinceMs = 0;
            tFlow->outBuf.clear();
            tFlow->outOffset = 0;
            tFlow->token = EpollToken{EpollToken::Kind::TCP_SOCK, tFlow};

            epoll_event ev{};
            ev.data.ptr = &tFlow->token;
            if (connectedNow) {
                ev.events = EPOLLIN | EPOLLERR;
                epoll_ctl(epollFd, EPOLL_CTL_ADD, fd, &ev);
                if (socks5Enabled.load(std::memory_order_acquire)) {
                    if (!startSocks5Greeting(*tFlow)) closeTcpFlow(*tFlow);
                } else {
                    sendTcpSynAck(*tFlow);
                }
            } else {
                tFlow->state = TcpFlowState::CONNECTING;
                ev.events = EPOLLOUT | EPOLLERR;
                epoll_ctl(epollFd, EPOLL_CTL_ADD, fd, &ev);
            }
            return;
        }

        if (!tFlow) {
            uint32_t rstAck = tcpSeq + static_cast<uint32_t>(payloadLen > 0 ? payloadLen : 1);
            sendTcpPacket(key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort, tcpAck, rstAck, kTcpRst | kTcpAck, nullptr, 0, 0);
            return;
        }

        tFlow->lastActivityMs = nowMs();
        if (isAck) {
            int32_t delta = static_cast<int32_t>(tcpAck - tFlow->lastClientAck);
            if (delta > 0) tFlow->lastClientAck = tcpAck;
            tFlow->clientWindow = tcpWindow;
        }

        if (tFlow->state != TcpFlowState::ESTABLISHED) {
            return;
        }

        if (payloadLen > 0) {
            int32_t diff = static_cast<int32_t>(tcpSeq - tFlow->expectedClientSeq);
            if (diff == 0) {
                if (tFlow->adBlockEnabled && !tFlow->inspectedHost) {
                    tFlow->inspectedHost = true;
                    char hostBuf[256]{};
                    if (extractTlsSni(payload, payloadLen, hostBuf, sizeof(hostBuf))) {
                        if (!jniEvalHostAllowed(env, tFlow->uid, hostBuf, true)) {
                            upsertConntrack(key, ConntrackVerdict::BLOCKED_RST, tFlow->uid, tFlow->adBlockEnabled);
                            sendTcpPacket(
                                key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                                tFlow->ourSeq, tcpSeq + static_cast<uint32_t>(payloadLen),
                                kTcpRst | kTcpAck, nullptr, 0, 0
                            );
                            closeTcpFlow(*tFlow);
                            return;
                        }
                    }
                }
                tFlow->expectedClientSeq += static_cast<uint32_t>(payloadLen);
                if ((tFlow->outBuf.size() - tFlow->outOffset) + payloadLen <= kMaxTcpOutQueue) {
                    tFlow->outBuf.insert(tFlow->outBuf.end(), payload, payload + payloadLen);
                    sendTcpPacket(
                        key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                        tFlow->ourSeq, tFlow->expectedClientSeq,
                        kTcpAck, nullptr, 0, 0
                    );
                } else {
                    sendTcpPacket(
                        key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                        tFlow->ourSeq, tFlow->expectedClientSeq,
                        kTcpRst | kTcpAck, nullptr, 0, 0
                    );
                    closeTcpFlow(*tFlow);
                    return;
                }
            } else {
                sendTcpPacket(
                    key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                    tFlow->ourSeq, tFlow->expectedClientSeq,
                    kTcpAck, nullptr, 0, 0
                );
                return;
            }
        }

        if (isFin && !tFlow->clientFinReceived) {
            tFlow->clientFinReceived = true;
            tFlow->expectedClientSeq += 1u;
            sendTcpPacket(
                key.ipVersion, key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                tFlow->ourSeq, tFlow->expectedClientSeq,
                kTcpAck, nullptr, 0, 0
            );
            if (tFlow->outOffset >= tFlow->outBuf.size()) {
                shutdown(tFlow->sockFd, SHUT_WR);
            }
        }

        updateTcpInterest(*tFlow);
    }

    void sweepExpiredFlows() {
        uint64_t t = nowMs();
        for (auto& f : tcpFlows) {
            if (!f.active) continue;
            bool expire = false;
            if (f.state == TcpFlowState::CONNECTING || f.state == TcpFlowState::SOCKS5_GREETING || f.state == TcpFlowState::SOCKS5_REQUEST) {
                expire = (t - f.lastActivityMs) > 12000ULL;
            } else if (f.state == TcpFlowState::CLOSING) {
                expire = (t - f.closingSinceMs) > 4000ULL;
            } else {
                expire = (t - f.lastActivityMs) > 300000ULL;
            }
            if (expire) closeTcpFlow(f);
        }
        for (auto& u : udpFlows) {
            if (!u.active) continue;
            if ((t - u.lastActivityMs) > 60000ULL) {
                closeUdpFlow(u);
            }
        }
    }

    void runLoop(JNIEnv* env) {
        epoll_event events[kMaxEpollEvents];
        EpollToken tunToken{EpollToken::Kind::TUN, nullptr};
        EpollToken wakeToken{EpollToken::Kind::WAKE, nullptr};

        epoll_event tunEv{};
        tunEv.events = EPOLLIN;
        tunEv.data.ptr = &tunToken;
        epoll_ctl(epollFd, EPOLL_CTL_ADD, tunFd, &tunEv);

        epoll_event wakeEv{};
        wakeEv.events = EPOLLIN;
        wakeEv.data.ptr = &wakeToken;
        epoll_ctl(epollFd, EPOLL_CTL_ADD, wakeFd, &wakeEv);

        uint64_t lastSweep = nowMs();
        while (running.load(std::memory_order_acquire)) {
            int n = epoll_wait(epollFd, events, kMaxEpollEvents, 1000);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < n; ++i) {
                auto* tok = static_cast<EpollToken*>(events[i].data.ptr);
                if (!tok) continue;
                if (tok->kind == EpollToken::Kind::WAKE) {
                    uint64_t dummy = 0;
                    read(wakeFd, &dummy, sizeof(dummy));
                    continue;
                }
                if (tok->kind == EpollToken::Kind::TUN) {
                    uint8_t* readSlot = arena.slotPtr(4);
                    for (int burst = 0; burst < 64; ++burst) {
                        ssize_t r = read(tunFd, readSlot, kArenaSlotBytes);
                        if (r <= 0) break;
                        processTunPacket(env, readSlot, static_cast<size_t>(r));
                    }
                    continue;
                }
                if (tok->kind == EpollToken::Kind::TCP_SOCK) {
                    handleTcpSocketEvent(*static_cast<TcpFlow*>(tok->ptr), events[i].events);
                    continue;
                }
                if (tok->kind == EpollToken::Kind::UDP_SOCK) {
                    handleUdpSocketEvent(*static_cast<UdpFlow*>(tok->ptr), events[i].events);
                    continue;
                }
            }
            uint64_t cur = nowMs();
            if (cur - lastSweep >= 2000ULL) {
                lastSweep = cur;
                sweepExpiredFlows();
            }
        }

        for (auto& f : tcpFlows) closeTcpFlow(f);
        for (auto& u : udpFlows) closeUdpFlow(u);
    }
};

NativeEngine gEngine;

} // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_com_example_vpn_NativeEpollBridge_nativeInitAndRun(
    JNIEnv* env,
    jobject /* thiz */,
    jint tunFd,
    jboolean stunBlock,
    jboolean socks5Enabled,
    jstring jSocksHost,
    jint socksPort,
    jobject callbacks
) {
    if (gEngine.running.exchange(true)) {
        return JNI_FALSE;
    }

    env->GetJavaVM(&gEngine.jvm);
    gEngine.callbackRef = env->NewGlobalRef(callbacks);
    jclass cls = env->GetObjectClass(callbacks);
    gEngine.midProtectFd = env->GetMethodID(cls, "protectSocketFd", "(I)Z");
    gEngine.midResolveFlow = env->GetMethodID(cls, "resolveFlowPolicy", "(II[BI[BI)J");
    gEngine.midEvalSni = env->GetMethodID(cls, "evaluateSniOrHost", "(ILjava/lang/String;Z)Z");
    gEngine.midHandleDns = env->GetMethodID(cls, "handleDnsPacket", "([BI)V");
    gEngine.midNotifyBlocked = env->GetMethodID(cls, "notifyEventBlocked", "(ILjava/lang/String;Ljava/lang/String;I)V");
    env->DeleteLocalRef(cls);

    gEngine.tunFd = static_cast<int>(tunFd);
    setNonBlocking(gEngine.tunFd);
    gEngine.epollFd = epoll_create1(EPOLL_CLOEXEC);
    gEngine.wakeFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

    gEngine.stunBlockEnabled.store(stunBlock == JNI_TRUE, std::memory_order_release);
    gEngine.socks5Enabled.store(socks5Enabled == JNI_TRUE, std::memory_order_release);
    if (jSocksHost != nullptr) {
        const char* utf = env->GetStringUTFChars(jSocksHost, nullptr);
        if (utf) {
            std::lock_guard<std::mutex> lock(gEngine.configMutex);
            strncpy(gEngine.socks5Host, utf, sizeof(gEngine.socks5Host) - 1);
            gEngine.socks5Host[sizeof(gEngine.socks5Host) - 1] = '\0';
            env->ReleaseStringUTFChars(jSocksHost, utf);
        }
    }
    gEngine.socks5Port = static_cast<int>(socksPort);

    gEngine.arena.init();
    gEngine.conntrack.assign(kConntrackBuckets, ConntrackSlot{});
    gEngine.tcpFlows.resize(kMaxTcpFlows);
    gEngine.udpFlows.resize(kMaxUdpFlows);

    LOGI("Native epoll engine started (tunFd=%d, arena=%zu KB)", gEngine.tunFd, (kArenaSlots * kArenaSlotBytes) / 1024);
    gEngine.runLoop(env);

    if (gEngine.epollFd >= 0) {
        close(gEngine.epollFd);
        gEngine.epollFd = -1;
    }
    if (gEngine.wakeFd >= 0) {
        close(gEngine.wakeFd);
        gEngine.wakeFd = -1;
    }
    if (gEngine.tunFd >= 0) {
        close(gEngine.tunFd);
        gEngine.tunFd = -1;
    }
    if (gEngine.callbackRef != nullptr) {
        env->DeleteGlobalRef(gEngine.callbackRef);
        gEngine.callbackRef = nullptr;
    }
    gEngine.running.store(false, std::memory_order_release);
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_com_example_vpn_NativeEpollBridge_nativeWritePacket(
    JNIEnv* env,
    jobject /* thiz */,
    jbyteArray packet
) {
    if (!gEngine.running.load(std::memory_order_acquire) || gEngine.tunFd < 0) return;
    jsize len = env->GetArrayLength(packet);
    if (len <= 0 || static_cast<size_t>(len) > kArenaSlotBytes) return;
    uint8_t* ptr = gEngine.arena.slotPtr(5);
    env->GetByteArrayRegion(packet, 0, len, reinterpret_cast<jbyte*>(ptr));
    gEngine.writeTunPacket(ptr, static_cast<size_t>(len));
}

JNIEXPORT void JNICALL
Java_com_example_vpn_NativeEpollBridge_nativeUpdateRuntimeFlags(
    JNIEnv* /* env */,
    jobject /* thiz */,
    jboolean stunBlock,
    jboolean clearConntrack
) {
    gEngine.stunBlockEnabled.store(stunBlock == JNI_TRUE, std::memory_order_release);
    if (clearConntrack == JNI_TRUE && !gEngine.conntrack.empty()) {
        gEngine.clearConntrack();
    }
}

JNIEXPORT void JNICALL
Java_com_example_vpn_NativeEpollBridge_nativeStop(
    JNIEnv* /* env */,
    jobject /* thiz */
) {
    gEngine.running.store(false, std::memory_order_release);
    if (gEngine.wakeFd >= 0) {
        uint64_t val = 1;
        write(gEngine.wakeFd, &val, sizeof(val));
    }
}

} // extern "C"
