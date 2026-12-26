// Include protocolCraft (and anything pulling std headers) BEFORE winsock2.h so that
// packet getters like GetMessage() are declared before <windows.h> defines the
// GetMessage macro.
#include <protocolCraft/BinaryReadWrite.hpp>
#include <protocolCraft/Handler.hpp>        // pulls AllPackets (all packet classes)
#include <protocolCraft/Packet.hpp>
#include <protocolCraft/PacketFactory.hpp>
#include <protocolCraft/enums.hpp>

#include "auth.hpp"
#include "connection.hpp"
#include "crypto.hpp"
#include "registry.hpp" // ToString(ConnectionState)
#include "wire.hpp"

#include <chrono>
#include <cstdlib>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>

#include "netcompat.hpp"

using namespace ProtocolCraft;
using Clock = std::chrono::steady_clock;

namespace probecraft {

namespace {

// Loopback / RFC1918 private / link-local / IPv6 ULA|loopback|link-local.
bool IsLocalOrPrivate(const sockaddr* sa)
{
    if (sa->sa_family == AF_INET) {
        const std::uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr);
        const unsigned a = (ip >> 24) & 0xFF, b = (ip >> 16) & 0xFF;
        if (a == 127) { return true; }
        if (a == 10) { return true; }
        if (a == 192 && b == 168) { return true; }
        if (a == 172 && b >= 16 && b <= 31) { return true; }
        if (a == 169 && b == 254) { return true; }
        return false;
    }
    if (sa->sa_family == AF_INET6) {
        const unsigned char* p = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr.s6_addr;
        bool zero = true;
        for (int i = 0; i < 15; ++i) { if (p[i] != 0) { zero = false; break; } }
        if (zero && p[15] == 1) { return true; } // ::1
        if ((p[0] & 0xFE) == 0xFC) { return true; } // fc00::/7 ULA
        if (p[0] == 0xFE && (p[1] & 0xC0) == 0x80) { return true; } // fe80::/10
        // ::ffff:a.b.c.d mapped IPv4
        bool mapped = true;
        for (int i = 0; i < 10; ++i) { if (p[i] != 0) { mapped = false; break; } }
        if (mapped && p[10] == 0xFF && p[11] == 0xFF) {
            const unsigned a = p[12], b = p[13];
            if (a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 169 && b == 254)) { return true; }
        }
        return false;
    }
    return false;
}

bool TargetReached(ConnectionState cur, ConnectionState target)
{
    if (target == ConnectionState::Play) { return cur == ConnectionState::Play; }
#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
    if (target == ConnectionState::Configuration) {
        return cur == ConnectionState::Configuration || cur == ConnectionState::Play;
    }
#endif
    return cur == target;
}

// Responds to the login/configuration packets needed to reach Play. Mirrors botcraft
// NetworkManager for PROTOCOL_VERSION 772.
class LoginHandler : public Handler {
public:
    explicit LoginHandler(Connection& c) : conn_(c) {}
    using Handler::Handle;

    void Handle(ClientboundLoginCompressionPacket& p) override
    {
        conn_.SetCompressionThreshold(p.GetCompressionThreshold());
    }

    // Online-mode encryption request.
    void Handle(ClientboundHelloPacket& p) override
    {
        std::vector<unsigned char> secret(16);
        std::random_device rd;
        for (unsigned char& b : secret) { b = static_cast<unsigned char>(rd() & 0xFF); }

        const auto enc_secret = RsaPkcs1Encrypt(p.GetPublicKey(), secret);
        if (!enc_secret) { conn_.NoteDisconnect("client: RSA encrypt of shared secret failed"); return; }

        // Online mode: authenticate the session with Mojang before sending the Key, so
        // the server's hasJoined check passes and login proceeds to Play.
        if (!conn_.OnlineToken().empty()) {
            const std::string hash = MinecraftServerHash(p.GetServerId(), secret, p.GetPublicKey());
            McCredentials cred;
            cred.access_token = conn_.OnlineToken();
            cred.uuid = conn_.OnlineUuid();
            std::string e;
            if (!McSessionJoin(cred, hash, e)) { conn_.NoteSessionJoinError(e); }
        }

        auto key = std::make_shared<ServerboundKeyPacket>();
        key->SetKeyBytes(*enc_secret);
#if PROTOCOL_VERSION > 760 /* > 1.19.2 */
        const auto enc_challenge = RsaPkcs1Encrypt(p.GetPublicKey(), p.GetChallenge());
        if (enc_challenge) { key->SetEncryptedChallenge(*enc_challenge); }
#elif PROTOCOL_VERSION < 759 /* < 1.19 */
        const auto enc_nonce = RsaPkcs1Encrypt(p.GetPublicKey(), p.GetNonce());
        if (enc_nonce) { key->SetNonce(*enc_nonce); }
#endif
        conn_.SendPacket(*key);          // Key is sent plaintext
        conn_.EnableEncryption(secret);  // everything after is AES-CFB8
    }

#if PROTOCOL_VERSION < 768 /* < 1.21.2 */
    void Handle(ClientboundGameProfilePacket&) override { OnLoginFinished(); }
#else
    void Handle(ClientboundLoginFinishedPacket&) override { OnLoginFinished(); }
#endif

#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
    void Handle(ClientboundSelectKnownPacksPacket&) override
    {
        auto resp = std::make_shared<ServerboundSelectKnownPacksPacket>();
        resp->SetKnownPacks({}); // no datapacks -> server sends all registry data
        conn_.SendPacket(*resp);
    }

    void Handle(ClientboundFinishConfigurationPacket&) override
    {
        conn_.SetState(ConnectionState::Play);
        auto resp = std::make_shared<ServerboundFinishConfigurationPacket>();
        conn_.SendPacket(*resp);
    }

    void Handle(ClientboundKeepAliveConfigurationPacket& p) override
    {
        auto resp = std::make_shared<ServerboundKeepAliveConfigurationPacket>();
        resp->SetId_(p.GetId_());
        conn_.SendPacket(*resp);
    }

    void Handle(ClientboundPingConfigurationPacket& p) override
    {
        auto resp = std::make_shared<ServerboundPongConfigurationPacket>();
        resp->SetId_(p.GetId_());
        conn_.SendPacket(*resp);
    }
#endif

    void Handle(ClientboundLoginDisconnectPacket& p) override
    {
#if PROTOCOL_VERSION < 765 /* < 1.20.3 */
        conn_.NoteDisconnect(p.GetReason().Serialize().Dump());
#else
        conn_.NoteDisconnect(p.GetReason());
#endif
    }

    // Play state: keep the connection alive and capture a Play-phase kick.
    void Handle(ClientboundKeepAlivePacket& p) override
    {
        auto resp = std::make_shared<ServerboundKeepAlivePacket>();
        resp->SetId_(p.GetId_());
        conn_.SendPacket(*resp);
    }

#if PROTOCOL_VERSION > 754 /* > 1.16.5 */
    void Handle(ClientboundPingPacket& p) override
    {
        auto resp = std::make_shared<ServerboundPongPacket>();
        resp->SetId_(p.GetId_());
        conn_.SendPacket(*resp);
    }
#endif

    void Handle(ClientboundDisconnectPacket& p) override
    {
        conn_.NoteDisconnect(p.GetReason().Serialize().Dump());
    }

    // The server's initial (and every subsequent) teleport must be confirmed for the
    // player to count as in-world; a real client echoes the teleport id back.
    void Handle(ClientboundPlayerPositionPacket& p) override
    {
        auto resp = std::make_shared<ServerboundAcceptTeleportationPacket>();
        resp->SetId_(p.GetId_());
        conn_.SendPacket(*resp);
        conn_.NoteSpawned();
    }

private:
    void OnLoginFinished()
    {
#if PROTOCOL_VERSION < 764 /* < 1.20.2 */
        conn_.SetState(ConnectionState::Play);
#else
        conn_.SetState(ConnectionState::Configuration);
        auto ack = std::make_shared<ServerboundLoginAcknowledgedPacket>();
        conn_.SendPacket(*ack);
#endif
    }

    Connection& conn_;
};

} // namespace

Connection::Connection() : sock_(static_cast<std::uintptr_t>(kInvalidSocket))
{
    if (NetStartup()) { wsa_started_ = true; }
}

Connection::~Connection()
{
    CloseSocket();
    if (wsa_started_) { NetCleanup(); }
}

void Connection::CloseSocket()
{
    if (sock_ != static_cast<std::uintptr_t>(kInvalidSocket)) {
        SockClose(static_cast<socket_t>(sock_));
        sock_ = static_cast<std::uintptr_t>(kInvalidSocket);
    }
}

bool Connection::Connect(const std::string& host, std::uint16_t port, std::string& err)
{
    if (!wsa_started_) { err = "WSAStartup failed"; return false; }
    host_ = host;
    port_ = port;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* result = nullptr;
    const std::string port_str = std::to_string(port);
    const int gai = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &result);
    if (gai != 0 || result == nullptr) {
        err = "getaddrinfo failed for " + host + ":" + port_str + " (" + std::to_string(gai) + ")";
        return false;
    }

    bool policy_blocked = false;
    socket_t s = kInvalidSocket;
    for (addrinfo* ai = result; ai != nullptr; ai = ai->ai_next) {
        if (!IsLocalOrPrivate(ai->ai_addr)) { policy_blocked = true; continue; }
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == kInvalidSocket) { continue; }
        if (connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) { break; }
        SockClose(s);
        s = kInvalidSocket;
    }
    freeaddrinfo(result);

    if (s == kInvalidSocket) {
        if (policy_blocked) {
            err = "target '" + host + "' is not loopback/private; probecraft only connects to local and private addresses";
        } else {
            err = "connect failed to " + host + ":" + port_str + " (WSA " + std::to_string(LastSockError()) + ")";
        }
        return false;
    }

    int nodelay = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    sock_ = static_cast<std::uintptr_t>(s);
    return true;
}

void Connection::SetRecvTimeout(int ms)
{
    SetSockRecvTimeout(static_cast<socket_t>(sock_), ms);
}

void Connection::EnableEncryption(const std::vector<unsigned char>& secret)
{
    enc_ = std::make_unique<AesCfb8>();
    dec_ = std::make_unique<AesCfb8>();
    if (enc_->Init(secret) && dec_->Init(secret)) { encrypted_ = true; }
    else { enc_.reset(); dec_.reset(); }
}

bool Connection::SendAll(const unsigned char* data, std::size_t len)
{
    std::vector<unsigned char> buf;
    const unsigned char* out = data;
    if (encrypted_ && enc_) {
        buf.assign(data, data + len);
        enc_->Apply(buf, /*encrypt=*/true);
        out = buf.data();
    }
    std::size_t sent = 0;
    while (sent < len) {
        const int n = send(static_cast<socket_t>(sock_),
                           reinterpret_cast<const char*>(out + sent),
                           static_cast<int>(len - sent), 0);
        if (n == SOCKET_ERROR) {
            socket_error_ = "send failed (WSA " + std::to_string(LastSockError()) + ")";
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

int Connection::RecvMore(int timeout_ms)
{
    SetRecvTimeout(timeout_ms);
    unsigned char buf[8192];
    const int n = recv(static_cast<socket_t>(sock_), reinterpret_cast<char*>(buf), sizeof(buf), 0);
    if (n > 0) {
        if (encrypted_ && dec_) {
            std::vector<unsigned char> chunk(buf, buf + n);
            dec_->Apply(chunk, /*encrypt=*/false);
            rx_.insert(rx_.end(), chunk.begin(), chunk.end());
        } else {
            rx_.insert(rx_.end(), buf, buf + n);
        }
        return n;
    }
    if (n == 0) { return 0; } // peer closed
    const int wsa = LastSockError();
    if (ErrIsTimeout(wsa)) { return -1; }
    socket_error_ = "recv failed (WSA " + std::to_string(wsa) + ")";
    return -2;
}

void Connection::SendPacket(const ProtocolCraft::Packet& pkt)
{
    const std::vector<unsigned char> framed = EncodePacket(pkt, compression_threshold_);
    SendAll(framed.data(), framed.size());
}

std::vector<unsigned char> Connection::SendRaw(std::optional<int> packet_id,
                                               const std::vector<unsigned char>& bytes,
                                               bool raw_frame, bool no_compress,
                                               std::optional<int> length_override)
{
    std::vector<unsigned char> framed =
        BuildRawFrame(packet_id, bytes, compression_threshold_, raw_frame, no_compress, length_override);
    SendAll(framed.data(), framed.size());
    return framed;
}

LoginResult Connection::LoginOffline(const std::string& username, ConnectionState target, int timeout_ms)
{
    LoginResult res;
    LoginHandler handler(*this);

    // Handshake.
    state_ = ConnectionState::Handshake;
    {
        ServerboundClientIntentionPacket hs;
        hs.SetProtocolVersion(PROTOCOL_VERSION);
        hs.SetHostName(host_);
        hs.SetPort(port_);
        hs.SetIntention(static_cast<int>(ConnectionState::Login));
        SendPacket(hs);
    }

    // Login start (offline: name only; ProfileId left at default zero UUID).
    state_ = ConnectionState::Login;
    {
        ServerboundHelloPacket hello;
#if PROTOCOL_VERSION < 759 /* < 1.19 */
        hello.SetGameProfile(username);
#else
        hello.SetName_(username);
#endif
        SendPacket(hello);
    }

    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);

    while (true) {
        // Drain all complete frames currently buffered.
        while (true) {
            std::size_t consumed = 0;
            std::optional<Frame> frame;
            try {
                frame = TryReadFrame(rx_, consumed, compression_threshold_);
            } catch (const std::exception& e) {
                res.error = std::string("frame error: ") + e.what();
                frame = std::nullopt;
                // Can't resync a byte stream after a bad frame; stop.
                res.reached = state_;
                res.compression_threshold = compression_threshold_;
                if (disconnected_) { res.disconnect_reason = disconnect_reason_; }
                return res;
            }
            if (!frame) { break; }

            ReceivedPacket rp;
            rp.state = ToString(state_);

            ReadIterator it = frame->payload.begin();
            std::size_t len = frame->payload.size();
            int id = -1;
            try {
                id = ReadData<VarInt>(it, len);
            } catch (const std::exception&) {
                rp.name = "<bad id>";
                rp.parse_error = true;
                res.received.push_back(rp);
                rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));
                continue;
            }
            rp.id = id;

            std::shared_ptr<Packet> pkt = CreateClientboundPacket(state_, id);
            if (pkt) {
                rp.name = std::string(pkt->GetName());
                try {
                    pkt->Read(it, len);
                    pkt->Dispatch(&handler);
                } catch (const std::exception&) {
                    rp.parse_error = true; // unparsed packets (e.g. registry data) don't block login
                }
            } else {
                rp.name = "<unknown>";
            }
            res.received.push_back(rp);
            rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));

            if (disconnected_ || TargetReached(state_, target)) { break; }
        }

        res.reached = state_;
        res.compression_threshold = compression_threshold_;

        if (disconnected_) { res.disconnect_reason = disconnect_reason_; break; }
        if (TargetReached(state_, target)) { res.success = true; break; }

        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count());
        if (remaining <= 0) { res.timed_out = true; break; }

        const int rc = RecvMore(remaining);
        if (rc == 0) { res.closed = true; break; }
        if (rc == -1) { res.timed_out = true; break; }
        if (rc == -2) { res.error = socket_error_; break; }
        // rc > 0: loop and try to parse the newly arrived bytes.
    }

    res.reached = state_;
    res.compression_threshold = compression_threshold_;
    if (disconnected_) { res.disconnect_reason = disconnect_reason_; }
    if (!res.error && socket_error_) { res.error = socket_error_; }
    res.success = TargetReached(state_, target) && !disconnected_;
    res.encrypted = encrypted_;
    res.session_join_error = session_join_error_;
    return res;
}

LoginResult Connection::DriveTo(ConnectionState target, const std::string& username, int timeout_ms)
{
    if (target == ConnectionState::Configuration || target == ConnectionState::Play) {
        return LoginOffline(username, target, timeout_ms);
    }

    LoginResult res;
    state_ = ConnectionState::Handshake;
    res.compression_threshold = compression_threshold_;

    if (target == ConnectionState::Handshake) {
        // Deliver as the very first bytes the server sees (it expects the intention
        // packet); no handshake is sent.
        res.reached = ConnectionState::Handshake;
        res.success = true;
        return res;
    }

    // Status or Login: send the intention handshake and stop there.
    ServerboundClientIntentionPacket hs;
    hs.SetProtocolVersion(PROTOCOL_VERSION);
    hs.SetHostName(host_);
    hs.SetPort(port_);
    hs.SetIntention(static_cast<int>(target)); // Status==1, Login==2 match the wire intention
    SendPacket(hs);

    state_ = target;
    res.reached = target;
    res.success = true;
    res.compression_threshold = compression_threshold_;
    return res;
}

bool Connection::DoStatusPing(int timeout_ms)
{
    state_ = ConnectionState::Handshake;
    {
        ServerboundClientIntentionPacket hs;
        hs.SetProtocolVersion(PROTOCOL_VERSION);
        hs.SetHostName(host_);
        hs.SetPort(port_);
        hs.SetIntention(static_cast<int>(ConnectionState::Status));
        SendPacket(hs);
    }
    state_ = ConnectionState::Status;
    {
        ServerboundStatusRequestPacket req;
        SendPacket(req);
    }

    // Status never uses compression; any frame (or even raw bytes) means the server is
    // responsive.
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        std::size_t consumed = 0;
        try {
            if (TryReadFrame(rx_, consumed, compression_threshold_)) { return true; }
        } catch (const std::exception&) {
            return true; // bytes arrived (even if malformed) -> responsive
        }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count());
        if (remaining <= 0) { return false; }
        const int rc = RecvMore(remaining);
        if (rc == 0 || rc == -2) { return false; }
        if (rc == -1) { return false; }
        // rc > 0: loop to try parsing
    }
}

bool Connection::SettleIntoWorld(int timeout_ms)
{
    if (state_ != ConnectionState::Play) { return false; }
    LoginHandler handler(*this);
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!spawned_ && !disconnected_) {
        while (true) {
            std::size_t consumed = 0;
            std::optional<Frame> frame;
            try {
                frame = TryReadFrame(rx_, consumed, compression_threshold_);
            } catch (const std::exception&) {
                return spawned_;
            }
            if (!frame) { break; }
            ReadIterator it = frame->payload.begin();
            std::size_t len = frame->payload.size();
            int id = -1;
            try {
                id = ReadData<VarInt>(it, len);
            } catch (const std::exception&) {
                rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));
                continue;
            }
            std::shared_ptr<Packet> pkt = CreateClientboundPacket(state_, id);
            if (pkt) {
                try { pkt->Read(it, len); pkt->Dispatch(&handler); } catch (const std::exception&) {}
            }
            rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));
            if (spawned_ || disconnected_) { break; }
        }
        if (spawned_ || disconnected_) { break; }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count());
        if (remaining <= 0) { break; }
        const int rc = RecvMore(remaining);
        if (rc == 0 || rc == -2) { break; } // closed or error
        // rc == -1 (timeout) or rc > 0: loop (deadline re-checked)
    }
    return spawned_;
}

ObserveResult Connection::Observe(int timeout_ms)
{
    ObserveResult res;
    LoginHandler handler(*this);
    disconnected_ = false;
    disconnect_reason_.reset();

    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        while (true) {
            std::size_t consumed = 0;
            std::optional<Frame> frame;
            try {
                frame = TryReadFrame(rx_, consumed, compression_threshold_);
            } catch (const std::exception& e) {
                res.error = std::string("frame error: ") + e.what();
                return res;
            }
            if (!frame) { break; }

            ReceivedPacket rp;
            rp.state = ToString(state_);
            ReadIterator it = frame->payload.begin();
            std::size_t len = frame->payload.size();
            int id = -1;
            try {
                id = ReadData<VarInt>(it, len);
            } catch (const std::exception&) {
                rp.name = "<bad id>";
                rp.parse_error = true;
                res.received.push_back(rp);
                rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));
                continue;
            }
            rp.id = id;
            std::shared_ptr<Packet> pkt = CreateClientboundPacket(state_, id);
            if (pkt) {
                rp.name = std::string(pkt->GetName());
                try {
                    pkt->Read(it, len);
                    pkt->Dispatch(&handler);
                } catch (const std::exception&) {
                    rp.parse_error = true;
                }
            } else {
                rp.name = "<unknown>";
            }
            res.received.push_back(rp);
            rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(consumed));
            if (disconnected_) { break; }
        }

        if (disconnected_) {
            res.disconnected = true;
            res.disconnect_reason = disconnect_reason_;
            break;
        }

        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count());
        if (remaining <= 0) { break; }

        const int rc = RecvMore(remaining);
        if (rc == 0) { res.closed = true; break; }
        if (rc == -1) { break; } // observe window elapsed waiting for data
        if (rc == -2) { res.error = socket_error_; break; }
    }

    return res;
}

bool IsTargetAllowed(const std::string& host)
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    if (getaddrinfo(host.c_str(), "0", &hints, &result) != 0 || result == nullptr) { return false; }
    bool all_local = true;
    for (addrinfo* ai = result; ai != nullptr; ai = ai->ai_next) {
        if (!IsLocalOrPrivate(ai->ai_addr)) { all_local = false; break; }
    }
    freeaddrinfo(result);
    return all_local;
}

bool StatusPing(const std::string& host, std::uint16_t port, int timeout_ms)
{
    Connection c;
    std::string err;
    if (!c.Connect(host, port, err)) { return false; }
    return c.DoStatusPing(timeout_ms);
}

} // namespace probecraft
