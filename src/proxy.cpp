// protocolCraft before winsock (GetMessage macro).
#include <protocolCraft/BinaryReadWrite.hpp>
#include <protocolCraft/Packet.hpp>
#include <protocolCraft/PacketFactory.hpp>
#include <protocolCraft/Utilities/Json.hpp>
#include <protocolCraft/enums.hpp>

#include "connection.hpp"
#include "proxy.hpp"
#include "registry.hpp"
#include "wire.hpp"

#include <array>
#include <unordered_map>

#include "netcompat.hpp"

using namespace ProtocolCraft;

namespace probecraft {

namespace {

std::uint32_t Key(int dir, int state, int id)
{
    return (static_cast<std::uint32_t>(dir) << 24) | (static_cast<std::uint32_t>(state & 0xFF) << 16) |
           static_cast<std::uint32_t>(id & 0xFFFF);
}

Json::Value ParseFieldVal(const std::string& raw)
{
    Json::Value v = Json::Parse(raw, true);
    if (v.is_null() && raw != "null") { return Json::Value(raw); }
    return v;
}

bool SendAll(socket_t s, const unsigned char* data, std::size_t n)
{
    std::size_t sent = 0;
    while (sent < n) {
        const int r = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(n - sent), 0);
        if (r == SOCKET_ERROR) { return false; }
        sent += static_cast<std::size_t>(r);
    }
    return true;
}

} // namespace

Proxy::Proxy(std::uint16_t listen_port, std::string server_host, std::uint16_t server_port)
    : listen_port_(listen_port), server_host_(std::move(server_host)), server_port_(server_port)
{
}

ProxyResult Proxy::Run(int accept_timeout_ms, int idle_timeout_ms)
{
    ProxyResult res;

    if (!IsTargetAllowed(server_host_)) {
        res.error = "upstream '" + server_host_ + "' is not loopback/private; probecraft only connects to local and private addresses";
        return res;
    }

    if (!NetStartup()) { res.error = "network init failed"; return res; }

    // Build (dir,state,id) -> PacketInfo* and resolve the target placements.
    std::unordered_map<std::uint32_t, const PacketInfo*> by_key;
    const Registry& reg = Registry::Instance();
    for (const PacketInfo& e : reg.All()) {
        by_key[Key(e.direction == Direction::Clientbound ? 1 : 0, static_cast<int>(e.state), e.id)] = &e;
    }
    std::vector<std::pair<int, int>> targets; // (state,id) for the clientbound target
    if (mut_.kind != ProxyMutation::Kind::None && !mut_.on_name.empty()) {
        for (const PacketInfo* e : reg.Find(mut_.on_name, Direction::Clientbound)) {
            targets.emplace_back(static_cast<int>(e->state), e->id);
        }
    }

    // Listen + accept one client.
    socket_t lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lsock == kInvalidSocket) { res.error = "socket() failed"; NetCleanup(); return res; }
    int yes = 1;
    setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(listen_port_);
    if (bind(lsock, reinterpret_cast<sockaddr*>(&la), sizeof(la)) != 0 || listen(lsock, 1) != 0) {
        res.error = "bind/listen failed on port " + std::to_string(listen_port_);
        SockClose(lsock); NetCleanup(); return res;
    }

    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(lsock, &fds);
    if (SelectRead(lsock, &fds, accept_timeout_ms) <= 0) {
        res.closed_by = "timeout"; SockClose(lsock); NetCleanup(); return res;
    }
    socket_t down = accept(lsock, nullptr, nullptr);
    SockClose(lsock);
    if (down == kInvalidSocket) { res.error = "accept failed"; NetCleanup(); return res; }
    res.client_connected = true;

    // Connect upstream to the real server.
    socket_t up = kInvalidSocket;
    {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* ai = nullptr;
        if (getaddrinfo(server_host_.c_str(), std::to_string(server_port_).c_str(), &hints, &ai) == 0) {
            for (addrinfo* p = ai; p; p = p->ai_next) {
                up = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
                if (up == kInvalidSocket) { continue; }
                if (connect(up, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) { break; }
                SockClose(up); up = kInvalidSocket;
            }
            freeaddrinfo(ai);
        }
    }
    if (up == kInvalidSocket) { res.error = "upstream connect failed"; SockClose(down); NetCleanup(); return res; }
    res.server_connected = true;

    int state = static_cast<int>(ConnectionState::Handshake);
    int compression = -1;

    std::vector<unsigned char> c2s, s2c; // receive buffers

    auto drain = [&](std::vector<unsigned char>& buf, bool clientbound, socket_t dst) -> bool {
        while (true) {
            std::size_t consumed = 0;
            std::optional<Frame> frame;
            try {
                frame = TryReadFrame(buf, consumed, compression);
            } catch (const std::exception&) {
                return false; // corrupt frame on a tracked stream: stop
            }
            if (!frame) { return true; }

            const std::vector<unsigned char>& payload = frame->payload;
            ReadIterator it = payload.begin();
            std::size_t len = payload.size();
            int id = 0;
            try { id = ReadData<VarInt>(it, len); } catch (const std::exception&) {
                // can't parse id; forward verbatim and move on
                std::vector<unsigned char> reframed = FrameFromPayload(payload, compression);
                SendAll(dst, reframed.data(), reframed.size());
                buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(consumed));
                continue;
            }
            const std::vector<unsigned char> body(it, payload.cend());

            const int dir = clientbound ? 1 : 0;
            const PacketInfo* info = nullptr;
            auto f = by_key.find(Key(dir, state, id));
            if (f != by_key.end()) { info = f->second; }
            const std::string cname = info ? info->class_name : std::string();

            // Compression enable (clientbound): parse threshold, forward first, then
            // set.
            bool enable_comp = false;
            int new_comp = compression;
            if (clientbound && cname == "ClientboundLoginCompressionPacket") {
                ReadIterator bi = body.begin();
                std::size_t bl = body.size();
                try { new_comp = ReadData<VarInt>(bi, bl); enable_comp = true; } catch (...) {}
            }

            // State transitions (serverbound).
            int next_state = state;
            if (!clientbound && state == static_cast<int>(ConnectionState::Handshake) &&
                cname == "ServerboundClientIntentionPacket") {
                next_state = static_cast<int>(ConnectionState::Login);
            }
#if PROTOCOL_VERSION > 763
            else if (!clientbound && cname == "ServerboundLoginAcknowledgedPacket") {
                next_state = static_cast<int>(ConnectionState::Configuration);
            } else if (!clientbound && cname == "ServerboundFinishConfigurationPacket") {
                next_state = static_cast<int>(ConnectionState::Play);
            }
#endif

            // Mutation (clientbound target).
            std::vector<unsigned char> out_payload = payload;
            bool drop = false;
            bool is_target = false;
            for (const auto& [ts, tid] : targets) {
                if (ts == state && tid == id) { is_target = true; break; }
            }
            if (clientbound && is_target) {
                ++res.target_hits;
                if (mut_.kind == ProxyMutation::Kind::Drop) {
                    drop = true;
                    ++res.mutations_applied;
                } else if (mut_.kind == ProxyMutation::Kind::Raw) {
                    out_payload.clear();
                    WriteData<VarInt>(id, out_payload);
                    out_payload.insert(out_payload.end(), mut_.raw.begin(), mut_.raw.end());
                    ++res.mutations_applied;
                } else if (mut_.kind == ProxyMutation::Kind::Set && info && info->set_field) {
                    std::shared_ptr<Packet> pkt = CreateClientboundPacket(static_cast<ConnectionState>(state), id);
                    bool ok = false;
                    if (pkt) {
                        try {
                            ReadIterator bi = body.begin();
                            std::size_t bl = body.size();
                            pkt->Read(bi, bl);
                            for (const auto& [fn, fr] : mut_.fields) { info->set_field(*pkt, fn, ParseFieldVal(fr)); }
                            out_payload.clear();
                            pkt->Write(out_payload);
                            ok = true;
                        } catch (...) { ok = false; }
                    }
                    if (ok) { ++res.mutations_applied; }
                }
            }

            if (!drop) {
                std::vector<unsigned char> reframed = FrameFromPayload(out_payload, compression);
                if (!SendAll(dst, reframed.data(), reframed.size())) { return false; }
            }

            if (clientbound) { ++res.s2c_frames; } else { ++res.c2s_frames; }
            if (enable_comp) { compression = new_comp; }
            state = next_state;
            res.reached_state = ToString(static_cast<ConnectionState>(state));

            buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(consumed));
        }
    };

    unsigned char rbuf[16384];
    while (true) {
        FD_ZERO(&fds);
        FD_SET(down, &fds);
        FD_SET(up, &fds);
        const int n = SelectRead((down > up ? down : up), &fds, idle_timeout_ms);
        if (n == 0) { res.closed_by = "timeout"; break; }
        if (n == SOCKET_ERROR) { res.closed_by = "error"; break; }

        if (FD_ISSET(down, &fds)) {
            const int r = recv(down, reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0);
            if (r <= 0) { res.closed_by = "client"; break; }
            c2s.insert(c2s.end(), rbuf, rbuf + r);
            if (!drain(c2s, /*clientbound=*/false, up)) { res.closed_by = "error"; break; }
        }
        if (FD_ISSET(up, &fds)) {
            const int r = recv(up, reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0);
            if (r <= 0) { res.closed_by = "server"; break; }
            s2c.insert(s2c.end(), rbuf, rbuf + r);
            if (!drain(s2c, /*clientbound=*/true, down)) { res.closed_by = "error"; break; }
        }
    }

    SockClose(down);
    SockClose(up);
    NetCleanup();
    return res;
}

} // namespace probecraft
