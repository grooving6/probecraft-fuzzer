#pragma once
// TCP client + offline-login state machine. Drives Handshake -> Login ->
// (Configuration) -> Play against a server, mirroring BotCraft's proven sequence
// (NetworkManager).

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <protocolCraft/enums.hpp>

namespace ProtocolCraft { class Packet; }

namespace probecraft {

class AesCfb8;

struct ReceivedPacket {
    std::string state;      // connection state when received
    int id = -1;            // per-state packet id
    std::string name;       // class name, "<unknown>" or "<bad id>"
    bool parse_error = false;
};

struct LoginResult {
    ProtocolCraft::ConnectionState reached = ProtocolCraft::ConnectionState::None;
    int compression_threshold = -1;
    std::vector<ReceivedPacket> received;
    std::optional<std::string> disconnect_reason; // set on Login/Play disconnect packet
    std::optional<std::string> error;             // socket/frame error
    bool closed = false;                          // peer closed the socket
    bool timed_out = false;
    bool success = false;                         // target state reached, not disconnected
    bool encrypted = false;                       // online-mode encryption handshake completed
    std::optional<std::string> session_join_error; // online mode: sessionserver join failed
};

struct ObserveResult {
    std::vector<ReceivedPacket> received;
    bool closed = false;
    bool disconnected = false;
    std::optional<std::string> disconnect_reason;
    std::optional<std::string> error;
};

class Connection {
public:
    Connection();
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    bool Connect(const std::string& host, std::uint16_t port, std::string& err);

    LoginResult LoginOffline(const std::string& username,
                             ProtocolCraft::ConnectionState target,
                             int timeout_ms);

    // Drive to `target` and stop there, so an input can be delivered in its own
    // protocol state (pre-auth fuzzing of handshake/status/login/configuration
    // decoders, not just Play).
    LoginResult DriveTo(ProtocolCraft::ConnectionState target,
                        const std::string& username, int timeout_ms);

    // Read and dispatch packets for up to timeout_ms, responding to keep-alive/ping.
    ObserveResult Observe(int timeout_ms);

    // After reaching Play, pump packets until the server's initial spawn teleport
    // arrives and we confirm it (ServerboundAcceptTeleportation) -- i.e. the player
    // transitions from "loading" to in-world, which is the gate most gameplay handlers
    // (movement, interaction, containers) check before running their logic.
    bool SettleIntoWorld(int timeout_ms);
    bool Spawned() const { return spawned_; }
    void NoteSpawned() { spawned_ = true; }

    // Liveness probe on this (freshly connected) socket: handshake(status) + status
    // request; true if the server sends any bytes within timeout_ms.
    bool DoStatusPing(int timeout_ms);

    // Called by the session handler, and to send a prepared packet.
    void SendPacket(const ProtocolCraft::Packet& pkt);

    // Build a raw (possibly malformed) frame with the current compression threshold and
    // send it.
    std::vector<unsigned char> SendRaw(std::optional<int> packet_id,
                                       const std::vector<unsigned char>& bytes,
                                       bool raw_frame,
                                       bool no_compress,
                                       std::optional<int> length_override);
    void SetCompressionThreshold(int t) { compression_threshold_ = t; }
    void SetState(ProtocolCraft::ConnectionState s) { state_ = s; }
    ProtocolCraft::ConnectionState State() const { return state_; }
    void NoteDisconnect(const std::string& reason) { disconnect_reason_ = reason; disconnected_ = true; }

    // Online-mode: enable AES-128-CFB8 on all subsequent traffic (both directions keyed
    // by the 16-byte shared secret).
    void EnableEncryption(const std::vector<unsigned char>& secret);
    bool EncryptionEnabled() const { return encrypted_; }

    // Online mode: supply a Minecraft access token + profile UUID.
    void SetOnlineCredentials(const std::string& token, const std::string& uuid) { online_token_ = token; online_uuid_ = uuid; }
    const std::string& OnlineToken() const { return online_token_; }
    const std::string& OnlineUuid() const { return online_uuid_; }
    void NoteSessionJoinError(const std::string& e) { session_join_error_ = e; }
    const std::optional<std::string>& SessionJoinError() const { return session_join_error_; }

private:
    bool SendAll(const unsigned char* data, std::size_t len);
    int RecvMore(int timeout_ms); // >0 bytes appended; 0 closed; -1 timeout; -2 error
    void SetRecvTimeout(int ms);
    void CloseSocket();

    std::uintptr_t sock_;          // SOCKET, kept opaque here
    bool wsa_started_ = false;
    std::string host_;
    std::uint16_t port_ = 0;

    std::vector<unsigned char> rx_;
    ProtocolCraft::ConnectionState state_ = ProtocolCraft::ConnectionState::None;
    int compression_threshold_ = -1;
    bool disconnected_ = false;
    bool spawned_ = false;          // confirmed the spawn teleport -> in-world
    std::optional<std::string> disconnect_reason_;
    std::optional<std::string> socket_error_;

    std::unique_ptr<AesCfb8> enc_; // outgoing cipher (nullptr until encryption on)
    std::unique_ptr<AesCfb8> dec_; // incoming cipher
    bool encrypted_ = false;

    std::string online_token_;     // Minecraft access token (online mode)
    std::string online_uuid_;      // profile UUID
    std::optional<std::string> session_join_error_;
};

// Convenience: open a fresh connection and run a status-ping liveness check.
bool StatusPing(const std::string& host, std::uint16_t port, int timeout_ms);

// Target limit: only loopback/private hosts may be connected to, because fuzzing is for
// servers you run.
bool IsTargetAllowed(const std::string& host);

} // namespace probecraft
