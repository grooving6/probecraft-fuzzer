#pragma once
// Man-in-the-middle proxy: relays an offline client<->server session and mutates a
// chosen clientbound packet in flight to attack the CLIENT's parser (the spec's "both
// directions").

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace probecraft {

struct ProxyMutation {
    enum class Kind { None, Raw, Set, Drop };
    Kind kind = Kind::None;
    std::string on_name;                                       // clientbound packet to target
    std::vector<unsigned char> raw;                            // Raw: replacement body
    std::vector<std::pair<std::string, std::string>> fields;   // Set: field=value (JSON)
};

struct ProxyResult {
    bool client_connected = false;
    bool server_connected = false;
    std::string closed_by;       // client | server | timeout | error
    long long c2s_frames = 0;
    long long s2c_frames = 0;
    int target_hits = 0;
    int mutations_applied = 0;
    std::string reached_state;
    std::optional<std::string> error;
};

class Proxy {
public:
    Proxy(std::uint16_t listen_port, std::string server_host, std::uint16_t server_port);
    void SetMutation(ProxyMutation m) { mut_ = std::move(m); }
    ProxyResult Run(int accept_timeout_ms, int idle_timeout_ms);

private:
    std::uint16_t listen_port_;
    std::string server_host_;
    std::uint16_t server_port_;
    ProxyMutation mut_;
};

} // namespace probecraft
