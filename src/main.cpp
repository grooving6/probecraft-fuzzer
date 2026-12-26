// probecraft CLI.

#include <algorithm>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <mutex>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <limits>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <ctime>
#include <utility>
#include <vector>

#include <protocolCraft/BinaryReadWrite.hpp>

#include <protocolCraft/Packet.hpp>
#include <protocolCraft/Utilities/Json.hpp>

#include "auth.hpp"
#include "clientparse.hpp"
#include "connection.hpp"
#include "coverage.hpp"
#include "json_util.hpp"
#include "mutator.hpp"
#include "nbt.hpp"
#include "oracle.hpp"
#include "pool.hpp"
#include "proxy.hpp"
#include "registry.hpp"
#include "supervisor.hpp"

using namespace probecraft;
using ProtocolCraft::Json::Value;
using ProtocolCraft::Json::Object;
using ProtocolCraft::Json::Array;

namespace {

Value JInt(long long v) { return Value(v); }

// Defined later in this TU.
std::string HexEncode(const std::vector<unsigned char>& b);
std::optional<std::vector<unsigned char>> HexDecode(const std::string& in);

ProtocolCraft::ConnectionState StateFromString(const std::string& s)
{
    using CS = ProtocolCraft::ConnectionState;
    if (s == "handshake") { return CS::Handshake; }
    if (s == "status") { return CS::Status; }
    if (s == "login") { return CS::Login; }
#if PROTOCOL_VERSION > 763
    if (s == "configuration") { return CS::Configuration; }
#endif
    return CS::Play;
}

// A replayable description of exactly what to put on the wire.
Object ReplaySpecOf(const Deliverable& d, int packet_id, const std::string& state_name)
{
    using ProtocolCraft::WriteData;
    using ProtocolCraft::VarInt;
    Object a;
    a["state"] = Value(state_name);
    if (d.packet) {
        std::vector<unsigned char> payload;
        d.packet->Write(payload); // id ++ body
        std::vector<unsigned char> idb;
        WriteData<VarInt>(packet_id, idb);
        const std::size_t off = std::min(idb.size(), payload.size());
        const std::vector<unsigned char> body(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.end());
        a["id"] = JInt(packet_id);
        a["bytes"] = Value(HexEncode(body));
        a["raw_frame"] = Value(false);
        a["no_compress"] = Value(false);
        a["length_override"] = Value(nullptr);
        a["incomplete_frame"] = Value(false);
    } else {
        a["id"] = d.raw_id ? JInt(*d.raw_id) : Value(nullptr);
        a["bytes"] = Value(HexEncode(d.raw_body));
        a["raw_frame"] = Value(d.raw_frame);
        a["no_compress"] = Value(d.no_compress);
        a["length_override"] = d.length_override ? JInt(*d.length_override) : Value(nullptr);
        a["incomplete_frame"] = Value(d.incomplete_frame);
    }
    return a;
}

// Sanitize a crash signature into a filename stem.
std::string SigToFilename(const std::string& sig)
{
    std::string out;
    for (char c : sig) {
        out.push_back((std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-') ? c : '_');
    }
    if (out.size() > 80) { out.resize(80); }
    if (out.empty()) { out = "finding"; }
    return out;
}

// Write a repro bundle to out_dir/<sig>.json.
void WriteBundle(const std::string& out_dir, const std::string& sig, const Value& bundle)
{
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);
    const std::string path = out_dir + "/" + SigToFilename(sig) + ".json";
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (f) { f << bundle.Dump(2); }
}

Value EntryBrief(const PacketInfo& e)
{
    Object o;
    o["name"] = Value(e.class_name);
    o["human_name"] = Value(e.human_name);
    o["direction"] = Value(ToString(e.direction));
    o["state"] = Value(ToString(e.state));
    o["id"] = JInt(e.id);
    return Value(o);
}

int Usage()
{
    std::cerr <<
        "usage:\n"
        "  probecraft version\n"
        "  probecraft run <spec.json> | run - | run --stdio   (declarative spec: server/login/actions/observe -> result)\n"
        "  probecraft describe --list [--direction serverbound|clientbound]\n"
        "  probecraft describe <PacketName> [--direction serverbound|clientbound]\n"
        "  probecraft login [--server host:port] [--username name] [--until play|configuration] [--timeout-ms N] [--auth-cache <file> | --access-token <t> --uuid <id>]\n"
        "  probecraft send <PacketName> [--field name=value]... [--server host:port] [--username name] [--observe-ms N]\n"
        "  probecraft send-raw [<PacketName>|--id N] --bytes <hex> [--raw-frame] [--no-compress] [--length-override N] [--server host:port] [--observe-ms N]\n"
        "  probecraft probe --server-dir <dir> --java <path> (--send <Name> [--field k=v]... | --raw [<Name>|--id N] --bytes <hex> [--raw-frame] [--no-compress] [--length-override N]) [--in-world] [--port N] [--xmx 2G]\n"
        "  probecraft mutate <PacketName> --server-dir <dir> --java <path> [--pool N] [--max N] [--out-dir <dir>] [--rss-ceiling-mb N]\n"
        "  probecraft fuzz <PacketName> --server-dir <dir> --java <path> --jacoco <jacocoagent.jar> [--iterations N] [--cov-includes net.minecraft.*] [--cov-port N] [--out-dir <dir>]\n"
        "  probecraft campaign --server-dir <dir> --java <path> --state-dir <dir> [--jacoco <jar>] [--packets a,b,..] [--duration-sec N] [--max-iterations N] [--havoc-per-visit N] [--pool N] [--cov-sample-every N] [--in-world] [--diff-dir <dir> [--diff-port N]] [--no-minimize] [--out-dir <dir>]   (autonomous continuous fuzz: NDJSON findings, persistent corpus+coverage+crash DB; --diff-dir adds a differential second server; --in-world confirms spawn so gameplay handlers run)\n"
        "  probecraft clientfuzz [--packets a,b,..] [--state-dir <dir>] [--duration-sec N] [--max-iterations N] [--havoc-per-visit N] [--out-dir <dir>]   (in-process fuzz of the clientbound/NBT decoder; no server; catches native memory-safety faults)\n"
        "  probecraft report --state-dir <dir> [--findings-dir <dir>] [--server-dir <dir>] [--java <path>] [--top N] [--json]   (ranked, deduplicated triage of a state-dir's crash DB, with repro commands)\n"
        "  probecraft replay <bundle.json> --server-dir <dir> --java <path>\n"
        "  probecraft proxy --listen N --server host:port [--on <ClientboundName> (--raw <hex> | --drop | --set k=v...)]\n"
        "  probecraft nbt-bomb <deep-nest|huge-bytes|huge-intarray|huge-list|huge-string> [--depth N] [--len N]\n"
        "  probecraft diff <PacketName> --dir-a <dir> --dir-b <dir> --java <path> [--port-a N] [--port-b N] [--max N]\n"
        "  probecraft minimize --server-dir <dir> --java <path> (--raw [<Name>|--id N] --bytes <hex> [...] | --send <Name> --field k=v...) [--target-verdict V]\n";
    return 1;
}

// Split "host:port" (default port 25565 if absent).
bool ParseServer(const std::string& s, std::string& host, std::uint16_t& port)
{
    const std::size_t colon = s.rfind(':');
    if (colon == std::string::npos) { host = s; port = 25565; return true; }
    host = s.substr(0, colon);
    try {
        const int p = std::stoi(s.substr(colon + 1));
        if (p < 1 || p > 65535) { return false; }
        port = static_cast<std::uint16_t>(p);
    } catch (const std::exception&) { return false; }
    return true;
}

// Pulls an optional "--direction <v>" (or "--direction=<v>") out of args.
bool ExtractDirection(std::vector<std::string>& args, std::optional<Direction>& dir)
{
    for (std::size_t i = 0; i < args.size(); ++i) {
        std::string_view a = args[i];
        std::string val;
        if (a == "--direction" && i + 1 < args.size()) {
            val = args[i + 1];
            args.erase(args.begin() + i, args.begin() + i + 2);
        } else if (a.rfind("--direction=", 0) == 0) {
            val = std::string(a.substr(std::string_view("--direction=").size()));
            args.erase(args.begin() + i);
        } else {
            continue;
        }
        const auto parsed = ParseDirection(val);
        if (!parsed) { std::cerr << "error: bad --direction '" << val << "'\n"; return false; }
        dir = parsed;
        return true;
    }
    return true; // absent is fine
}

int CmdVersion()
{
    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

int CmdDescribeList(std::optional<Direction> dir)
{
    const Registry& reg = Registry::Instance();
    Array packets;
    std::size_t count = 0;
    for (const PacketInfo& e : reg.All()) {
        if (dir && *dir != e.direction) { continue; }
        packets.push_back(EntryBrief(e));
        ++count;
    }
    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["count"] = JInt(static_cast<long long>(count));
    out["packets"] = Value(packets);
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

int CmdDescribeOne(const std::string& name, std::optional<Direction> dir)
{
    const Registry& reg = Registry::Instance();
    const std::vector<const PacketInfo*> hits = reg.Find(name, dir);

    if (hits.empty()) {
        Object err;
        err["error"] = Value(std::string("unknown packet: ") + name);
        err["hint"] = Value(std::string("run 'describe --list' to enumerate packets for this version"));
        std::cerr << Value(err).Dump(2) << "\n";
        return 1;
    }

    // One class can be registered under several (state,id) placements.
    Array placements;
    for (const PacketInfo* e : hits) {
        Object p;
        p["direction"] = Value(ToString(e->direction));
        p["state"] = Value(ToString(e->state));
        p["id"] = JInt(e->id);
        placements.push_back(Value(p));
    }

    std::shared_ptr<ProtocolCraft::Packet> pkt = reg.Create(*hits.front());

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["name"] = Value(hits.front()->class_name);
    out["human_name"] = Value(hits.front()->human_name);
    out["placements"] = Value(placements);
    if (pkt) {
        // Default field tree, with detailed-parsing offset wrappers collapsed.
        out["fields"] = SimplifyFieldTree(pkt->Serialize());
    } else {
        out["fields"] = Value(nullptr);
        out["warning"] = Value(std::string("factory returned null for this (state,id)"));
    }
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

int CmdLogin(std::vector<std::string> args)
{
    std::string server = "127.0.0.1:25565";
    std::string username = "probe";
    std::string until = "play";
    int timeout_ms = 5000;
    std::string access_token, uuid, auth_cache;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool has_val = (i + 1 < args.size());
        if (a == "--server" && has_val) { server = args[++i]; }
        else if (a == "--username" && has_val) { username = args[++i]; }
        else if (a == "--until" && has_val) { until = args[++i]; }
        else if (a == "--timeout-ms" && has_val) {
            try { timeout_ms = std::stoi(args[++i]); }
            catch (const std::exception&) { std::cerr << "error: bad --timeout-ms\n"; return Usage(); }
        }
        else if (a == "--access-token" && has_val) { access_token = args[++i]; }
        else if (a == "--uuid" && has_val) { uuid = args[++i]; }
        else if (a == "--auth-cache" && has_val) { auth_cache = args[++i]; }
        else if (a == "--online") { /* accepted for clarity; online is auto-detected from the server */ }
        else { std::cerr << "error: unknown login argument '" << a << "'\n"; return Usage(); }
    }

    // Online-mode credentials: explicit token/uuid, or a cache written by `auth`.
    McCredentials cred;
    if (!access_token.empty() && !uuid.empty()) { cred.access_token = access_token; cred.uuid = uuid; }
    else if (!auth_cache.empty()) {
        if (!LoadCredsCache(auth_cache, cred)) { std::cerr << "error: could not load --auth-cache " << auth_cache << "\n"; return 1; }
        if (username == "probe") { username = cred.name.empty() ? username : cred.name; }
    }

    ProtocolCraft::ConnectionState target = ProtocolCraft::ConnectionState::Play;
    if (until == "configuration" || until == "config") {
#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
        target = ProtocolCraft::ConnectionState::Configuration;
#else
        std::cerr << "error: this protocol has no configuration state\n"; return 1;
#endif
    } else if (until != "play") {
        std::cerr << "error: --until must be play or configuration\n"; return Usage();
    }

    std::string host; std::uint16_t port = 0;
    if (!ParseServer(server, host, port)) { std::cerr << "error: bad --server '" << server << "'\n"; return 1; }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["server"] = Value(host + ":" + std::to_string(port));
    out["username"] = Value(username);
    out["target_state"] = Value(ToString(target));

    Connection conn;
    std::string err;
    if (!conn.Connect(host, port, err)) {
        out["success"] = Value(false);
        out["error"] = Value(err);
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    if (!cred.access_token.empty()) { conn.SetOnlineCredentials(cred.access_token, cred.uuid); }

    const LoginResult r = conn.LoginOffline(username, target, timeout_ms);

    out["success"] = Value(r.success);
    out["reached_state"] = Value(ToString(r.reached));
    out["compression_threshold"] = JInt(r.compression_threshold);
    out["encrypted"] = Value(r.encrypted);
    out["authenticated"] = Value(!cred.access_token.empty());
    out["session_join_error"] = r.session_join_error ? Value(*r.session_join_error) : Value(nullptr);
    out["closed"] = Value(r.closed);
    out["timed_out"] = Value(r.timed_out);
    out["disconnect_reason"] = r.disconnect_reason ? Value(*r.disconnect_reason) : Value(nullptr);
    out["error"] = r.error ? Value(*r.error) : Value(nullptr);
    out["received_count"] = JInt(static_cast<long long>(r.received.size()));

    // Cap the per-packet list; configuration streams many registry packets.
    constexpr std::size_t kCap = 60;
    Array recv;
    for (std::size_t i = 0; i < r.received.size() && i < kCap; ++i) {
        const ReceivedPacket& p = r.received[i];
        Object o;
        o["state"] = Value(p.state);
        o["id"] = JInt(p.id);
        o["name"] = Value(p.name);
        o["parse_error"] = Value(p.parse_error);
        recv.push_back(Value(o));
    }
    out["received"] = Value(recv);
    out["received_truncated"] = Value(r.received.size() > kCap);

    std::cout << Value(out).Dump(2) << "\n";

    if (r.success) { return 0; }
    if (r.error) { return 1; }
    return 2; // did not reach target state (kick/timeout/close)
}

// Parse a --field value as JSON; if it isn't valid JSON, treat it as a string literal
// (so `--field message=hi` works as well as `--field message='"hi"'`).
Value ParseFieldValue(const std::string& raw)
{
    Value parsed = ProtocolCraft::Json::Parse(raw, /*no_except=*/true);
    if (parsed.is_null() && raw != "null") { return Value(raw); }
    return parsed;
}

std::optional<std::vector<unsigned char>> HexDecode(const std::string& in)
{
    std::string h;
    h.reserve(in.size());
    for (char c : in) {
        if (c == ' ' || c == '-' || c == ':' || c == '_') { continue; }
        h.push_back(c);
    }
    if (h.size() % 2 != 0) { return std::nullopt; }
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') { return c - '0'; }
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
        return -1;
    };
    std::vector<unsigned char> out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i < h.size(); i += 2) {
        const int hi = nib(h[i]);
        const int lo = nib(h[i + 1]);
        if (hi < 0 || lo < 0) { return std::nullopt; }
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return out;
}

std::string HexEncode(const std::vector<unsigned char>& b)
{
    static const char* k = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (unsigned char c : b) { s.push_back(k[c >> 4]); s.push_back(k[c & 0xF]); }
    return s;
}

Array ReceivedToJson(const std::vector<ReceivedPacket>& received, std::size_t cap = 40)
{
    Array recv;
    for (std::size_t i = 0; i < received.size() && i < cap; ++i) {
        const ReceivedPacket& p = received[i];
        Object o;
        o["state"] = Value(p.state);
        o["id"] = JInt(p.id);
        o["name"] = Value(p.name);
        o["parse_error"] = Value(p.parse_error);
        recv.push_back(Value(o));
    }
    return recv;
}

int CmdProxy(std::vector<std::string> args)
{
    int listen_port = 25570, accept_ms = 30000, idle_ms = 10000;
    std::string server = "127.0.0.1:25565";
    ProxyMutation mut;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--listen" && hv) { try { listen_port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--server" && hv) { server = args[++i]; }
        else if (a == "--on" && hv) { mut.on_name = args[++i]; }
        else if (a == "--raw" && hv) {
            const auto d = HexDecode(args[++i]);
            if (!d) { std::cerr << "error: --raw must be hex\n"; return 1; }
            mut.raw = *d; mut.kind = ProxyMutation::Kind::Raw;
        }
        else if (a == "--drop") { mut.kind = ProxyMutation::Kind::Drop; }
        else if (a == "--set" && hv) {
            const std::string kv = args[++i];
            const std::size_t eq = kv.find('=');
            if (eq == std::string::npos) { std::cerr << "error: --set needs name=value\n"; return Usage(); }
            mut.fields.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
            mut.kind = ProxyMutation::Kind::Set;
        }
        else if (a == "--accept-ms" && hv) { try { accept_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--idle-ms" && hv) { try { idle_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown proxy argument '" << a << "'\n"; return Usage(); }
    }
    if (!mut.on_name.empty() && mut.kind == ProxyMutation::Kind::None) {
        std::cerr << "error: --on needs one of --raw <hex>, --drop, or --set k=v\n"; return Usage();
    }

    std::string host; std::uint16_t sport = 0;
    if (!ParseServer(server, host, sport)) { std::cerr << "error: bad --server\n"; return 1; }

    Proxy proxy(static_cast<std::uint16_t>(listen_port), host, sport);
    proxy.SetMutation(mut);
    const ProxyResult r = proxy.Run(accept_ms, idle_ms);

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["listen_port"] = JInt(listen_port);
    out["server"] = Value(host + ":" + std::to_string(sport));
    if (!mut.on_name.empty()) {
        Object m;
        m["on"] = Value(mut.on_name);
        m["kind"] = Value(mut.kind == ProxyMutation::Kind::Raw ? "raw" : mut.kind == ProxyMutation::Kind::Drop ? "drop" : mut.kind == ProxyMutation::Kind::Set ? "set" : "none");
        out["mutation"] = Value(m);
    }
    out["client_connected"] = Value(r.client_connected);
    out["server_connected"] = Value(r.server_connected);
    out["closed_by"] = Value(r.closed_by);
    out["reached_state"] = Value(r.reached_state);
    out["c2s_frames"] = JInt(r.c2s_frames);
    out["s2c_frames"] = JInt(r.s2c_frames);
    out["target_hits"] = JInt(r.target_hits);
    out["mutations_applied"] = JInt(r.mutations_applied);
    out["error"] = r.error ? Value(*r.error) : Value(nullptr);
    std::cout << Value(out).Dump(2) << "\n";
    return r.error ? 1 : 0;
}

int CmdNbtBomb(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: nbt-bomb needs a kind (deep-nest|huge-bytes|huge-intarray|huge-list|huge-string)\n";
        return Usage();
    }
    const std::string kind = args.front();
    args.erase(args.begin());
    int depth = 1024;
    long long len = 2147483647;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--depth" && hv) { try { depth = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--len" && hv) { try { len = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown nbt-bomb argument '" << a << "'\n"; return Usage(); }
    }

    std::vector<unsigned char> b;
    if (kind == "deep-nest") { b = NbtDeepNesting(depth); }
    else if (kind == "huge-bytes") { b = NbtHugeByteArray(static_cast<std::int32_t>(len)); }
    else if (kind == "huge-intarray") { b = NbtHugeIntArray(static_cast<std::int32_t>(len)); }
    else if (kind == "huge-list") { b = NbtHugeList(static_cast<std::int32_t>(len)); }
    else if (kind == "huge-string") { b = NbtHugeString(static_cast<int>(len)); }
    else { std::cerr << "error: unknown nbt-bomb kind '" << kind << "'\n"; return Usage(); }

    Object out;
    out["kind"] = Value(kind);
    out["bytes_hex"] = Value(HexEncode(b));
    out["bytes_len"] = JInt(static_cast<long long>(b.size()));
    out["usage"] = Value("feed bytes_hex to send-raw/run/proxy --raw against an NBT-bearing packet");
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

int CmdCovSample(std::vector<std::string> args)
{
    std::string host = "127.0.0.1";
    int cov_port = 6300, samples = 2;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--host" && hv) { host = args[++i]; }
        else if (a == "--cov-port" && hv) { try { cov_port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--samples" && hv) { try { samples = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown cov-sample argument '" << a << "'\n"; return Usage(); }
    }
    CoverageClient cov(host, static_cast<std::uint16_t>(cov_port));
    std::string err;
    if (!cov.Connect(err)) { std::cerr << "error: " << err << "\n"; return 1; }
    Object out;
    Array arr;
    for (int i = 0; i < samples; ++i) {
        const long long n = cov.Sample(err);
        if (n < 0) { out["error"] = Value(err); break; }
        Object o; o["sample"] = JInt(i); o["new_edges"] = JInt(n); o["total_edges"] = JInt(static_cast<long long>(cov.TotalEdges()));
        arr.push_back(Value(o));
    }
    out["samples"] = Value(arr);
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

struct DeliverOutcome {
    OracleResult oracle;
    bool login_success = false;
    std::optional<std::string> disconnect_reason;
    bool alive_after = true;
};

// One round of AFL-style havoc on a byte buffer.
std::vector<unsigned char> Havoc(std::mt19937& rng, std::vector<unsigned char> b)
{
    const int rounds = 1 + static_cast<int>(rng() % 4);
    for (int r = 0; r < rounds; ++r) {
        const int op = static_cast<int>(rng() % 6);
        switch (op) {
        case 0: if (!b.empty()) { b[rng() % b.size()] ^= static_cast<unsigned char>(1u << (rng() % 8)); } break;
        case 1: if (!b.empty()) {
                static const unsigned char interesting[] = {0x00, 0x01, 0x7f, 0x80, 0xff, 0xfe};
                b[rng() % b.size()] = interesting[rng() % 6];
            } break;
        case 2: b.insert(b.begin() + (rng() % (b.size() + 1)), static_cast<unsigned char>(rng() & 0xFF)); break;
        case 3: if (!b.empty()) { b.erase(b.begin() + (rng() % b.size())); } break;
        case 4: if (b.size() > 1) { b.resize(1 + rng() % b.size()); } break;
        case 5: if (!b.empty()) {
                const std::size_t n = 1 + rng() % b.size();
                const std::size_t src = rng() % b.size();
                for (std::size_t i = 0; i < n && src + i < b.size(); ++i) { b.push_back(b[src + i]); }
            } break;
        }
        if (b.size() > 4096) { b.resize(4096); }
    }
    return b;
}

// Deliver one input on a connection already logged in to Play, then classify.
DeliverOutcome ClassifyDelivery(Supervisor& sup, int port, Connection& conn,
                                const Deliverable& d, int observe_ms, int liveness_ms, bool do_liveness,
                                long long rss_ceiling = -1)
{
    const long long log_mark = sup.LogSize();

    if (d.packet) { conn.SendPacket(*d.packet); }
    else { conn.SendRaw(d.raw_id, d.raw_body, d.raw_frame, d.no_compress, d.length_override); }
    const ObserveResult obs = conn.Observe(observe_ms);

    const std::string new_log = sup.LogSince(log_mark);
    const bool alive = sup.IsAlive();

    OracleInput oi;
    oi.login_success = true;
    oi.disconnected = obs.disconnected;
    oi.closed = obs.closed;
    oi.disconnect_reason = obs.disconnect_reason;
    oi.new_server_log = new_log;
    oi.process_alive = alive;
    oi.rss_bytes = alive ? sup.RssBytes() : -1;
    oi.rss_ceiling_bytes = rss_ceiling;
    oi.incomplete_frame_input = d.incomplete_frame;
    // Over-declared frames need a liveness check to classify deterministically.
    if (alive && (do_liveness || d.incomplete_frame)) {
        oi.liveness_checked = true;
        oi.liveness_ok = StatusPing("127.0.0.1", static_cast<std::uint16_t>(port), liveness_ms);
    }

    DeliverOutcome oc;
    oc.oracle = Classify(oi);
    oc.login_success = true;
    oc.disconnect_reason = oi.disconnect_reason;
    oc.alive_after = alive;
    return oc;
}

// Fresh-connection path: connect + drive to the input's state, then deliver.
DeliverOutcome RunDeliverable(Supervisor& sup, int port, const std::string& user,
                              const Deliverable& d, ProtocolCraft::ConnectionState target,
                              int observe_ms, int login_timeout_ms,
                              int liveness_ms, bool do_liveness, long long rss_ceiling = -1,
                              bool in_world = false)
{
    Connection conn;
    std::string err;
    LoginResult lr;
    if (conn.Connect("127.0.0.1", static_cast<std::uint16_t>(port), err)) {
        lr = conn.DriveTo(target, user, login_timeout_ms);
    }
    if (!lr.success) {
        OracleInput oi;
        oi.login_success = false;
        oi.disconnect_reason = lr.disconnect_reason;
        oi.process_alive = sup.IsAlive();
        DeliverOutcome oc;
        oc.oracle = Classify(oi);
        oc.disconnect_reason = lr.disconnect_reason;
        oc.alive_after = oi.process_alive;
        return oc;
    }
    // Reach the in-world state so gameplay handlers run (confirm spawn teleport).
    if (in_world && target == ProtocolCraft::ConnectionState::Play) { conn.SettleIntoWorld(login_timeout_ms); }
    return ClassifyDelivery(sup, port, conn, d, observe_ms, liveness_ms, do_liveness, rss_ceiling);
}

// replay: re-run a saved repro bundle against a fresh server and confirm it still trips
// the recorded verdict/signature.
int CmdReplay(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: replay needs a bundle path\n";
        return Usage();
    }
    const std::string bundle_path = args.front();
    args.erase(args.begin());

    std::string server_dir, java_exe = "java", xmx = "2G";
    int port = 25565, ready_ms = 30000, login_timeout_ms = 8000, observe_ms = 800, liveness_ms = 1500, rss_ceiling_mb = 0;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--liveness-ms" && hv) { try { liveness_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--rss-ceiling-mb" && hv) { try { rss_ceiling_mb = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown replay argument '" << a << "'\n"; return Usage(); }
    }
    if (server_dir.empty()) { std::cerr << "error: replay needs --server-dir\n"; return Usage(); }

    std::ifstream in(bundle_path, std::ios::binary);
    if (!in) { std::cerr << "error: cannot open bundle " << bundle_path << "\n"; return 1; }
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string contents = ss.str();

    Value j = ProtocolCraft::Json::Parse(contents, true);
    if (j.is_null() || !j.is_object() || !j.contains("action")) {
        std::cerr << "error: not a probecraft repro bundle\n";
        return 1;
    }
    Value& action = j["action"];
    if (!action.contains("bytes")) { std::cerr << "error: bundle action missing bytes\n"; return 1; }

    Deliverable d;
    d.kind = "replay";
    d.is_raw = true;
    if (action.contains("id") && !action["id"].is_null()) { d.raw_id = action["id"].get_number<int>(); }
    const auto bytes = HexDecode(action["bytes"].get<std::string>());
    if (!bytes) { std::cerr << "error: bad bytes in bundle\n"; return 1; }
    d.raw_body = *bytes;
    if (action.contains("raw_frame")) { d.raw_frame = action["raw_frame"].get<bool>(); }
    if (action.contains("no_compress")) { d.no_compress = action["no_compress"].get<bool>(); }
    if (action.contains("length_override") && !action["length_override"].is_null()) {
        d.length_override = action["length_override"].get_number<int>();
    }
    if (action.contains("incomplete_frame")) { d.incomplete_frame = action["incomplete_frame"].get<bool>(); }

    const std::string state_name = action.contains("state") ? action["state"].get<std::string>() : std::string("play");
    const ProtocolCraft::ConnectionState target = StateFromString(state_name);
    const long long rss_ceiling = rss_ceiling_mb > 0 ? static_cast<long long>(rss_ceiling_mb) * 1024 * 1024 : -1;

    const std::string recorded_verdict = j.contains("verdict") ? j["verdict"].get<std::string>() : std::string();
    const std::string recorded_sig = j.contains("signature") ? j["signature"].get<std::string>() : std::string();

    Supervisor sup;
    std::string err;
    Object out;
    out["bundle"] = Value(bundle_path);
    out["recorded_verdict"] = Value(recorded_verdict);
    out["recorded_signature"] = Value(recorded_sig);
    if (!sup.Start(server_dir, java_exe, xmx, err) || !sup.WaitForReady(ready_ms)) {
        out["error"] = Value(err.empty() ? std::string("server not ready") : err);
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }
    const DeliverOutcome oc = RunDeliverable(sup, port, "rp0", d, target, observe_ms, login_timeout_ms,
                                             liveness_ms, true, rss_ceiling);
    sup.Stop();

    const bool reproduced = !recorded_sig.empty() ? (oc.oracle.signature == recorded_sig)
                                                   : (VerdictName(oc.oracle.verdict) == recorded_verdict);
    out["replay_verdict"] = Value(VerdictName(oc.oracle.verdict));
    out["replay_signature"] = Value(oc.oracle.signature);
    out["replay_interest"] = Value(VerdictInterest(oc.oracle.verdict));
    out["disconnect_reason"] = oc.disconnect_reason ? Value(*oc.disconnect_reason) : Value(nullptr);
    out["reproduced"] = Value(reproduced);
    std::cout << Value(out).Dump(2) << "\n";
    return reproduced ? 0 : 3;
}

// fuzz: coverage-guided campaign.
int CmdFuzz(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: fuzz needs a packet name\n";
        return Usage();
    }
    const std::string name = args.front();
    args.erase(args.begin());

    std::string server_dir, java_exe = "java", xmx = "2G", jacoco, cov_includes = "net.minecraft.*";
    int port = 25565, cov_port = 6300, ready_ms = 30000, login_timeout_ms = 8000;
    int observe_ms = 300, iterations = 300, max_seeds = -1, rss_ceiling_mb = 0;
    unsigned rng_seed = std::random_device{}();
    std::string out_dir;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--jacoco" && hv) { jacoco = args[++i]; }
        else if (a == "--cov-includes" && hv) { cov_includes = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--cov-port" && hv) { try { cov_port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--iterations" && hv) { try { iterations = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--max-seeds" && hv) { try { max_seeds = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--rss-ceiling-mb" && hv) { try { rss_ceiling_mb = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--out-dir" && hv) { out_dir = args[++i]; }
        else if (a == "--seed" && hv) { try { rng_seed = static_cast<unsigned>(std::stoul(args[++i])); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown fuzz argument '" << a << "'\n"; return Usage(); }
    }
    const long long rss_ceiling = rss_ceiling_mb > 0 ? static_cast<long long>(rss_ceiling_mb) * 1024 * 1024 : -1;
    if (server_dir.empty()) { std::cerr << "error: fuzz needs --server-dir\n"; return Usage(); }
    if (jacoco.empty()) { std::cerr << "error: fuzz needs --jacoco <path to jacocoagent.jar>\n"; return Usage(); }

    const Registry& reg = Registry::Instance();
    const auto hits = reg.Find(name, Direction::Serverbound);
    if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << name << "\n"; return 1; }
    const PacketInfo& info = *hits.front();
    const ProtocolCraft::ConnectionState target = info.state;

    std::vector<Deliverable> muts = GenerateMutations(info);
    if (max_seeds >= 0 && static_cast<int>(muts.size()) > max_seeds) {
        muts.resize(static_cast<std::size_t>(max_seeds));
    }

    const std::string agent = "-javaagent:" + jacoco + "=output=tcpserver,address=127.0.0.1,port=" +
                              std::to_string(cov_port) + ",includes=" + cov_includes;

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["packet"] = Value(info.class_name);
    out["target_state"] = Value(ToString(target));
    out["cov_includes"] = Value(cov_includes);
    out["iterations"] = JInt(iterations);
    out["rng_seed"] = JInt(static_cast<long long>(rng_seed));

    Supervisor sup;
    std::string err;
    if (!sup.Start(server_dir, java_exe, xmx, err, agent) || !sup.WaitForReady(ready_ms)) {
        out["error"] = Value(err.empty() ? std::string("server not ready under agent") : err);
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    CoverageClient cov("127.0.0.1", static_cast<std::uint16_t>(cov_port));
    bool covok = false;
    for (int i = 0; i < 20 && !covok; ++i) {
        std::string e;
        if (cov.Connect(e)) { covok = true; break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    if (!covok) {
        out["error"] = Value("could not connect to JaCoCo tcpserver on port " + std::to_string(cov_port));
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }
    { std::string e; cov.Sample(e); } // absorb boot coverage

    std::mt19937 rng(rng_seed);
    std::map<std::string, int> by_verdict;
    std::map<std::string, int> crash_sigs;
    Array findings;
    std::vector<std::vector<unsigned char>> corpus;
    long long cov_gains = 0;
    int restarts = 0, probe_n = 0;
    bool any_jackpot = false, any_very = false, any_interesting = false;

    // Seed havoc corpus with the campaign's structural bodies.
    for (const Deliverable& d : muts) {
        if (d.is_raw && !d.raw_frame && !d.raw_body.empty()) { corpus.push_back(d.raw_body); }
    }

    auto ensure = [&]() -> bool {
        if (sup.IsAlive()) { return true; }
        sup.Stop();
        if (!sup.Start(server_dir, java_exe, xmx, err, agent) || !sup.WaitForReady(ready_ms)) { return false; }
        ++restarts;
        cov.Close();
        cov.ResetTracking();
        for (int i = 0; i < 20; ++i) { std::string e; if (cov.Connect(e)) { break; } std::this_thread::sleep_for(std::chrono::milliseconds(250)); }
        std::string e; cov.Sample(e); // re-prime after restart (coverage reset in the new JVM)
        return true;
    };

    auto record = [&](const std::string& kind, const std::string& desc, const DeliverOutcome& oc,
                      long long new_edges, const Deliverable& d) {
        by_verdict[VerdictName(oc.oracle.verdict)]++;
        const std::string interest = VerdictInterest(oc.oracle.verdict);
        if (interest == "jackpot") { any_jackpot = true; }
        else if (interest == "very_interesting") { any_very = true; }
        else if (interest == "interesting") { any_interesting = true; }
        if (interest != "boring") {
            const bool first_of_sig = (crash_sigs[oc.oracle.signature]++ == 0);
            if (first_of_sig && findings.size() < 60) {
                Object f;
                f["kind"] = Value(kind);
                f["description"] = Value(desc);
                f["verdict"] = Value(VerdictName(oc.oracle.verdict));
                f["interest"] = Value(interest);
                f["signature"] = Value(oc.oracle.signature);
                f["exception_type"] = oc.oracle.exception_type ? Value(*oc.oracle.exception_type) : Value(nullptr);
                f["new_edges"] = JInt(new_edges);
                f["disconnect_reason"] = oc.disconnect_reason ? Value(*oc.disconnect_reason) : Value(nullptr);
                findings.push_back(Value(f));

                if (!out_dir.empty()) {
                    Object b = f;
                    b["probecraft_repro"] = JInt(1);
                    b["protocol_version"] = JInt(PROTOCOL_VERSION);
                    b["packet"] = Value(info.class_name);
                    b["action"] = ReplaySpecOf(d, d.raw_id.value_or(info.id), ToString(target));
                    WriteBundle(out_dir, oc.oracle.signature, Value(b));
                }
            }
        }
    };

    auto run_one = [&](const Deliverable& d) -> std::pair<DeliverOutcome, long long> {
        const DeliverOutcome oc = RunDeliverable(sup, port, "fz" + std::to_string(probe_n++), d, target,
                                                 observe_ms, login_timeout_ms, 1500, false, rss_ceiling);
        long long ne = 0;
        if (oc.alive_after) { std::string e; const long long s = cov.Sample(e); ne = (s < 0) ? 0 : s; }
        return {oc, ne};
    };

    // Phase 1: campaign seeds, with coverage attribution.
    for (std::size_t i = 0; i < muts.size(); ++i) {
        if (!ensure()) { out["error"] = Value("server restart failed in seed phase"); break; }
        auto [oc, ne] = run_one(muts[i]);
        if (ne > 0) { ++cov_gains; }
        record(muts[i].kind, muts[i].description, oc, ne, muts[i]);
    }

    // Phase 2: coverage-guided havoc.
    for (int it = 0; it < iterations && !corpus.empty(); ++it) {
        if (!ensure()) { out["error"] = Value("server restart failed in havoc phase"); break; }
        std::vector<unsigned char> mut = Havoc(rng, corpus[rng() % corpus.size()]);
        Deliverable d;
        d.kind = "havoc";
        d.is_raw = true;
        d.raw_id = info.id;
        d.no_compress = true;
        d.raw_body = mut;
        auto [oc, ne] = run_one(d);
        if (ne > 0) { ++cov_gains; corpus.push_back(mut); }
        record("havoc", "havoc#" + std::to_string(it) + " (" + std::to_string(mut.size()) + "B, +" + std::to_string(ne) + " edges)", oc, ne, d);
    }

    cov.Close();
    sup.Stop();

    out["total_edges"] = JInt(static_cast<long long>(cov.TotalEdges()));
    out["coverage_increasing_inputs"] = JInt(cov_gains);
    out["corpus_size"] = JInt(static_cast<long long>(corpus.size()));
    out["restarts"] = JInt(restarts);
    Object counts;
    for (const auto& [k, n] : by_verdict) { counts[k] = JInt(n); }
    out["by_verdict"] = Value(counts);
    Object sigs;
    for (const auto& [k, n] : crash_sigs) { sigs[k] = JInt(n); }
    out["unique_crashes"] = Value(sigs);
    out["findings"] = Value(findings);
    std::cout << Value(out).Dump(2) << "\n";

    if (any_jackpot) { return 20; }
    if (any_very) { return 11; }
    if (any_interesting) { return 10; }
    return 0;
}

// mutate: generate a boundary/structural campaign for a packet and run it against one
// long-lived server, classifying each input.
int CmdMutate(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: mutate needs a packet name\n";
        return Usage();
    }
    const std::string name = args.front();
    args.erase(args.begin());

    std::string server_dir, java_exe = "java", xmx = "2G";
    int port = 25565, ready_ms = 30000, login_timeout_ms = 8000, observe_ms = 400, liveness_ms = 1500;
    int max_inputs = -1, pool_size = 0, rss_ceiling_mb = 0;
    bool do_liveness = true;
    std::string out_dir;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--liveness-ms" && hv) { try { liveness_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--max" && hv) { try { max_inputs = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--pool" && hv) { try { pool_size = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--rss-ceiling-mb" && hv) { try { rss_ceiling_mb = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--out-dir" && hv) { out_dir = args[++i]; }
        else if (a == "--no-liveness") { do_liveness = false; }
        else { std::cerr << "error: unknown mutate argument '" << a << "'\n"; return Usage(); }
    }
    const long long rss_ceiling = rss_ceiling_mb > 0 ? static_cast<long long>(rss_ceiling_mb) * 1024 * 1024 : -1;
    if (server_dir.empty()) { std::cerr << "error: mutate needs --server-dir\n"; return Usage(); }

    const Registry& reg = Registry::Instance();
    const auto hits = reg.Find(name, Direction::Serverbound);
    if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << name << "\n"; return 1; }
    const PacketInfo& info = *hits.front();
    const ProtocolCraft::ConnectionState target = info.state;

    std::vector<Deliverable> muts = GenerateMutations(info);
    if (max_inputs >= 0 && static_cast<int>(muts.size()) > max_inputs) {
        muts.resize(static_cast<std::size_t>(max_inputs));
    }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["packet"] = Value(info.class_name);
    out["campaign_size"] = JInt(static_cast<long long>(muts.size()));

    Supervisor sup;
    std::string err;
    if (!sup.Start(server_dir, java_exe, xmx, err) || !sup.WaitForReady(ready_ms)) {
        out["error"] = Value(err.empty() ? std::string("server did not become ready") : err);
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    out["pool_size"] = JInt(pool_size);

    std::unique_ptr<ConnectionPool> pool;
    if (pool_size > 0) {
        pool = std::make_unique<ConnectionPool>("127.0.0.1", static_cast<std::uint16_t>(port), pool_size, login_timeout_ms, target);
        pool->Start();
    }

    std::map<std::string, int> by_verdict;
    std::map<std::string, int> crash_sigs;
    int restarts = 0;
    bool any_jackpot = false, any_very = false, any_interesting = false;
    Array findings;

    auto restart_server = [&]() -> bool {
        sup.Stop();
        if (!sup.Start(server_dir, java_exe, xmx, err) || !sup.WaitForReady(ready_ms)) { return false; }
        ++restarts;
        if (pool) {
            pool->Stop();
            pool = std::make_unique<ConnectionPool>("127.0.0.1", static_cast<std::uint16_t>(port), pool_size, login_timeout_ms, target);
            pool->Start();
        }
        return true;
    };

    for (std::size_t i = 0; i < muts.size(); ++i) {
        const Deliverable& d = muts[i];

        if (!sup.IsAlive()) {
            if (!restart_server()) { out["error"] = Value(std::string("server restart failed at input ") + std::to_string(i)); break; }
        }

        DeliverOutcome oc;
        if (pool) {
            std::unique_ptr<Connection> conn = pool->Acquire(login_timeout_ms);
            if (!conn && !sup.IsAlive()) {
                if (!restart_server()) { out["error"] = Value(std::string("server restart failed at input ") + std::to_string(i)); break; }
                conn = pool->Acquire(login_timeout_ms);
            }
            if (!conn) {
                OracleInput oi; oi.login_success = false; oi.process_alive = sup.IsAlive();
                oc.oracle = Classify(oi);
                oc.alive_after = oi.process_alive;
            } else {
                oc = ClassifyDelivery(sup, port, *conn, d, observe_ms, liveness_ms, do_liveness, rss_ceiling);
            }
        } else {
            oc = RunDeliverable(sup, port, "pb" + std::to_string(i), d, target,
                                observe_ms, login_timeout_ms, liveness_ms, do_liveness, rss_ceiling);
        }
        const OracleResult& v = oc.oracle;

        by_verdict[VerdictName(v.verdict)]++;
        const std::string interest = VerdictInterest(v.verdict);
        if (interest == "jackpot") { any_jackpot = true; }
        else if (interest == "very_interesting") { any_very = true; }
        else if (interest == "interesting") { any_interesting = true; }

        if (interest != "boring") {
            const bool first_of_sig = (crash_sigs[v.signature]++ == 0);
            if (first_of_sig) { // dedup: one detailed finding per signature
                Object fo;
                fo["index"] = JInt(static_cast<long long>(i));
                fo["kind"] = Value(d.kind);
                if (!d.field.empty()) { fo["field"] = Value(d.field); }
                fo["description"] = Value(d.description);
                fo["verdict"] = Value(VerdictName(v.verdict));
                fo["interest"] = Value(interest);
                fo["rationale"] = Value(v.rationale);
                fo["signature"] = Value(v.signature);
                fo["exception_type"] = v.exception_type ? Value(*v.exception_type) : Value(nullptr);
                fo["disconnect_reason"] = oc.disconnect_reason ? Value(*oc.disconnect_reason) : Value(nullptr);
                Array ev; for (const std::string& l : v.log_evidence) { ev.push_back(Value(l)); }
                fo["log_evidence"] = Value(ev);
                findings.push_back(Value(fo));

                if (!out_dir.empty()) {
                    Object b = fo;
                    b["probecraft_repro"] = JInt(1);
                    b["protocol_version"] = JInt(PROTOCOL_VERSION);
                    b["packet"] = Value(info.class_name);
                    b["action"] = ReplaySpecOf(d, d.raw_id.value_or(info.id), ToString(target));
                    WriteBundle(out_dir, v.signature, Value(b));
                }
            }
        }
    }

    if (pool) { pool->Stop(); pool.reset(); }
    sup.Stop();

    Object counts;
    for (const auto& [k, n] : by_verdict) { counts[k] = JInt(n); }
    out["by_verdict"] = Value(counts);
    Object sigs;
    for (const auto& [k, n] : crash_sigs) { sigs[k] = JInt(n); }
    out["unique_crashes"] = Value(sigs); // signature -> occurrences (deduped)
    out["restarts"] = JInt(restarts);
    out["findings"] = Value(findings); // one detailed entry per unique signature
    std::cout << Value(out).Dump(2) << "\n";

    if (any_jackpot) { return 20; }
    if (any_very) { return 11; }
    if (any_interesting) { return 10; }
    return 0;
}

// diff: run the same campaign against two servers and surface divergences (a verdict
// difference points at a guard only one server has).
int CmdDiff(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: diff needs a packet name\n";
        return Usage();
    }
    const std::string name = args.front();
    args.erase(args.begin());

    std::string dir_a, dir_b, java_exe = "java", xmx = "2G";
    int port_a = 25565, port_b = 25566, ready_ms = 30000;
    int login_timeout_ms = 8000, observe_ms = 400, liveness_ms = 1500, max_inputs = -1;
    bool do_liveness = true;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--dir-a" && hv) { dir_a = args[++i]; }
        else if (a == "--dir-b" && hv) { dir_b = args[++i]; }
        else if (a == "--port-a" && hv) { try { port_a = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--port-b" && hv) { try { port_b = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--max" && hv) { try { max_inputs = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--liveness-ms" && hv) { try { liveness_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--no-liveness") { do_liveness = false; }
        else { std::cerr << "error: unknown diff argument '" << a << "'\n"; return Usage(); }
    }
    if (dir_a.empty() || dir_b.empty()) { std::cerr << "error: diff needs --dir-a and --dir-b\n"; return Usage(); }

    const Registry& reg = Registry::Instance();
    const auto hits = reg.Find(name, Direction::Serverbound);
    if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << name << "\n"; return 1; }
    const ProtocolCraft::ConnectionState target = hits.front()->state;

    std::vector<Deliverable> muts = GenerateMutations(*hits.front());
    if (max_inputs >= 0 && static_cast<int>(muts.size()) > max_inputs) {
        muts.resize(static_cast<std::size_t>(max_inputs));
    }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["packet"] = Value(hits.front()->class_name);
    out["campaign_size"] = JInt(static_cast<long long>(muts.size()));
    { Object sa; sa["dir"] = Value(dir_a); sa["port"] = JInt(port_a); out["server_a"] = Value(sa); }
    { Object sb; sb["dir"] = Value(dir_b); sb["port"] = JInt(port_b); out["server_b"] = Value(sb); }

    Supervisor sup_a, sup_b;
    std::string err;
    if (!sup_a.Start(dir_a, java_exe, xmx, err) || !sup_a.WaitForReady(ready_ms)) {
        out["error"] = Value(std::string("server A not ready: ") + err);
        sup_a.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }
    if (!sup_b.Start(dir_b, java_exe, xmx, err) || !sup_b.WaitForReady(ready_ms)) {
        out["error"] = Value(std::string("server B not ready: ") + err);
        sup_a.Stop();
        sup_b.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    std::map<std::string, int> pair_counts;
    Array divergences;
    int restarts_a = 0, restarts_b = 0;

    auto ensure_alive = [&](Supervisor& s, const std::string& dir, int& restarts) -> bool {
        if (s.IsAlive()) { return true; }
        s.Stop();
        if (!s.Start(dir, java_exe, xmx, err) || !s.WaitForReady(ready_ms)) { return false; }
        ++restarts;
        return true;
    };

    for (std::size_t i = 0; i < muts.size(); ++i) {
        const Deliverable& d = muts[i];
        if (!ensure_alive(sup_a, dir_a, restarts_a) || !ensure_alive(sup_b, dir_b, restarts_b)) {
            out["error"] = Value(std::string("server restart failed at input ") + std::to_string(i));
            break;
        }

        const DeliverOutcome oa = RunDeliverable(sup_a, port_a, "a" + std::to_string(i), d, target,
                                                 observe_ms, login_timeout_ms, liveness_ms, do_liveness);
        const DeliverOutcome ob = RunDeliverable(sup_b, port_b, "b" + std::to_string(i), d, target,
                                                 observe_ms, login_timeout_ms, liveness_ms, do_liveness);

        const std::string va = VerdictName(oa.oracle.verdict);
        const std::string vb = VerdictName(ob.oracle.verdict);
        pair_counts[va + " | " + vb]++;

        if (va != vb) {
            Object f;
            f["index"] = JInt(static_cast<long long>(i));
            f["kind"] = Value(d.kind);
            if (!d.field.empty()) { f["field"] = Value(d.field); }
            f["description"] = Value(d.description);
            f["verdict_a"] = Value(va);
            f["interest_a"] = Value(VerdictInterest(oa.oracle.verdict));
            f["reason_a"] = oa.disconnect_reason ? Value(*oa.disconnect_reason) : Value(nullptr);
            f["verdict_b"] = Value(vb);
            f["interest_b"] = Value(VerdictInterest(ob.oracle.verdict));
            f["reason_b"] = ob.disconnect_reason ? Value(*ob.disconnect_reason) : Value(nullptr);
            divergences.push_back(Value(f));
        }
    }

    sup_a.Stop();
    sup_b.Stop();

    Object counts;
    for (const auto& [k, n] : pair_counts) { counts[k] = JInt(n); }
    out["verdict_pairs"] = Value(counts);
    out["restarts_a"] = JInt(restarts_a);
    out["restarts_b"] = JInt(restarts_b);
    out["divergence_count"] = JInt(static_cast<long long>(divergences.size()));
    out["divergences"] = Value(divergences);
    std::cout << Value(out).Dump(2) << "\n";

    return divergences.size() > 0 ? 10 : 0;
}

// Classic delta-debugging (ddmin): shrink `input` to a 1-minimal subsequence for which
// still_fails() stays true. still_fails() is an expensive predicate (a server
// round-trip), so this favours fewer tests.
template <class Elem, class Pred>
std::vector<Elem> DeltaMin(std::vector<Elem> input, Pred still_fails)
{
    if (still_fails(std::vector<Elem>{})) { return {}; } // empty already trips
    int n = 2;
    while (input.size() >= 2) {
        const std::size_t sz = input.size();
        const std::size_t chunk = std::max<std::size_t>(1, sz / static_cast<std::size_t>(n));
        bool reduced = false;

        // Try each complement (input minus one chunk).
        for (std::size_t start = 0; start < sz; start += chunk) {
            std::vector<Elem> comp;
            comp.reserve(sz);
            for (std::size_t i = 0; i < sz; ++i) {
                if (i < start || i >= start + chunk) { comp.push_back(input[i]); }
            }
            if (comp.size() < sz && still_fails(comp)) {
                input = std::move(comp);
                n = std::max(n - 1, 2);
                reduced = true;
                break;
            }
        }
        if (reduced) { continue; }

        // Try each chunk alone (subset).
        if (n > 2) {
            for (std::size_t start = 0; start < sz; start += chunk) {
                std::vector<Elem> sub(input.begin() + static_cast<std::ptrdiff_t>(start),
                                      input.begin() + static_cast<std::ptrdiff_t>(std::min(sz, start + chunk)));
                if (!sub.empty() && sub.size() < sz && still_fails(sub)) {
                    input = std::move(sub);
                    n = 2;
                    reduced = true;
                    break;
                }
            }
            if (reduced) { continue; }
        }

        if (n >= static_cast<int>(sz)) { break; }
        n = std::min<int>(n * 2, static_cast<int>(sz));
    }
    return input;
}

// Pull a handler location ("serverbound/minecraft:chat") out of a kick reason.
std::optional<std::string> ExtractHandlerLocation(const std::optional<std::string>& reason)
{
    if (!reason) { return std::nullopt; }
    const std::string& s = *reason;
    const std::size_t sb = s.find("serverbound/");
    if (sb != std::string::npos) {
        std::size_t end = sb;
        while (end < s.size() && s[end] != '\'' && s[end] != '"' && s[end] != ' ' && s[end] != ')') { ++end; }
        return s.substr(sb, end - sb);
    }
    const std::size_t p = s.find("packet '");
    if (p != std::string::npos) {
        const std::size_t start = p + 8;
        const std::size_t end = s.find('\'', start);
        if (end != std::string::npos) { return s.substr(start, end - start); }
    }
    return std::nullopt;
}

// minimize: delta-debug a tripping input down to its essential form.
int CmdMinimize(std::vector<std::string> args)
{
    std::string server_dir, java_exe = "java", xmx = "2G";
    int port = 25565, ready_ms = 30000, login_timeout_ms = 8000, observe_ms = 500, liveness_ms = 1500;
    std::string target_override;

    enum class Kind { None, Send, Raw } kind = Kind::None;
    std::string act_name, bytes_hex;
    std::vector<std::pair<std::string, std::string>> fields;
    std::optional<int> explicit_id, length_override;
    bool raw_frame = false, no_compress = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--target-verdict" && hv) { target_override = args[++i]; }
        else if (a == "--send" && hv) { kind = Kind::Send; act_name = args[++i]; }
        else if (a == "--raw") { kind = Kind::Raw; if (hv && args[i + 1].rfind("--", 0) != 0) { act_name = args[++i]; } }
        else if (a == "--field" && hv) {
            const std::string kv = args[++i];
            const std::size_t eq = kv.find('=');
            if (eq == std::string::npos) { std::cerr << "error: --field needs name=value\n"; return Usage(); }
            fields.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
        }
        else if (a == "--bytes" && hv) { bytes_hex = args[++i]; }
        else if (a == "--id" && hv) { try { explicit_id = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--length-override" && hv) { try { length_override = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--raw-frame") { raw_frame = true; }
        else if (a == "--no-compress") { no_compress = true; }
        else { std::cerr << "error: unknown minimize argument '" << a << "'\n"; return Usage(); }
    }
    if (server_dir.empty()) { std::cerr << "error: minimize needs --server-dir\n"; return Usage(); }
    if (kind == Kind::None) { std::cerr << "error: minimize needs --send or --raw\n"; return Usage(); }

    const Registry& reg = Registry::Instance();
    const PacketInfo* info = nullptr;
    if (!act_name.empty()) {
        const auto hits = reg.Find(act_name, Direction::Serverbound);
        if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << act_name << "\n"; return 1; }
        info = hits.front();
    }

    std::optional<int> raw_id = explicit_id;
    if (kind == Kind::Raw && !raw_frame && !raw_id) {
        if (!info) { std::cerr << "error: --raw needs a packet name, --id, or --raw-frame\n"; return 1; }
        raw_id = info->id;
    }
    std::vector<unsigned char> full_bytes;
    if (kind == Kind::Raw) {
        const auto dec = HexDecode(bytes_hex);
        if (!dec) { std::cerr << "error: --bytes must be even-length hex\n"; return 1; }
        full_bytes = *dec;
    }
    if (kind == Kind::Send && !info) { std::cerr << "error: --send needs a packet name\n"; return 1; }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["mode"] = Value(kind == Kind::Send ? "send" : "raw");
    if (info) { out["packet"] = Value(info->class_name); }

    Supervisor sup;
    std::string err;
    if (!sup.Start(server_dir, java_exe, xmx, err) || !sup.WaitForReady(ready_ms)) {
        out["error"] = Value(err.empty() ? std::string("server not ready") : err);
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    int probe_counter = 0;
    std::optional<std::string> last_reason;

    auto mk_raw = [&](const std::vector<unsigned char>& body) {
        Deliverable d;
        d.kind = "structural"; d.is_raw = true; d.raw_id = raw_id;
        d.raw_frame = raw_frame; d.no_compress = no_compress;
        d.length_override = length_override; d.raw_body = body;
        return d;
    };
    auto mk_send = [&](const std::vector<std::pair<std::string, std::string>>& fs) {
        Deliverable d; d.kind = "semantic"; d.packet = reg.Create(*info);
        for (const auto& [fn, fr] : fs) {
            if (d.packet) { info->set_field(*d.packet, fn, ParseFieldValue(fr)); }
        }
        return d;
    };

    const ProtocolCraft::ConnectionState drive_state = info ? info->state : ProtocolCraft::ConnectionState::Play;
    auto run = [&](const Deliverable& d) -> std::string {
        if (!sup.IsAlive()) { sup.Stop(); sup.Start(server_dir, java_exe, xmx, err); sup.WaitForReady(ready_ms); }
        const DeliverOutcome oc = RunDeliverable(sup, port, "mz" + std::to_string(probe_counter++), d, drive_state,
                                                 observe_ms, login_timeout_ms, liveness_ms, true);
        last_reason = oc.disconnect_reason;
        return VerdictName(oc.oracle.verdict);
    };

    // Baseline verdict for the full input.
    const Deliverable full = (kind == Kind::Raw) ? mk_raw(full_bytes) : mk_send(fields);
    const std::string baseline = run(full);
    const std::optional<std::string> baseline_reason = last_reason;
    const std::string target = target_override.empty() ? baseline : target_override;

    out["baseline_verdict"] = Value(baseline);
    out["target_verdict"] = Value(target);

    const std::string interest = [&] {
        for (Verdict v : {Verdict::SilentlyIgnored, Verdict::CleanKick, Verdict::RejectedInput, Verdict::ServerException,
                          Verdict::NettyDecoderException, Verdict::Oom, Verdict::ProcessDeath, Verdict::Livelock}) {
            if (VerdictName(v) == baseline) { return std::string(VerdictInterest(v)); }
        }
        return std::string("boring");
    }();

    if (target_override.empty() && interest == "boring") {
        out["note"] = Value("input does not trip the oracle (boring verdict); nothing to minimize");
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 0;
    }

    const int tests_start = probe_counter;

    if (kind == Kind::Raw) {
        out["original_bytes"] = Value(HexEncode(full_bytes));
        const std::vector<unsigned char> minimized =
            DeltaMin<unsigned char>(full_bytes, [&](const std::vector<unsigned char>& cand) {
                return run(mk_raw(cand)) == target;
            });
        out["minimized_bytes"] = Value(HexEncode(minimized));
        out["original_len"] = JInt(static_cast<long long>(full_bytes.size()));
        out["minimized_len"] = JInt(static_cast<long long>(minimized.size()));
    } else {
        Array orig; for (const auto& [k, v] : fields) { orig.push_back(Value(k + "=" + v)); }
        out["original_fields"] = Value(orig);
        const std::vector<std::pair<std::string, std::string>> minimized =
            DeltaMin<std::pair<std::string, std::string>>(fields, [&](const std::vector<std::pair<std::string, std::string>>& cand) {
                return run(mk_send(cand)) == target;
            });
        Array mi; for (const auto& [k, v] : minimized) { mi.push_back(Value(k + "=" + v)); }
        out["minimized_fields"] = Value(mi);
    }

    out["tests_run"] = JInt(static_cast<long long>(probe_counter));
    out["minimize_tests"] = JInt(static_cast<long long>(probe_counter - tests_start));

    const auto loc = ExtractHandlerLocation(last_reason ? last_reason : baseline_reason);
    out["handler_location"] = loc ? Value(*loc) : Value(nullptr);
    out["final_reason"] = (last_reason ? Value(*last_reason) : (baseline_reason ? Value(*baseline_reason) : Value(nullptr)));

    sup.Stop();
    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

// probe: own a server, deliver one action, classify the result.
int CmdProbe(std::vector<std::string> args)
{
    std::string server_dir, java_exe = "java", xmx = "2G", username = "probe";
    int port = 25565, ready_ms = 30000, login_timeout_ms = 8000, observe_ms = 800, liveness_ms = 2000;
    int rss_ceiling_mb = 0;
    bool do_liveness = true, in_world = false;

    // action
    enum class Kind { None, Send, Raw } kind = Kind::None;
    std::string act_name;
    std::vector<std::pair<std::string, std::string>> fields;
    std::string bytes_hex;
    std::optional<int> explicit_id, length_override;
    bool raw_frame = false, no_compress = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--username" && hv) { username = args[++i]; }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--liveness-ms" && hv) { try { liveness_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--rss-ceiling-mb" && hv) { try { rss_ceiling_mb = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--no-liveness") { do_liveness = false; }
        else if (a == "--in-world") { in_world = true; }
        else if (a == "--send" && hv) { kind = Kind::Send; act_name = args[++i]; }
        else if (a == "--raw") { kind = Kind::Raw; if (hv && args[i + 1].rfind("--", 0) != 0) { act_name = args[++i]; } }
        else if (a == "--field" && hv) {
            const std::string kv = args[++i];
            const std::size_t eq = kv.find('=');
            if (eq == std::string::npos) { std::cerr << "error: --field needs name=value\n"; return Usage(); }
            fields.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
        }
        else if (a == "--bytes" && hv) { bytes_hex = args[++i]; }
        else if (a == "--id" && hv) { try { explicit_id = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--length-override" && hv) { try { length_override = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--raw-frame") { raw_frame = true; }
        else if (a == "--no-compress") { no_compress = true; }
        else { std::cerr << "error: unknown probe argument '" << a << "'\n"; return Usage(); }
    }

    if (server_dir.empty()) { std::cerr << "error: probe needs --server-dir\n"; return Usage(); }
    if (kind == Kind::None) { std::cerr << "error: probe needs an action (--send <Name> or --raw ...)\n"; return Usage(); }

    const Registry& reg = Registry::Instance();

    // Validate / pre-build the action before launching the server.
    std::shared_ptr<ProtocolCraft::Packet> send_pkt;
    Array fields_applied;
    std::vector<unsigned char> raw_bytes;
    std::optional<int> raw_id = explicit_id;
    std::string resolved_name = act_name;
    ProtocolCraft::ConnectionState target = ProtocolCraft::ConnectionState::Play;

    if (kind == Kind::Send) {
        const auto hits = reg.Find(act_name, Direction::Serverbound);
        if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << act_name << "\n"; return 1; }
        resolved_name = hits.front()->class_name;
        target = hits.front()->state;
        send_pkt = reg.Create(*hits.front());
        if (!send_pkt || !hits.front()->set_field) { std::cerr << "error: cannot build '" << resolved_name << "'\n"; return 1; }
        for (const auto& [fn, fr] : fields) {
            const SetResult sr = hits.front()->set_field(*send_pkt, fn, ParseFieldValue(fr));
            Object o; o["name"] = Value(fn);
            o["result"] = Value(sr == SetResult::Ok ? "ok" : sr == SetResult::UnknownField ? "unknown_field" : "bad_value");
            fields_applied.push_back(Value(o));
            if (sr != SetResult::Ok) { std::cerr << "error: field '" << fn << "' " << (sr == SetResult::UnknownField ? "unknown" : "bad value") << "\n"; return 1; }
        }
    } else { // Raw
        const auto decoded = HexDecode(bytes_hex);
        if (!decoded) { std::cerr << "error: --bytes must be even-length hex\n"; return 1; }
        raw_bytes = *decoded;
        if (!raw_frame && !raw_id) {
            if (act_name.empty()) { std::cerr << "error: --raw needs a packet name, --id, or --raw-frame\n"; return 1; }
            const auto hits = reg.Find(act_name, Direction::Serverbound);
            if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << act_name << "\n"; return 1; }
            raw_id = hits.front()->id;
            resolved_name = hits.front()->class_name;
            target = hits.front()->state;
        }
    }

    // Launch and own the server.
    Supervisor sup;
    std::string err;
    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["server_dir"] = Value(server_dir);

    if (!sup.Start(server_dir, java_exe, xmx, err)) {
        out["error"] = Value(err);
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }
    if (!sup.WaitForReady(ready_ms)) {
        out["error"] = Value(std::string("server did not become ready within ") + std::to_string(ready_ms) + "ms");
        out["log_tail"] = Value(sup.LogSince(0));
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    const long long log_mark = sup.LogSize();
    const long long rss_before = sup.RssBytes();

    // Connect + login + deliver.
    Connection conn;
    LoginResult lr;
    ObserveResult obs;
    bool delivered = false;
    if (!conn.Connect("127.0.0.1", static_cast<std::uint16_t>(port), err)) {
        out["error"] = Value(err);
        sup.Stop();
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }
    lr = conn.DriveTo(target, username, login_timeout_ms);
    bool spawned = false;
    long long deliver_mark = log_mark;
    if (lr.success && in_world && target == ProtocolCraft::ConnectionState::Play) {
        spawned = conn.SettleIntoWorld(login_timeout_ms);
        deliver_mark = sup.LogSize(); // attribute only post-spawn log to the input
    }
    std::vector<unsigned char> frame_sent;
    if (lr.success) {
        if (kind == Kind::Send) { conn.SendPacket(*send_pkt); }
        else { frame_sent = conn.SendRaw(raw_id, raw_bytes, raw_frame, no_compress, length_override); }
        delivered = true;
        obs = conn.Observe(observe_ms);
    }

    // Gather post-input signal.
    const std::string new_log = sup.LogSince(deliver_mark);
    const bool alive = sup.IsAlive();
    const long long rss_after = sup.RssBytes();

    const long long rss_ceiling = rss_ceiling_mb > 0 ? static_cast<long long>(rss_ceiling_mb) * 1024 * 1024 : -1;
    OracleInput oi;
    oi.login_success = lr.success;
    oi.disconnected = obs.disconnected;
    oi.closed = obs.closed;
    oi.disconnect_reason = obs.disconnect_reason ? obs.disconnect_reason : lr.disconnect_reason;
    oi.new_server_log = new_log;
    oi.process_alive = alive;
    oi.rss_bytes = rss_after;
    oi.rss_ceiling_bytes = rss_ceiling;
    if (alive && do_liveness) {
        oi.liveness_checked = true;
        oi.liveness_ok = StatusPing("127.0.0.1", static_cast<std::uint16_t>(port), liveness_ms);
    }
    const OracleResult verdict = Classify(oi);

    // Report.
    Object action;
    action["kind"] = Value(kind == Kind::Send ? "send" : "raw");
    if (!resolved_name.empty()) { action["packet"] = Value(resolved_name); }
    if (kind == Kind::Send) {
        action["fields_applied"] = Value(fields_applied);
        action["sent_fields"] = send_pkt ? SimplifyFieldTree(send_pkt->Serialize()) : Value(nullptr);
    } else {
        action["packet_id"] = raw_id ? JInt(*raw_id) : Value(nullptr);
        action["body_bytes"] = Value(HexEncode(raw_bytes));
        action["frame_sent"] = Value(HexEncode(frame_sent));
        action["raw_frame"] = Value(raw_frame);
        action["no_compress"] = Value(no_compress);
        action["length_override"] = length_override ? JInt(*length_override) : Value(nullptr);
    }
    out["action"] = Value(action);

    Object server;
    server["pid"] = JInt(static_cast<long long>(sup.Pid()));
    server["alive_after"] = Value(alive);
    server["rss_before"] = JInt(rss_before);
    server["rss_after"] = JInt(rss_after);
    out["server"] = Value(server);

    Object client;
    client["delivered"] = Value(delivered);
    client["reached_state"] = Value(ToString(lr.reached));
    if (in_world) { client["in_world_spawned"] = Value(spawned); }
    client["disconnect_reason"] = oi.disconnect_reason ? Value(*oi.disconnect_reason) : Value(nullptr);
    client["observe_received_count"] = JInt(static_cast<long long>(obs.received.size()));
    client["observe_received"] = ReceivedToJson(obs.received);
    out["client"] = Value(client);

    Object oracle;
    oracle["verdict"] = Value(VerdictName(verdict.verdict));
    oracle["interest"] = Value(VerdictInterest(verdict.verdict));
    oracle["rationale"] = Value(verdict.rationale);
    oracle["signature"] = Value(verdict.signature);
    oracle["exception_type"] = verdict.exception_type ? Value(*verdict.exception_type) : Value(nullptr);
    oracle["rss_after"] = JInt(rss_after);
    Array ev; for (const std::string& line : verdict.log_evidence) { ev.push_back(Value(line)); }
    oracle["log_evidence"] = Value(ev);
    oracle["liveness_checked"] = Value(oi.liveness_checked);
    oracle["liveness_ok"] = Value(oi.liveness_ok);
    out["oracle"] = Value(oracle);

    // A bounded tail of the new server log for context.
    std::string tail = new_log;
    constexpr std::size_t kTail = 2000;
    if (tail.size() > kTail) { tail = "..." + tail.substr(tail.size() - kTail); }
    out["server_log_tail"] = Value(tail);

    sup.Stop();
    std::cout << Value(out).Dump(2) << "\n";
    return VerdictExitCode(verdict.verdict);
}

int CmdSendRaw(std::vector<std::string> args)
{
    std::string name;
    if (!args.empty() && args.front().rfind("--", 0) != 0) {
        name = args.front();
        args.erase(args.begin());
    }

    std::string server = "127.0.0.1:25565";
    std::string username = "probe";
    std::string bytes_hex;
    int login_timeout_ms = 8000;
    int observe_ms = 500;
    std::optional<int> explicit_id;
    std::optional<int> length_override;
    bool raw_frame = false;
    bool no_compress = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool has_val = (i + 1 < args.size());
        if (a == "--bytes" && has_val) { bytes_hex = args[++i]; }
        else if (a == "--id" && has_val) { try { explicit_id = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --id\n"; return Usage(); } }
        else if (a == "--length-override" && has_val) { try { length_override = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --length-override\n"; return Usage(); } }
        else if (a == "--raw-frame") { raw_frame = true; }
        else if (a == "--no-compress") { no_compress = true; }
        else if (a == "--server" && has_val) { server = args[++i]; }
        else if (a == "--username" && has_val) { username = args[++i]; }
        else if (a == "--observe-ms" && has_val) { try { observe_ms = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --observe-ms\n"; return Usage(); } }
        else if (a == "--timeout-ms" && has_val) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --timeout-ms\n"; return Usage(); } }
        else { std::cerr << "error: unknown send-raw argument '" << a << "'\n"; return Usage(); }
    }

    const auto decoded = HexDecode(bytes_hex);
    if (!decoded) { std::cerr << "error: --bytes must be an even-length hex string\n"; return 1; }

    // Resolve the packet id (unless raw_frame, where the id is inside the bytes) and
    // the connection state to deliver in (the packet's own state).
    std::optional<int> packet_id = explicit_id;
    std::string resolved_name = name;
    ProtocolCraft::ConnectionState target = ProtocolCraft::ConnectionState::Play;
    if (!raw_frame && !packet_id) {
        if (name.empty()) { std::cerr << "error: send-raw needs a packet name, --id, or --raw-frame\n"; return Usage(); }
        const auto hits = Registry::Instance().Find(name, Direction::Serverbound);
        if (hits.empty()) { std::cerr << "error: unknown serverbound packet: " << name << "\n"; return 1; }
        packet_id = hits.front()->id;
        resolved_name = hits.front()->class_name;
        target = hits.front()->state;
    } else if (!name.empty()) {
        const auto hits = Registry::Instance().Find(name, Direction::Serverbound);
        if (!hits.empty()) { resolved_name = hits.front()->class_name; target = hits.front()->state; }
    }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    if (!resolved_name.empty()) { out["packet"] = Value(resolved_name); }
    out["packet_id"] = packet_id ? JInt(*packet_id) : Value(nullptr);
    out["body_bytes"] = Value(HexEncode(*decoded));
    out["raw_frame"] = Value(raw_frame);
    out["no_compress"] = Value(no_compress);
    out["length_override"] = length_override ? JInt(*length_override) : Value(nullptr);

    std::string host; std::uint16_t port = 0;
    if (!ParseServer(server, host, port)) { std::cerr << "error: bad --server '" << server << "'\n"; return 1; }
    out["server"] = Value(host + ":" + std::to_string(port));

    Connection conn;
    std::string cerr_msg;
    if (!conn.Connect(host, port, cerr_msg)) {
        out["error"] = Value(cerr_msg);
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    const LoginResult lr = conn.DriveTo(target, username, login_timeout_ms);
    out["reached_state"] = Value(ToString(lr.reached));
    if (!lr.success) {
        out["error"] = lr.error ? Value(*lr.error) : Value(std::string("did not reach Play"));
        std::cout << Value(out).Dump(2) << "\n";
        return 2;
    }

    const std::vector<unsigned char> framed =
        conn.SendRaw(packet_id, *decoded, raw_frame, no_compress, length_override);
    out["frame_sent"] = Value(HexEncode(framed));
    out["frame_len"] = JInt(static_cast<long long>(framed.size()));

    const ObserveResult obs = conn.Observe(observe_ms);
    const char* verdict = "connection_alive";
    if (obs.disconnected) { verdict = "disconnected_after_send"; }
    else if (obs.closed) { verdict = "connection_closed_after_send"; }
    else if (obs.error) { verdict = "observe_error"; }
    out["verdict"] = Value(verdict);
    out["disconnect_reason"] = obs.disconnect_reason ? Value(*obs.disconnect_reason) : Value(nullptr);
    out["observe_error"] = obs.error ? Value(*obs.error) : Value(nullptr);

    constexpr std::size_t kCap = 40;
    Array recv;
    for (std::size_t i = 0; i < obs.received.size() && i < kCap; ++i) {
        const ReceivedPacket& p = obs.received[i];
        Object o;
        o["state"] = Value(p.state);
        o["id"] = JInt(p.id);
        o["name"] = Value(p.name);
        o["parse_error"] = Value(p.parse_error);
        recv.push_back(Value(o));
    }
    out["received"] = Value(recv);
    out["received_count"] = JInt(static_cast<long long>(obs.received.size()));

    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

int CmdSend(std::vector<std::string> args)
{
    if (args.empty() || args.front().rfind("--", 0) == 0) {
        std::cerr << "error: send needs a packet name\n";
        return Usage();
    }
    const std::string name = args.front();
    args.erase(args.begin());

    std::string server = "127.0.0.1:25565";
    std::string username = "probe";
    int login_timeout_ms = 8000;
    int observe_ms = 500;
    std::vector<std::pair<std::string, std::string>> fields;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool has_val = (i + 1 < args.size());
        if (a == "--field" && has_val) {
            const std::string kv = args[++i];
            const std::size_t eq = kv.find('=');
            if (eq == std::string::npos) { std::cerr << "error: --field needs name=value\n"; return Usage(); }
            fields.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
        } else if (a == "--server" && has_val) { server = args[++i]; }
        else if (a == "--username" && has_val) { username = args[++i]; }
        else if (a == "--timeout-ms" && has_val) {
            try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --timeout-ms\n"; return Usage(); }
        } else if (a == "--observe-ms" && has_val) {
            try { observe_ms = std::stoi(args[++i]); } catch (...) { std::cerr << "error: bad --observe-ms\n"; return Usage(); }
        }
        else { std::cerr << "error: unknown send argument '" << a << "'\n"; return Usage(); }
    }

    const Registry& reg = Registry::Instance();
    const std::vector<const PacketInfo*> hits = reg.Find(name, Direction::Serverbound);
    if (hits.empty()) {
        Object err;
        err["error"] = Value(std::string("unknown serverbound packet: ") + name);
        std::cerr << Value(err).Dump(2) << "\n";
        return 1;
    }
    const PacketInfo& info = *hits.front();
    const ProtocolCraft::ConnectionState target = info.state;

    std::shared_ptr<ProtocolCraft::Packet> pkt = reg.Create(info);
    if (!pkt || !info.set_field) {
        std::cerr << "error: cannot construct '" << info.class_name << "'\n";
        return 1;
    }

    // Apply and validate overrides up front; abort before connecting if any fail.
    Array applied;
    bool field_error = false;
    for (const auto& [fname, fraw] : fields) {
        const Value fval = ParseFieldValue(fraw);
        const SetResult r = info.set_field(*pkt, fname, fval);
        Object o;
        o["name"] = Value(fname);
        o["result"] = Value(r == SetResult::Ok ? "ok" : r == SetResult::UnknownField ? "unknown_field" : "bad_value");
        applied.push_back(Value(o));
        if (r != SetResult::Ok) { field_error = true; }
    }

    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);
    out["packet"] = Value(info.class_name);
    out["packet_state"] = Value(ToString(info.state));
    out["fields_applied"] = Value(applied);
    out["sent_fields"] = SimplifyFieldTree(pkt->Serialize());

    if (field_error) {
        out["error"] = Value(std::string("one or more field overrides failed; nothing sent"));
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    std::string host; std::uint16_t port = 0;
    if (!ParseServer(server, host, port)) { std::cerr << "error: bad --server '" << server << "'\n"; return 1; }
    out["server"] = Value(host + ":" + std::to_string(port));

    Connection conn;
    std::string cerr_msg;
    if (!conn.Connect(host, port, cerr_msg)) {
        out["error"] = Value(cerr_msg);
        std::cout << Value(out).Dump(2) << "\n";
        return 1;
    }

    const LoginResult lr = conn.DriveTo(target, username, login_timeout_ms);
    out["reached_state"] = Value(ToString(lr.reached));
    if (!lr.success) {
        out["error"] = lr.error ? Value(*lr.error) : Value(std::string("did not reach Play"));
        out["disconnect_reason"] = lr.disconnect_reason ? Value(*lr.disconnect_reason) : Value(nullptr);
        std::cout << Value(out).Dump(2) << "\n";
        return 2;
    }

    conn.SendPacket(*pkt);
    const ObserveResult obs = conn.Observe(observe_ms);

    const char* verdict = "connection_alive";
    if (obs.disconnected) { verdict = "disconnected_after_send"; }
    else if (obs.closed) { verdict = "connection_closed_after_send"; }
    else if (obs.error) { verdict = "observe_error"; }
    out["verdict"] = Value(verdict);
    out["disconnect_reason"] = obs.disconnect_reason ? Value(*obs.disconnect_reason) : Value(nullptr);
    out["observe_error"] = obs.error ? Value(*obs.error) : Value(nullptr);

    constexpr std::size_t kCap = 40;
    Array recv;
    for (std::size_t i = 0; i < obs.received.size() && i < kCap; ++i) {
        const ReceivedPacket& p = obs.received[i];
        Object o;
        o["state"] = Value(p.state);
        o["id"] = JInt(p.id);
        o["name"] = Value(p.name);
        o["parse_error"] = Value(p.parse_error);
        recv.push_back(Value(o));
    }
    out["received"] = Value(recv);
    out["received_count"] = JInt(static_cast<long long>(obs.received.size()));

    std::cout << Value(out).Dump(2) << "\n";
    return 0;
}

// Execute one declarative spec on a single connection and return a result.
Value ExecuteSpec(const Value& spec_in)
{
    Value spec = spec_in; // get<>/get_number<> are non-const in protocolCraft's Json
    Object out;
    out["protocol_version"] = JInt(PROTOCOL_VERSION);

    std::string server = spec.contains("server") ? spec["server"].get<std::string>() : std::string("127.0.0.1:25565");
    std::string host; std::uint16_t port = 0;
    if (!ParseServer(server, host, port)) { out["ok"] = Value(false); out["error"] = Value("bad server"); return Value(out); }
    out["server"] = Value(host + ":" + std::to_string(port));

    std::string username = "probe";
    bool online = false;
    if (spec.contains("login")) {
        Value& lg = spec["login"];
        if (lg.contains("username")) { username = lg["username"].get<std::string>(); }
        if (lg.contains("online")) { online = lg["online"].get<bool>(); }
    }
    if (online) { out["ok"] = Value(false); out["error"] = Value("online mode not supported (offline only)"); return Value(out); }

    const std::string state_name = spec.contains("state") ? spec["state"].get<std::string>() : std::string("play");
    const ProtocolCraft::ConnectionState target = StateFromString(state_name);
    const int login_timeout = spec.contains("login_timeout_ms") ? spec["login_timeout_ms"].get_number<int>() : 8000;

    Connection conn;
    std::string err;
    if (!conn.Connect(host, port, err)) { out["ok"] = Value(false); out["error"] = Value(err); return Value(out); }
    const LoginResult lr = conn.DriveTo(target, username, login_timeout);
    out["reached_state"] = Value(ToString(lr.reached));
    if (!lr.success) {
        out["ok"] = Value(false);
        out["error"] = lr.error ? Value(*lr.error) : Value("did not reach " + state_name);
        out["disconnect_reason"] = lr.disconnect_reason ? Value(*lr.disconnect_reason) : Value(nullptr);
        return Value(out);
    }

    const Registry& reg = Registry::Instance();
    Array acts;
    int idx = 0;
    if (spec.contains("actions") && spec["actions"].is_array()) {
        for (Value& a : spec["actions"].get_array()) {
            Object ar;
            ar["index"] = JInt(idx++);
            if (a.contains("send")) {
                const std::string name = a["send"].get<std::string>();
                const auto hits = reg.Find(name, Direction::Serverbound);
                if (hits.empty()) { ar["error"] = Value("unknown serverbound packet: " + name); acts.push_back(Value(ar)); continue; }
                std::shared_ptr<ProtocolCraft::Packet> pkt = reg.Create(*hits.front());
                ar["send"] = Value(hits.front()->class_name);
                Array fr;
                if (a.contains("fields") && a["fields"].is_object()) {
                    for (auto& kv : a["fields"].get_object()) {
                        const SetResult sr = hits.front()->set_field(*pkt, kv.first, kv.second);
                        Object fo; fo["name"] = Value(kv.first);
                        fo["result"] = Value(sr == SetResult::Ok ? "ok" : sr == SetResult::UnknownField ? "unknown_field" : "bad_value");
                        fr.push_back(Value(fo));
                    }
                }
                ar["fields_applied"] = Value(fr);
                ar["sent_fields"] = SimplifyFieldTree(pkt->Serialize());
                conn.SendPacket(*pkt);
            } else if (a.contains("send_raw")) {
                std::optional<int> id;
                std::string name;
                if (a["send_raw"].is_string()) { name = a["send_raw"].get<std::string>(); }
                const bool raw_frame = a.contains("raw_frame") && a["raw_frame"].get<bool>();
                const bool no_compress = a.contains("no_compress") && a["no_compress"].get<bool>();
                std::optional<int> lenov;
                if (a.contains("length_override") && !a["length_override"].is_null()) { lenov = a["length_override"].get_number<int>(); }
                if (a.contains("id") && !a["id"].is_null()) { id = a["id"].get_number<int>(); }
                else if (!name.empty()) {
                    const auto hits = reg.Find(name, Direction::Serverbound);
                    if (!hits.empty()) { id = hits.front()->id; ar["send_raw"] = Value(hits.front()->class_name); }
                }
                if (!ar.count("send_raw")) { ar["send_raw"] = id ? JInt(*id) : Value(nullptr); }
                std::optional<std::vector<unsigned char>> bytes = std::vector<unsigned char>{};
                if (a.contains("bytes")) { bytes = HexDecode(a["bytes"].get<std::string>()); }
                if (!bytes) { ar["error"] = Value("bad hex bytes"); acts.push_back(Value(ar)); continue; }
                const auto framed = conn.SendRaw(id, *bytes, raw_frame, no_compress, lenov);
                ar["frame_sent"] = Value(HexEncode(framed));
                ar["bytes_len"] = JInt(static_cast<long long>(framed.size()));
            } else if (a.contains("wait_ms")) {
                const int ms = a["wait_ms"].get_number<int>();
                std::this_thread::sleep_for(std::chrono::milliseconds(ms));
                ar["wait_ms"] = JInt(ms);
            } else {
                ar["error"] = Value("unknown action (expected send / send_raw / wait_ms)");
            }
            acts.push_back(Value(ar));
        }
    }
    out["actions"] = Value(acts);

    int timeout_ms = 500;
    std::string until = "timeout";
    if (spec.contains("observe")) {
        Value& ob = spec["observe"];
        if (ob.contains("timeout_ms")) { timeout_ms = ob["timeout_ms"].get_number<int>(); }
        if (ob.contains("until")) { until = ob["until"].get<std::string>(); }
    }
    const ObserveResult obs = conn.Observe(timeout_ms);
    out["received"] = ReceivedToJson(obs.received, 60);
    out["received_count"] = JInt(static_cast<long long>(obs.received.size()));
    out["connection"] = Value(obs.disconnected ? "disconnected" : obs.closed ? "closed" : "alive");
    out["disconnect_reason"] = obs.disconnect_reason ? Value(*obs.disconnect_reason) : Value(nullptr);

    bool met = false;
    if (until == "disconnect") { met = obs.disconnected || obs.closed; }
    else if (until.rfind("packet", 0) == 0) {
        const std::string want = until.size() > 7 ? until.substr(7) : std::string();
        for (const ReceivedPacket& p : obs.received) { if (want.empty() || p.name == want) { met = true; break; } }
    } else { met = true; }
    out["until"] = Value(until);
    out["until_met"] = Value(met);
    out["ok"] = Value(true);
    return Value(out);
}

// run: execute a declarative spec file (or '-' for stdin), or --stdio for an NDJSON
// request/response loop so an agent can drive probecraft as a subprocess.
int CmdRun(std::vector<std::string> args)
{
    if (args.empty()) { std::cerr << "error: run needs <spec.json>, '-', or --stdio\n"; return Usage(); }

    if (args.front() == "--stdio") {
        std::string line;
        while (std::getline(std::cin, line)) {
            if (line.empty()) { continue; }
            Value spec = ProtocolCraft::Json::Parse(line, true);
            if (spec.is_null() || !spec.is_object()) { std::cout << "{\"ok\":false,\"error\":\"invalid spec json\"}\n" << std::flush; continue; }
            std::cout << ExecuteSpec(spec).Dump() << "\n" << std::flush;
        }
        return 0;
    }

    std::string contents;
    if (args.front() == "-") {
        std::stringstream ss; ss << std::cin.rdbuf(); contents = ss.str();
    } else {
        std::ifstream in(args.front(), std::ios::binary);
        if (!in) { std::cerr << "error: cannot open spec " << args.front() << "\n"; return 1; }
        std::stringstream ss; ss << in.rdbuf(); contents = ss.str();
    }
    Value spec = ProtocolCraft::Json::Parse(contents, true);
    if (spec.is_null() || !spec.is_object()) { std::cerr << "error: spec is not a JSON object\n"; return 1; }
    Value r = ExecuteSpec(spec);
    std::cout << r.Dump(2) << "\n";
    const bool ok = r.get_object().count("ok") && r.get_object().at("ok").get<bool>();
    return ok ? 0 : 2;
}

} // namespace

// campaign: autonomous, continuous, self-triaging fuzz loop.

std::string NowIso()
{
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv);
    return std::string(buf);
}

void EmitEvent(Object o)
{
    o["t"] = Value(NowIso());
    std::cout << Value(o).Dump() << "\n" << std::flush;
}

std::string BodyHash(const std::vector<unsigned char>& b)
{
    std::uint64_t h = 1469598103934665603ull; // FNV-1a
    for (unsigned char c : b) { h ^= c; h *= 1099511628211ull; }
    char buf[20];
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(h));
    return std::string(buf);
}

std::vector<std::vector<unsigned char>> LoadCorpus(const std::string& dir)
{
    std::vector<std::vector<unsigned char>> out;
    std::error_code ec;
    const std::string cdir = dir + "/corpus";
    if (!std::filesystem::exists(cdir, ec)) { return out; }
    for (const auto& e : std::filesystem::directory_iterator(cdir, ec)) {
        if (!e.is_regular_file(ec)) { continue; }
        std::ifstream f(e.path(), std::ios::binary);
        if (!f) { continue; }
        std::vector<unsigned char> b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (!b.empty()) { out.push_back(std::move(b)); }
    }
    return out;
}

void SaveCorpusBody(const std::string& dir, const std::vector<unsigned char>& b)
{
    if (b.empty()) { return; }
    std::error_code ec;
    const std::string cdir = dir + "/corpus";
    std::filesystem::create_directories(cdir, ec);
    const std::string path = cdir + "/" + BodyHash(b) + ".bin";
    if (std::filesystem::exists(path, ec)) { return; }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (f) { f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size())); }
}

std::unordered_set<std::uint64_t> LoadCovered(const std::string& dir)
{
    std::unordered_set<std::uint64_t> out;
    std::ifstream f(dir + "/coverage.bin", std::ios::binary);
    if (!f) { return out; }
    std::uint64_t v;
    while (f.read(reinterpret_cast<char*>(&v), sizeof v)) { out.insert(v); }
    return out;
}

void SaveCovered(const std::string& dir, const std::unordered_set<std::uint64_t>& s)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::ofstream f(dir + "/coverage.bin", std::ios::binary | std::ios::trunc);
    if (!f) { return; }
    for (std::uint64_t v : s) { f.write(reinterpret_cast<const char*>(&v), sizeof v); }
}

Value LoadCrashes(const std::string& dir)
{
    const std::string path = dir + "/crashes.json";
    std::ifstream f(path, std::ios::binary);
    if (!f) { return Value(Object{}); }
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string contents = ss.str();
    if (contents.empty()) { return Value(Object{}); }
    Value v = ProtocolCraft::Json::Parse(contents, true);
    if (v.is_null() || !v.is_object()) {
        // Don't silently discard a non-empty but unparseable DB (it would wipe
        // cross-run dedup).
        f.close();
        std::error_code ec;
        std::filesystem::rename(path, path + ".bad", ec);
        return Value(Object{});
    }
    return v;
}

void SaveCrashes(const std::string& dir, const Value& db)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::ofstream f(dir + "/crashes.json", std::ios::binary | std::ios::trunc);
    if (f) { f << db.Dump(2); }
}

int CmdCampaign(std::vector<std::string> args)
{
    std::string server_dir, java_exe = "java", xmx = "2G", jacoco, cov_includes = "net.minecraft.*";
    std::string state_dir, out_dir, packets_filter;
    std::string diff_dir, diff_java, diff_xmx;    // optional differential second server (implementation B)
    int diff_port = 0;
    int port = 25565, cov_port = 6300, ready_ms = 30000, login_timeout_ms = 8000, observe_ms = 300;
    int rss_ceiling_mb = 0, havoc_per_visit = 12, checkpoint_every = 40;
    int pool_size = 0, cov_sample_every = 1;
    long long duration_sec = 0, max_iterations = 0;
    bool do_minimize = true, in_world = false;
    unsigned rng_seed = std::random_device{}();

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--xmx" && hv) { xmx = args[++i]; }
        else if (a == "--state-dir" && hv) { state_dir = args[++i]; }
        else if (a == "--out-dir" && hv) { out_dir = args[++i]; }
        else if (a == "--jacoco" && hv) { jacoco = args[++i]; }
        else if (a == "--cov-includes" && hv) { cov_includes = args[++i]; }
        else if (a == "--packets" && hv) { packets_filter = args[++i]; }
        else if (a == "--port" && hv) { try { port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--cov-port" && hv) { try { cov_port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--ready-ms" && hv) { try { ready_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--observe-ms" && hv) { try { observe_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--login-timeout-ms" && hv) { try { login_timeout_ms = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--duration-sec" && hv) { try { duration_sec = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--max-iterations" && hv) { try { max_iterations = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--havoc-per-visit" && hv) { try { havoc_per_visit = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--checkpoint-every" && hv) { try { checkpoint_every = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--rss-ceiling-mb" && hv) { try { rss_ceiling_mb = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--seed" && hv) { try { rng_seed = static_cast<unsigned>(std::stoul(args[++i])); } catch (...) { return Usage(); } }
        else if (a == "--diff-dir" && hv) { diff_dir = args[++i]; }
        else if (a == "--diff-port" && hv) { try { diff_port = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--diff-java" && hv) { diff_java = args[++i]; }
        else if (a == "--diff-xmx" && hv) { diff_xmx = args[++i]; }
        else if (a == "--pool" && hv) { try { pool_size = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--cov-sample-every" && hv) { try { cov_sample_every = std::max(1, std::stoi(args[++i])); } catch (...) { return Usage(); } }
        else if (a == "--in-world") { in_world = true; }
        else if (a == "--no-minimize") { do_minimize = false; }
        else { std::cerr << "error: unknown campaign argument '" << a << "'\n"; return Usage(); }
    }
    if (server_dir.empty()) { std::cerr << "error: campaign needs --server-dir\n"; return Usage(); }
    if (state_dir.empty()) { std::cerr << "error: campaign needs --state-dir\n"; return Usage(); }
    const long long rss_ceiling = rss_ceiling_mb > 0 ? static_cast<long long>(rss_ceiling_mb) * 1024 * 1024 : -1;
    const bool use_cov = !jacoco.empty();
    const bool diff_mode = !diff_dir.empty();
    if (diff_mode) {
        if (diff_java.empty()) { diff_java = java_exe; }
        if (diff_xmx.empty()) { diff_xmx = xmx; }
        if (diff_port == 0) { diff_port = port + 1; }
    }

    // Target set: every fuzzable serverbound packet (set_field present), across all
    // states, optionally narrowed by --packets a,b,c (class or human name).
    const Registry& reg = Registry::Instance();
    std::vector<std::string> want;
    if (!packets_filter.empty()) {
        std::string cur;
        for (char c : packets_filter) {
            if (c == ',') { if (!cur.empty()) { want.push_back(cur); } cur.clear(); }
            else { cur.push_back(c); }
        }
        if (!cur.empty()) { want.push_back(cur); }
    }
    std::vector<const PacketInfo*> targets;
    for (const PacketInfo& e : reg.All()) {
        if (e.direction != Direction::Serverbound || !e.set_field) { continue; }
        if (!want.empty()) {
            bool match = false;
            for (const auto& w : want) {
                const auto hits = reg.Find(w, Direction::Serverbound);
                for (const PacketInfo* h : hits) { if (h == &e) { match = true; break; } }
                if (match) { break; }
            }
            if (!match) { continue; }
        }
        targets.push_back(&e);
    }
    if (targets.empty()) { std::cerr << "error: no fuzzable serverbound packets selected\n"; return 1; }

    std::filesystem::create_directories(state_dir, std::error_code{});

    // Load persistent state so progress compounds across runs.
    std::vector<std::vector<unsigned char>> corpus = LoadCorpus(state_dir);
    std::unordered_set<std::uint64_t> global_covered = use_cov ? LoadCovered(state_dir) : std::unordered_set<std::uint64_t>{};
    Value crashes = LoadCrashes(state_dir);
    Object& db = crashes.get_object();
    const std::size_t resumed_crashes = db.size();

    const std::string agent = "-javaagent:" + jacoco + "=output=tcpserver,address=127.0.0.1,port=" +
                              std::to_string(cov_port) + ",includes=" + cov_includes;

    Supervisor sup;
    std::string err;
    if (!sup.Start(server_dir, java_exe, xmx, err, use_cov ? agent : std::string()) || !sup.WaitForReady(ready_ms)) {
        EmitEvent([&] { Object o; o["event"] = Value("error"); o["message"] = Value(err.empty() ? std::string("server not ready") : err); return o; }());
        sup.Stop();
        return 1;
    }

    CoverageClient cov("127.0.0.1", static_cast<std::uint16_t>(cov_port));
    bool covok = !use_cov;
    if (use_cov) {
        for (int i = 0; i < 20 && !covok; ++i) {
            std::string e;
            if (cov.Connect(e)) { covok = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        if (!covok) {
            EmitEvent([&] { Object o; o["event"] = Value("error"); o["message"] = Value("could not connect to JaCoCo tcpserver on port " + std::to_string(cov_port)); return o; }());
            sup.Stop();
            return 1;
        }
        std::string e; cov.Sample(e); // absorb boot coverage into this session
    }

    // Differential second server (implementation B).
    Supervisor sup_b;
    if (diff_mode) {
        std::string eb;
        if (!sup_b.Start(diff_dir, diff_java, diff_xmx, eb) || !sup_b.WaitForReady(ready_ms)) {
            EmitEvent([&] { Object o; o["event"] = Value("error"); o["message"] = Value("diff server not ready: " + (eb.empty() ? std::string("timeout") : eb)); return o; }());
            sup_b.Stop();
            sup.Stop();
            return 1;
        }
    }

    std::mt19937 rng(rng_seed);
    std::map<std::string, int> by_verdict;
    long long total_inputs = 0, new_findings = 0, known_hits = 0, probe_n = 0, divergences = 0;
    int restarts = 0, restarts_b = 0;
    int consec_login_fail = 0;      // a wedged (alive-but-unresponsive) server fails every login
    bool force_restart = false;     // request a proactive restart even though the process is alive
    bool any_jackpot = false, any_very = false;
    long long cov_tick = 0;         // input counter for the coverage-sampling cadence

    // Hide Play login latency behind background pre-auth threads (delivery stays
    // serial, so per-input log attribution is unaffected).
    std::unique_ptr<ConnectionPool> pool;
    auto make_pool = [&]() {
        if (pool_size > 0) {
            pool = std::make_unique<ConnectionPool>("127.0.0.1", static_cast<std::uint16_t>(port),
                                                    pool_size, login_timeout_ms, ProtocolCraft::ConnectionState::Play);
            pool->Start();
        }
    };
    const auto start_time = std::chrono::steady_clock::now();
    const auto deadline = start_time + std::chrono::seconds(duration_sec > 0 ? duration_sec : 0);

    auto ensure = [&]() -> bool {
        if (sup.IsAlive() && !force_restart) { return true; }
        if (pool) { pool->Stop(); pool.reset(); }
        sup.Stop();
        if (!sup.Start(server_dir, java_exe, xmx, err, use_cov ? agent : std::string()) || !sup.WaitForReady(ready_ms)) { return false; }
        ++restarts;
        force_restart = false;
        consec_login_fail = 0;
        make_pool();
        if (use_cov) {
            cov.Close();
            cov.ResetTracking();
            for (int i = 0; i < 20; ++i) { std::string e; if (cov.Connect(e)) { break; } std::this_thread::sleep_for(std::chrono::milliseconds(250)); }
            std::string e; cov.Sample(e);
        }
        EmitEvent([&] { Object o; o["event"] = Value("restart"); o["restarts"] = JInt(restarts); return o; }());
        return true;
    };

    // Fold this session's covered probes into the cumulative map; return how many are
    // *globally* new (across restarts and prior runs).
    auto fold_coverage = [&](long long session_new) -> long long {
        if (!use_cov || session_new <= 0) { return 0; }
        long long gnew = 0;
        for (std::uint64_t k : cov.Covered()) { if (global_covered.insert(k).second) { ++gnew; } }
        return gnew;
    };

    auto run_one = [&](const Deliverable& d, ProtocolCraft::ConnectionState st) -> std::pair<DeliverOutcome, long long> {
        DeliverOutcome oc;
        if (pool && st == ProtocolCraft::ConnectionState::Play) {
            // Pre-authenticated Play connection: the login already happened on a
            // background thread, so we only pay send + observe here.
            std::unique_ptr<Connection> conn = pool->Acquire(login_timeout_ms);
            if (conn) {
                if (in_world) { conn->SettleIntoWorld(login_timeout_ms); }
                oc = ClassifyDelivery(sup, port, *conn, d, observe_ms, 1500, false, rss_ceiling);
            } else {
                OracleInput oi;
                oi.login_success = false;
                oi.process_alive = sup.IsAlive();
                oc.oracle = Classify(oi);
                oc.alive_after = oi.process_alive;
            }
        } else {
            oc = RunDeliverable(sup, port, "cp" + std::to_string(probe_n++), d, st,
                                observe_ms, login_timeout_ms, 1500, false, rss_ceiling, in_world);
        }
        // A run of consecutive login failures against a still-"alive" process means the
        // server is wedged (e.g. a prior input livelocked it); force a restart so the
        // campaign heals itself instead of burning login timeouts.
        if (!oc.login_success && oc.alive_after) {
            if (++consec_login_fail >= 3) { force_restart = true; }
        } else {
            consec_login_fail = 0;
        }
        // Coverage dump is the per-input cost in coverage mode; --cov-sample-every
        // amortizes it over N inputs (trading corpus-attribution precision for
        // throughput).
        long long sn = 0;
        if (use_cov && oc.alive_after && (++cov_tick % cov_sample_every == 0)) {
            std::string e;
            const long long s = cov.Sample(e);
            sn = (s < 0) ? 0 : s;
        }
        return {oc, sn};
    };

    // Keep the differential server alive (its own restart accounting).
    auto ensure_b = [&]() -> bool {
        if (sup_b.IsAlive()) { return true; }
        sup_b.Stop();
        std::string eb;
        if (!sup_b.Start(diff_dir, diff_java, diff_xmx, eb) || !sup_b.WaitForReady(ready_ms)) { return false; }
        ++restarts_b;
        return true;
    };

    // Deliver the same input to implementation B via a fresh login.
    auto deliver_b = [&](const Deliverable& d, ProtocolCraft::ConnectionState st) -> DeliverOutcome {
        return RunDeliverable(sup_b, diff_port, "db" + std::to_string(probe_n++), d, st,
                              observe_ms, login_timeout_ms, 1500, false, rss_ceiling);
    };

    // Severity rank for comparing two implementations' reactions.
    auto interest_rank = [](Verdict v) -> int {
        const std::string i = VerdictInterest(v);
        if (i == "boring") { return 0; }
        if (i == "interesting") { return 1; }
        if (i == "very_interesting") { return 2; }
        if (i == "jackpot") { return 3; }
        return -1; // error / login_failed
    };

    // A divergence: B reacts at a different severity than A (one faults/rejects where
    // the other does not).
    auto handle_divergence = [&](const std::string& pname, int id, ProtocolCraft::ConnectionState st,
                                 const Deliverable& d, const DeliverOutcome& a, const DeliverOutcome& b) {
        const int ra = interest_rank(a.oracle.verdict);
        const int rb = interest_rank(b.oracle.verdict);
        if (ra < 0 || rb < 0) { return; }     // login_failed on either side: delivery noise
        if (ra == rb) { return; }               // same severity: agreement
        ++divergences;
        const std::string va = VerdictName(a.oracle.verdict);
        const std::string vb = VerdictName(b.oracle.verdict);
        const std::string sig = "divergence:" + pname + ":" + va + "/" + vb;
        if (db.count(sig)) {
            Object& ro = db[sig].get_object();
            const long long c = ro.count("count") ? ro["count"].get_number<long long>() : 0;
            ro["count"] = JInt(c + 1);
            ro["last_seen"] = Value(NowIso());
            ++known_hits;
            return;
        }
        Object ro;
        ro["first_seen"] = Value(NowIso());
        ro["last_seen"] = Value(NowIso());
        ro["count"] = JInt(1);
        ro["kind"] = Value("divergence");
        ro["packet"] = Value(pname);
        ro["state"] = Value(ToString(st));
        ro["verdict_a"] = Value(va);
        ro["verdict_b"] = Value(vb);
        ro["exception_a"] = a.oracle.exception_type ? Value(*a.oracle.exception_type) : Value(nullptr);
        ro["exception_b"] = b.oracle.exception_type ? Value(*b.oracle.exception_type) : Value(nullptr);
        db[sig] = Value(ro);
        SaveCrashes(state_dir, crashes);
        if (!out_dir.empty()) {
            Object bun = ro;
            bun["probecraft_repro"] = JInt(1);
            bun["protocol_version"] = JInt(PROTOCOL_VERSION);
            bun["signature"] = Value(sig);
            bun["action"] = ReplaySpecOf(d, d.raw_id.value_or(id), ToString(st));
            WriteBundle(out_dir, sig, Value(bun));
        }
        Object ev;
        ev["event"] = Value("divergence");
        ev["signature"] = Value(sig);
        ev["packet"] = Value(pname);
        ev["state"] = Value(ToString(st));
        ev["verdict_a"] = Value(va);
        ev["verdict_b"] = Value(vb);
        ev["exception_a"] = a.oracle.exception_type ? Value(*a.oracle.exception_type) : Value(nullptr);
        ev["exception_b"] = b.oracle.exception_type ? Value(*b.oracle.exception_type) : Value(nullptr);
        EmitEvent(ev);
    };

    // Bounded inline ddmin of a raw body, keeping the same crash signature.
    auto minimize_body = [&](const std::vector<unsigned char>& body, int id,
                             ProtocolCraft::ConnectionState st, const std::string& sig) -> std::vector<unsigned char> {
        if (body.empty() || body.size() > 512 || !sup.IsAlive()) { return body; }
        int budget = 40;
        int fails = 0;
        const auto mz_start = std::chrono::steady_clock::now();
        auto pred = [&](const std::vector<unsigned char>& cand) -> bool {
            // Bail out of ddmin cheaply if we run out of budget/wall-time, or the
            // server stops cooperating (so a wedged server can't stall the loop).
            if (budget-- <= 0 || fails >= 3 || !sup.IsAlive()) { return false; }
            if (std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - mz_start).count() >= 20) { return false; }
            Deliverable t;
            t.is_raw = true; t.raw_id = id; t.no_compress = true; t.raw_body = cand;
            const DeliverOutcome oc = RunDeliverable(sup, port, "cm" + std::to_string(probe_n++), t, st,
                                                     observe_ms, login_timeout_ms, 1500, false, rss_ceiling);
            if (!oc.login_success) { ++fails; } else { fails = 0; }
            return oc.oracle.signature == sig;
        };
        return DeltaMin<unsigned char>(body, pred);
    };

    auto handle_result = [&](const std::string& pname, int id, ProtocolCraft::ConnectionState st,
                             const Deliverable& d, const DeliverOutcome& oc, long long gnew) {
        ++total_inputs;
        by_verdict[VerdictName(oc.oracle.verdict)]++;
        const std::string interest = VerdictInterest(oc.oracle.verdict);
        // "boring" = no reaction / expected rejection; "error" = login_failed, a
        // delivery failure (often a victim of a prior input's wedge, which the
        // self-heal restart handles) -- neither is a vulnerability finding.
        if (interest == "boring" || interest == "error") { return; }
        const std::string& sig = oc.oracle.signature;

        if (db.count(sig)) {
            Object& ro = db[sig].get_object();
            const long long c = ro.count("count") ? ro["count"].get_number<long long>() : 0;
            ro["count"] = JInt(c + 1);
            ro["last_seen"] = Value(NowIso());
            ++known_hits;
            return;
        }

        // NEW unique signature: triage it.
        ++new_findings;
        if (interest == "jackpot") { any_jackpot = true; }
        else if (interest == "very_interesting") { any_very = true; }

        std::vector<unsigned char> minb = d.raw_body;
        bool minimized = false;
        const bool simple_raw = d.is_raw && !d.raw_frame && !d.length_override && !d.incomplete_frame;
        if (do_minimize && simple_raw) {
            const std::size_t before = minb.size();
            minb = minimize_body(d.raw_body, id, st, sig);
            minimized = minb.size() < before;
        }
        const auto handler = ExtractHandlerLocation(oc.disconnect_reason);

        Object ro;
        ro["first_seen"] = Value(NowIso());
        ro["last_seen"] = Value(NowIso());
        ro["count"] = JInt(1);
        ro["packet"] = Value(pname);
        ro["state"] = Value(ToString(st));
        ro["verdict"] = Value(VerdictName(oc.oracle.verdict));
        ro["interest"] = Value(interest);
        ro["exception_type"] = oc.oracle.exception_type ? Value(*oc.oracle.exception_type) : Value(nullptr);
        ro["handler"] = handler ? Value(*handler) : Value(nullptr);
        ro["disconnect_reason"] = oc.disconnect_reason ? Value(*oc.disconnect_reason) : Value(nullptr);
        ro["minimized"] = Value(minimized);
        if (simple_raw) { ro["minimized_bytes"] = Value(HexEncode(minb)); }
        db[sig] = Value(ro);
        SaveCrashes(state_dir, crashes);

        if (!out_dir.empty()) {
            Object b = ro;
            b["probecraft_repro"] = JInt(1);
            b["protocol_version"] = JInt(PROTOCOL_VERSION);
            b["packet"] = Value(pname);
            b["signature"] = Value(sig);
            Deliverable rb = d;
            if (simple_raw) { rb.raw_body = minb; }
            b["action"] = ReplaySpecOf(rb, d.raw_id.value_or(id), ToString(st));
            WriteBundle(out_dir, sig, Value(b));
        }

        Object ev;
        ev["event"] = Value("finding");
        ev["signature"] = Value(sig);
        ev["packet"] = Value(pname);
        ev["state"] = Value(ToString(st));
        ev["verdict"] = Value(VerdictName(oc.oracle.verdict));
        ev["interest"] = Value(interest);
        ev["exception_type"] = oc.oracle.exception_type ? Value(*oc.oracle.exception_type) : Value(nullptr);
        ev["handler"] = handler ? Value(*handler) : Value(nullptr);
        ev["minimized"] = Value(minimized);
        if (simple_raw) { ev["bytes"] = Value(HexEncode(minb)); }
        ev["new_coverage"] = JInt(gnew);
        EmitEvent(ev);
    };

    auto stop_requested = [&]() -> bool {
        std::error_code ec;
        if (std::filesystem::exists(state_dir + "/STOP", ec)) { return true; }
        if (duration_sec > 0 && std::chrono::steady_clock::now() >= deadline) { return true; }
        if (max_iterations > 0 && total_inputs >= max_iterations) { return true; }
        return false;
    };

    EmitEvent([&] {
        Object o;
        o["event"] = Value("start");
        o["protocol_version"] = JInt(PROTOCOL_VERSION);
        o["targets"] = JInt(static_cast<long long>(targets.size()));
        o["coverage_guided"] = Value(use_cov);
        o["resumed_corpus"] = JInt(static_cast<long long>(corpus.size()));
        o["resumed_coverage"] = JInt(static_cast<long long>(global_covered.size()));
        o["resumed_crashes"] = JInt(static_cast<long long>(resumed_crashes));
        o["duration_sec"] = JInt(duration_sec);
        o["max_iterations"] = JInt(max_iterations);
        o["pool"] = JInt(pool_size);
        o["cov_sample_every"] = JInt(cov_sample_every);
        o["differential"] = Value(diff_mode);
        if (diff_mode) { o["diff_port"] = JInt(diff_port); }
        return o;
    }());

    make_pool();

    std::set<std::string> seeded;
    std::size_t ti = 0;
    long long since_ckpt = 0;
    auto last_ckpt_time = std::chrono::steady_clock::now();
    int idle_sweeps = 0;
    bool restart_failed = false, no_work_exit = false;

    while (!stop_requested()) {
        const PacketInfo& p = *targets[ti++ % targets.size()];
        if (!ensure()) { restart_failed = true; break; }

        const std::string key = p.class_name + "@" + ToString(p.state);
        const long long inputs_before = total_inputs;
        if (!seeded.count(key)) {
            seeded.insert(key);
            std::vector<Deliverable> muts = GenerateMutations(p);
            // Seed the havoc corpus from this packet's structural bodies so havoc
            // always has material to mutate, with or without coverage guidance.
            for (const Deliverable& d : muts) {
                if (d.is_raw && !d.raw_frame && !d.raw_body.empty() && corpus.size() < 8000) { corpus.push_back(d.raw_body); }
            }
            for (const Deliverable& d : muts) {
                if (stop_requested()) { break; }
                if (!ensure()) { restart_failed = true; break; }
                auto [oc, sn] = run_one(d, p.state);
                const long long gnew = fold_coverage(sn);
                if (gnew > 0 && d.is_raw && !d.raw_frame && !d.raw_body.empty() && corpus.size() < 8000) {
                    corpus.push_back(d.raw_body);
                    SaveCorpusBody(state_dir, d.raw_body);
                }
                handle_result(p.class_name, p.id, p.state, d, oc, gnew);
                if (diff_mode && ensure_b()) { handle_divergence(p.class_name, p.id, p.state, d, oc, deliver_b(d, p.state)); }
                ++since_ckpt;
            }
            if (restart_failed) { break; }
        }

        for (int h = 0; h < havoc_per_visit && !corpus.empty() && !stop_requested(); ++h) {
            if (!ensure()) { restart_failed = true; break; }
            std::vector<unsigned char> mut = Havoc(rng, corpus[rng() % corpus.size()]);
            Deliverable d;
            d.kind = "havoc";
            d.description = "havoc";
            d.is_raw = true;
            d.raw_id = p.id;
            d.no_compress = true;
            d.raw_body = mut;
            auto [oc, sn] = run_one(d, p.state);
            const long long gnew = fold_coverage(sn);
            if (gnew > 0 && corpus.size() < 8000) {
                corpus.push_back(mut);
                SaveCorpusBody(state_dir, mut);
            }
            handle_result(p.class_name, p.id, p.state, d, oc, gnew);
            if (diff_mode && ensure_b()) { handle_divergence(p.class_name, p.id, p.state, d, oc, deliver_b(d, p.state)); }
            ++since_ckpt;
        }
        if (restart_failed) { break; }

        // Guard against a no-work spin (every target seeded, corpus empty): if a full
        // sweep of all targets adds no inputs, there is nothing left to do.
        if (total_inputs == inputs_before) {
            if (++idle_sweeps > static_cast<int>(targets.size())) { no_work_exit = true; break; }
        } else {
            idle_sweeps = 0;
        }

        const auto now = std::chrono::steady_clock::now();
        const bool time_ckpt = std::chrono::duration_cast<std::chrono::seconds>(now - last_ckpt_time).count() >= 20;
        if (since_ckpt >= checkpoint_every || time_ckpt) {
            if (use_cov) { SaveCovered(state_dir, global_covered); }
            SaveCrashes(state_dir, crashes);
            since_ckpt = 0;
            last_ckpt_time = now;
            Object hb;
            hb["event"] = Value("heartbeat");
            hb["inputs"] = JInt(total_inputs);
            hb["edges"] = JInt(static_cast<long long>(global_covered.size()));
            hb["corpus"] = JInt(static_cast<long long>(corpus.size()));
            hb["unique_crashes"] = JInt(static_cast<long long>(db.size()));
            hb["new_findings"] = JInt(new_findings);
            hb["known_hits"] = JInt(known_hits);
            hb["restarts"] = JInt(restarts);
            if (diff_mode) { hb["divergences"] = JInt(divergences); hb["restarts_b"] = JInt(restarts_b); }
            EmitEvent(hb);
        }
    }

    if (use_cov) { SaveCovered(state_dir, global_covered); }
    SaveCrashes(state_dir, crashes);
    if (pool) { pool->Stop(); pool.reset(); }
    if (use_cov) { cov.Close(); }
    sup.Stop();
    if (diff_mode) { sup_b.Stop(); }

    Object summary;
    summary["event"] = Value("stop");
    summary["reason"] = Value(restart_failed ? std::string("server_restart_failed")
                              : no_work_exit ? std::string("no_work")
                              : (std::filesystem::exists(state_dir + "/STOP", std::error_code{}) ? std::string("stop_file")
                                 : (duration_sec > 0 ? std::string("duration") : std::string("max_iterations"))));
    summary["inputs"] = JInt(total_inputs);
    summary["edges"] = JInt(static_cast<long long>(global_covered.size()));
    summary["corpus"] = JInt(static_cast<long long>(corpus.size()));
    summary["unique_crashes"] = JInt(static_cast<long long>(db.size()));
    summary["new_findings_this_run"] = JInt(new_findings);
    summary["known_hits_this_run"] = JInt(known_hits);
    summary["restarts"] = JInt(restarts);
    if (diff_mode) { summary["divergences_this_run"] = JInt(divergences); summary["restarts_b"] = JInt(restarts_b); }
    Object counts;
    for (const auto& [k, n] : by_verdict) { counts[k] = JInt(n); }
    summary["by_verdict"] = Value(counts);
    EmitEvent(summary);

    if (restart_failed) { return 1; }
    if (any_jackpot) { return 20; }
    if (any_very) { return 11; }
    if (new_findings > 0 || divergences > 0) { return 10; }
    return 0;
}

// clientfuzz: in-process fuzzer of protocolCraft's CLIENTBOUND decoder (the client-side
// parse path).
int CmdClientFuzz(std::vector<std::string> args)
{
    using ProtocolCraft::WriteData;
    using ProtocolCraft::VarInt;

    std::string state_dir, out_dir, packets_filter;
    long long duration_sec = 0, max_iterations = 0;
    int havoc_per_visit = 400, checkpoint_every = 20000;
    unsigned rng_seed = std::random_device{}();

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--state-dir" && hv) { state_dir = args[++i]; }
        else if (a == "--out-dir" && hv) { out_dir = args[++i]; }
        else if (a == "--packets" && hv) { packets_filter = args[++i]; }
        else if (a == "--duration-sec" && hv) { try { duration_sec = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--max-iterations" && hv) { try { max_iterations = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--havoc-per-visit" && hv) { try { havoc_per_visit = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--checkpoint-every" && hv) { try { checkpoint_every = std::stoi(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--seed" && hv) { try { rng_seed = static_cast<unsigned>(std::stoul(args[++i])); } catch (...) { return Usage(); } }
        else { std::cerr << "error: unknown clientfuzz argument '" << a << "'\n"; return Usage(); }
    }

    const Registry& reg = Registry::Instance();
    std::vector<std::string> want;
    if (!packets_filter.empty()) {
        std::string cur;
        for (char c : packets_filter) { if (c == ',') { if (!cur.empty()) want.push_back(cur); cur.clear(); } else cur.push_back(c); }
        if (!cur.empty()) { want.push_back(cur); }
    }
    std::vector<const PacketInfo*> targets;
    for (const PacketInfo& e : reg.All()) {
        if (e.direction != Direction::Clientbound) { continue; }
        if (!want.empty()) {
            bool match = false;
            for (const auto& w : want) { for (const PacketInfo* h : reg.Find(w, Direction::Clientbound)) { if (h == &e) { match = true; } } }
            if (!match) { continue; }
        }
        targets.push_back(&e);
    }
    if (targets.empty()) { std::cerr << "error: no clientbound packets selected\n"; return 1; }

    Value crashes(Object{});
    if (!state_dir.empty()) { std::filesystem::create_directories(state_dir, std::error_code{}); crashes = LoadCrashes(state_dir); }
    Object& db = crashes.get_object();
    const std::size_t resumed = db.size();

    std::mt19937 rng(rng_seed);
    long long total = 0, new_findings = 0, known_hits = 0;
    std::map<std::string, long long> by_result;
    bool any_jackpot = false, any_interesting = false;

    auto varint = [](int v) { std::vector<unsigned char> b; WriteData<VarInt>(v, b); return b; };

    auto record = [&](const std::string& pname, ProtocolCraft::ConnectionState st,
                      const std::vector<unsigned char>& content, const ParseOutcome& oc) {
        ++total;
        by_result[ParseResultName(oc.result)]++;
        const std::string interest = ParseResultInterest(oc.result);
        if (interest == "boring") { return; }
        char codebuf[16]; std::snprintf(codebuf, sizeof codebuf, "%08lx", oc.seh_code);
        const std::string sig = (oc.result == ParseResult::NativeCrash)
            ? ("client-crash:" + pname + ":" + codebuf)
            : ("client-badalloc:" + pname);
        if (db.count(sig)) {
            Object& ro = db[sig].get_object();
            ro["count"] = JInt((ro.count("count") ? ro["count"].get_number<long long>() : 0) + 1);
            ro["last_seen"] = Value(NowIso());
            ++known_hits;
            return;
        }
        ++new_findings;
        if (interest == "jackpot") { any_jackpot = true; } else { any_interesting = true; }
        Object ro;
        ro["first_seen"] = Value(NowIso());
        ro["last_seen"] = Value(NowIso());
        ro["count"] = JInt(1);
        ro["kind"] = Value("clientbound-parse");
        ro["packet"] = Value(pname);
        ro["state"] = Value(ToString(st));
        ro["result"] = Value(ParseResultName(oc.result));
        ro["interest"] = Value(interest);
        ro["seh_code"] = Value(oc.seh_code ? std::string(codebuf) : std::string());
        ro["detail"] = Value(oc.error);
        ro["bytes"] = Value(HexEncode(content));
        db[sig] = Value(ro);
        if (!state_dir.empty()) { SaveCrashes(state_dir, crashes); }
        if (!out_dir.empty()) {
            Object b = ro;
            b["probecraft_repro"] = JInt(1);
            b["protocol_version"] = JInt(PROTOCOL_VERSION);
            b["signature"] = Value(sig);
            WriteBundle(out_dir, sig, Value(b));
        }
        Object ev;
        ev["event"] = Value("finding");
        ev["signature"] = Value(sig);
        ev["packet"] = Value(pname);
        ev["state"] = Value(ToString(st));
        ev["result"] = Value(ParseResultName(oc.result));
        ev["interest"] = Value(interest);
        ev["detail"] = Value(oc.error);
        ev["bytes"] = Value(HexEncode(content));
        EmitEvent(ev);
    };

    EmitEvent([&] {
        Object o;
        o["event"] = Value("start");
        o["mode"] = Value("clientfuzz");
        o["protocol_version"] = JInt(PROTOCOL_VERSION);
        o["targets"] = JInt(static_cast<long long>(targets.size()));
        o["resumed_crashes"] = JInt(static_cast<long long>(resumed));
        o["duration_sec"] = JInt(duration_sec);
        o["max_iterations"] = JInt(max_iterations);
        return o;
    }());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(duration_sec > 0 ? duration_sec : 0);
    auto stop_requested = [&]() -> bool {
        if (!state_dir.empty() && std::filesystem::exists(state_dir + "/STOP", std::error_code{})) { return true; }
        if (duration_sec > 0 && std::chrono::steady_clock::now() >= deadline) { return true; }
        if (max_iterations > 0 && total >= max_iterations) { return true; }
        return false;
    };

    // A single worker runs the actual decode so a parse that hangs (an infinite loop
    // SEH cannot catch) is detected by a timeout rather than wedging the fuzzer.
    std::mutex pm;
    std::condition_variable pcv_in, pcv_out;
    std::vector<unsigned char> pbuf;                 // owned copy the worker reads
    ProtocolCraft::ConnectionState pstate = ProtocolCraft::ConnectionState::Play;
    ParseOutcome pout;
    bool have_in = false, have_out = false, pquit = false;
    std::thread worker([&] {
        for (;;) {
            std::unique_lock<std::mutex> lk(pm);
            pcv_in.wait(lk, [&] { return have_in || pquit; });
            if (pquit) { return; }
            have_in = false;
            const ProtocolCraft::ConnectionState s = pstate;
            lk.unlock();
            ParseOutcome o = ParseClientbound(s, pbuf);
            lk.lock();
            pout = std::move(o);
            have_out = true;
            lk.unlock();
            pcv_out.notify_one();
        }
    });
    const int parse_timeout_ms = 3000;
    auto parse_guarded = [&](ProtocolCraft::ConnectionState st, const std::vector<unsigned char>& content, ParseOutcome& oc) -> bool {
        {
            std::unique_lock<std::mutex> lk(pm);
            pbuf = content;          // copy so the worker never reads a freed buffer
            pstate = st;
            have_in = true;
        }
        pcv_in.notify_one();
        std::unique_lock<std::mutex> lk(pm);
        if (!pcv_out.wait_for(lk, std::chrono::milliseconds(parse_timeout_ms), [&] { return have_out; })) {
            return true; // timed out -> the worker is hung on this input
        }
        have_out = false;
        oc = std::move(pout);
        return false;
    };
    auto handle_hang = [&](const std::string& pname, ProtocolCraft::ConnectionState st,
                           const std::vector<unsigned char>& content) {
        const std::string sig = "client-hang:" + pname;
        if (!db.count(sig)) {
            Object ro;
            ro["first_seen"] = Value(NowIso());
            ro["last_seen"] = Value(NowIso());
            ro["count"] = JInt(1);
            ro["kind"] = Value("clientbound-parse");
            ro["packet"] = Value(pname);
            ro["state"] = Value(ToString(st));
            ro["result"] = Value("hang");
            ro["interest"] = Value("jackpot");
            ro["detail"] = Value("decode did not finish within " + std::to_string(parse_timeout_ms) + "ms");
            ro["bytes"] = Value(HexEncode(content));
            db[sig] = Value(ro);
            if (!out_dir.empty()) {
                Object b = db[sig].get_object();
                b["probecraft_repro"] = JInt(1);
                b["protocol_version"] = JInt(PROTOCOL_VERSION);
                b["signature"] = Value(sig);
                WriteBundle(out_dir, sig, Value(b));
            }
        }
        if (!state_dir.empty()) { SaveCrashes(state_dir, crashes); }
        Object ev;
        ev["event"] = Value("finding");
        ev["signature"] = Value(sig);
        ev["packet"] = Value(pname);
        ev["state"] = Value(ToString(st));
        ev["result"] = Value("hang");
        ev["interest"] = Value("jackpot");
        ev["bytes"] = Value(HexEncode(content));
        EmitEvent(ev);
        Object st2;
        st2["event"] = Value("stop");
        st2["mode"] = Value("clientfuzz");
        st2["reason"] = Value("parser_hang");
        st2["inputs"] = JInt(total);
        st2["unique_crashes"] = JInt(static_cast<long long>(db.size()));
        EmitEvent(st2);
        std::_Exit(20); // worker is wedged; leave without touching its dangling input
    };

    long long since_ckpt = 0;
    bool spun = false; // did any target yield parseable content (avoid infinite empty loop)

    do {
        for (const PacketInfo* tp : targets) {
            if (stop_requested()) { break; }
            const PacketInfo& p = *tp;

            // Valid serialized content (VarInt id ++ body) for this packet.
            std::vector<unsigned char> valid;
            {
                auto pkt = reg.Create(p);
                if (!pkt) { continue; }
                try { pkt->Write(valid); } catch (...) { continue; }
            }
            if (valid.empty()) { continue; }
            spun = true;
            const int id = p.id;

            // Build the per-packet seed set: the valid content, structural breaks, and
            // NBT bombs carried as the body (NBT lives in clientbound packets).
            std::vector<std::vector<unsigned char>> seeds;
            seeds.push_back(valid);
            if (valid.size() > 1) { seeds.push_back({valid.begin(), valid.end() - 1}); }
            if (valid.size() > 2) { seeds.push_back({valid.begin(), valid.begin() + static_cast<std::ptrdiff_t>(valid.size() / 2)}); }
            { auto e = valid; e.push_back(0xFF); seeds.push_back(std::move(e)); }
            for (std::size_t k = 0; k < 4 && k < valid.size(); ++k) { auto f = valid; f[k] ^= 0xFF; seeds.push_back(std::move(f)); }
            seeds.push_back({0x80, 0x80, 0x80, 0x80, 0x80, 0x00}); // overlong VarInt id
            { auto b = varint(id); auto h = varint(2097151); b.insert(b.end(), h.begin(), h.end()); seeds.push_back(std::move(b)); }
            {
                auto mk = [&](std::vector<unsigned char> body) { auto c = varint(id); c.insert(c.end(), body.begin(), body.end()); return c; };
                seeds.push_back(mk(NbtDeepNesting(2048)));
                seeds.push_back(mk(NbtHugeByteArray(std::numeric_limits<int>::max())));
                seeds.push_back(mk(NbtHugeList(std::numeric_limits<int>::max())));
                seeds.push_back(mk(NbtHugeString(0xFFFF)));
            }

            for (const auto& s : seeds) {
                if (stop_requested()) { break; }
                ParseOutcome oc;
                if (parse_guarded(p.state, s, oc)) { handle_hang(p.class_name, p.state, s); }
                record(p.class_name, p.state, s, oc);
                ++since_ckpt;
            }
            for (int h = 0; h < havoc_per_visit && !stop_requested(); ++h) {
                std::vector<unsigned char> m = Havoc(rng, seeds[rng() % seeds.size()]);
                ParseOutcome oc;
                if (parse_guarded(p.state, m, oc)) { handle_hang(p.class_name, p.state, m); }
                record(p.class_name, p.state, m, oc);
                ++since_ckpt;
            }

            if (!state_dir.empty() && since_ckpt >= checkpoint_every) {
                SaveCrashes(state_dir, crashes);
                since_ckpt = 0;
                Object hb;
                hb["event"] = Value("heartbeat");
                hb["inputs"] = JInt(total);
                hb["unique_crashes"] = JInt(static_cast<long long>(db.size()));
                hb["new_findings"] = JInt(new_findings);
                EmitEvent(hb);
            }
        }
        if (!spun) { break; } // nothing parseable at all
    } while (!stop_requested());

    { std::unique_lock<std::mutex> lk(pm); pquit = true; } pcv_in.notify_one();
    worker.join();

    if (!state_dir.empty()) { SaveCrashes(state_dir, crashes); }

    Object summary;
    summary["event"] = Value("stop");
    summary["mode"] = Value("clientfuzz");
    summary["inputs"] = JInt(total);
    summary["unique_crashes"] = JInt(static_cast<long long>(db.size()));
    summary["new_findings_this_run"] = JInt(new_findings);
    summary["known_hits_this_run"] = JInt(known_hits);
    Object counts;
    for (const auto& [k, n] : by_result) { counts[k] = JInt(n); }
    summary["by_result"] = Value(counts);
    EmitEvent(summary);

    if (any_jackpot) { return 20; }
    if (any_interesting) { return 10; }
    return 0;
}

// report: read a campaign/clientfuzz state-dir's crash DB and present the findings as a
// ranked, deduplicated, actionable triage summary -- turning the raw
// NDJSON/crashes.json into a prioritized list with ready-to-run repro commands, so an
// agent (or human) doesn't have to reason over the stream.
int CmdReport(std::vector<std::string> args)
{
    std::string state_dir, findings_dir, server_dir, java_exe = "<java>";
    long long top = 0;
    bool as_json = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hv = (i + 1 < args.size());
        if (a == "--state-dir" && hv) { state_dir = args[++i]; }
        else if (a == "--findings-dir" && hv) { findings_dir = args[++i]; }
        else if (a == "--server-dir" && hv) { server_dir = args[++i]; }
        else if (a == "--java" && hv) { java_exe = args[++i]; }
        else if (a == "--top" && hv) { try { top = std::stoll(args[++i]); } catch (...) { return Usage(); } }
        else if (a == "--json") { as_json = true; }
        else { std::cerr << "error: unknown report argument '" << a << "'\n"; return Usage(); }
    }
    if (state_dir.empty()) { std::cerr << "error: report needs --state-dir\n"; return Usage(); }

    Value crashes = LoadCrashes(state_dir);
    Object& db = crashes.get_object();

    auto field = [](const Object& o, const char* k) -> std::string {
        auto it = o.find(k);
        if (it == o.end() || it->second.is_null()) { return std::string(); }
        if (it->second.is_string()) { return const_cast<Value&>(it->second).get<std::string>(); }
        return std::string();
    };
    auto rank_of = [](const std::string& interest) -> int {
        if (interest == "jackpot") { return 3; }
        if (interest == "very_interesting") { return 2; }
        if (interest == "interesting") { return 1; }
        return 0;
    };

    struct Row {
        std::string sig, packet, interest, summary, detail, bytes, bundle, first_seen;
        int rank = 0;
        long long count = 0;
    };
    std::vector<Row> rows;
    for (auto& [sig, val] : db) {
        if (!val.is_object()) { continue; }
        Object& o = val.get_object();
        Row r;
        r.sig = sig;
        r.packet = field(o, "packet");
        r.first_seen = field(o, "first_seen");
        r.count = o.count("count") ? o["count"].get_number<long long>() : 1;
        const std::string kind = field(o, "kind");
        std::string interest = field(o, "interest");
        if (interest.empty() && kind == "divergence") { interest = "interesting"; }
        if (interest.empty()) { interest = "interesting"; }
        r.interest = interest;
        r.rank = rank_of(interest);
        // Human summary line per finding kind.
        if (kind == "divergence") {
            r.summary = field(o, "verdict_a") + " vs " + field(o, "verdict_b");
            r.detail = "A=" + field(o, "exception_a") + " B=" + field(o, "exception_b");
        } else if (kind == "clientbound-parse") {
            r.summary = field(o, "result");
            r.detail = field(o, "detail");
            r.bytes = field(o, "bytes");
        } else {
            r.summary = field(o, "verdict");
            r.detail = field(o, "exception_type");
            r.bytes = field(o, "minimized_bytes");
        }
        // Locate a repro bundle, if one was written.
        const std::string fname = SigToFilename(sig) + ".json";
        std::vector<std::string> cand;
        if (!findings_dir.empty()) { cand.push_back(findings_dir + "/" + fname); }
        cand.push_back(state_dir + "/findings/" + fname);
        cand.push_back(state_dir + "/" + fname);
        for (const std::string& c : cand) {
            if (std::filesystem::exists(c, std::error_code{})) { r.bundle = c; break; }
        }
        rows.push_back(std::move(r));
    }

    std::stable_sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.rank != b.rank) { return a.rank > b.rank; }
        return a.count > b.count;
    });
    if (top > 0 && static_cast<long long>(rows.size()) > top) { rows.resize(static_cast<std::size_t>(top)); }

    // A replayable repro command for server-side findings (clientbound-parse findings
    // are in-process parses -- show the bytes instead).
    auto repro_cmd = [&](const Row& r, const std::string& kind) -> std::string {
        if (kind == "clientbound-parse") {
            return r.bytes.empty() ? std::string() : ("clientbound parse input (hex): " + r.bytes);
        }
        if (!r.bundle.empty()) {
            return "probecraft replay \"" + r.bundle + "\" --server-dir " +
                   (server_dir.empty() ? std::string("<server-dir>") : server_dir) + " --java " + java_exe;
        }
        return r.bytes.empty() ? std::string() : ("send-raw bytes (hex): " + r.bytes);
    };

    long long total_occ = 0;
    for (const Row& r : rows) { total_occ += r.count; }

    if (as_json) {
        Array arr;
        int n = 0;
        for (const Row& r : rows) {
            Object fo;
            fo["rank"] = JInt(++n);
            fo["interest"] = Value(r.interest);
            fo["signature"] = Value(r.sig);
            fo["packet"] = Value(r.packet);
            fo["summary"] = Value(r.summary);
            fo["detail"] = Value(r.detail);
            fo["count"] = JInt(r.count);
            fo["first_seen"] = Value(r.first_seen);
            if (!r.bytes.empty()) { fo["bytes"] = Value(r.bytes); }
            if (!r.bundle.empty()) { fo["bundle"] = Value(r.bundle); }
            std::string kind;
            { auto& o = db[r.sig].get_object(); kind = field(o, "kind"); }
            const std::string rc = repro_cmd(r, kind);
            if (!rc.empty()) { fo["repro"] = Value(rc); }
            arr.push_back(Value(fo));
        }
        Object out;
        out["state_dir"] = Value(state_dir);
        out["findings"] = Value(arr);
        out["unique"] = JInt(static_cast<long long>(rows.size()));
        out["total_occurrences"] = JInt(total_occ);
        std::cout << Value(out).Dump(2) << "\n";
        return 0;
    }

    std::cout << "probecraft report - " << state_dir << "\n";
    std::cout << rows.size() << " unique finding" << (rows.size() == 1 ? "" : "s")
              << " (" << total_occ << " total occurrence" << (total_occ == 1 ? "" : "s") << "), ranked:\n\n";
    if (rows.empty()) { std::cout << "  (no findings recorded)\n"; return 0; }
    int n = 0;
    for (const Row& r : rows) {
        std::string kind;
        { auto& o = db[r.sig].get_object(); kind = field(o, "kind"); }
        std::string tag = r.interest;
        for (char& c : tag) { c = static_cast<char>(std::toupper(static_cast<unsigned char>(c))); }
        std::cout << "[" << ++n << "] " << tag << "  " << r.sig << "   x" << r.count << "\n";
        if (!r.packet.empty()) { std::cout << "    packet: " << r.packet; if (!r.summary.empty()) { std::cout << "   " << r.summary; } std::cout << "\n"; }
        else if (!r.summary.empty()) { std::cout << "    " << r.summary << "\n"; }
        if (!r.detail.empty() && r.detail != " B=" && r.detail != "A= B=") { std::cout << "    detail: " << r.detail << "\n"; }
        if (!r.first_seen.empty()) { std::cout << "    first seen: " << r.first_seen << "\n"; }
        const std::string rc = repro_cmd(r, kind);
        if (!rc.empty()) { std::cout << "    repro: " << rc << "\n"; }
        std::cout << "\n";
    }
    return 0;
}

// server-hash: compute Minecraft's signed-hex SHA1 of a string (empty secret + key),
// i.e. the classic hash primitive.
int CmdServerHash(std::vector<std::string> args)
{
    if (args.empty()) { std::cerr << "error: server-hash needs a string\n"; return Usage(); }
    std::cout << MinecraftServerHash(args.front(), {}, {}) << "\n";
    return 0;
}

int main(int argc, char** argv)
{
    std::vector<std::string> args(argv + (argc > 0 ? 1 : 0), argv + argc);
    if (args.empty()) { return Usage(); }

    const std::string cmd = args.front();
    args.erase(args.begin());

    if (cmd == "version") {
        return CmdVersion();
    }

    if (cmd == "describe") {
        std::optional<Direction> dir;
        if (!ExtractDirection(args, dir)) { return 1; }

        if (!args.empty() && args.front() == "--list") {
            return CmdDescribeList(dir);
        }
        if (args.empty()) {
            std::cerr << "error: describe needs a packet name or --list\n";
            return Usage();
        }
        return CmdDescribeOne(args.front(), dir);
    }

    if (cmd == "login") {
        return CmdLogin(args);
    }

    if (cmd == "server-hash") {
        return CmdServerHash(args);
    }

    if (cmd == "send") {
        return CmdSend(args);
    }

    if (cmd == "send-raw") {
        return CmdSendRaw(args);
    }

    if (cmd == "probe") {
        return CmdProbe(args);
    }

    if (cmd == "mutate") {
        return CmdMutate(args);
    }

    if (cmd == "fuzz") {
        return CmdFuzz(args);
    }

    if (cmd == "campaign") {
        return CmdCampaign(args);
    }

    if (cmd == "clientfuzz") {
        return CmdClientFuzz(args);
    }

    if (cmd == "report") {
        return CmdReport(args);
    }

    if (cmd == "diff") {
        return CmdDiff(args);
    }

    if (cmd == "minimize") {
        return CmdMinimize(args);
    }

    if (cmd == "cov-sample") {
        return CmdCovSample(args);
    }

    if (cmd == "nbt-bomb") {
        return CmdNbtBomb(args);
    }

    if (cmd == "proxy") {
        return CmdProxy(args);
    }

    if (cmd == "replay") {
        return CmdReplay(args);
    }

    if (cmd == "run") {
        return CmdRun(args);
    }

    std::cerr << "error: unknown command '" << cmd << "'\n";
    return Usage();
}
