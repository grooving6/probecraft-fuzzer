#include "auth.hpp"

#include <cstdio>
#include <fstream>
#include <sstream>

#include <protocolCraft/Utilities/Json.hpp>

#include "crypto.hpp"
#include "httpclient.hpp"

using ProtocolCraft::Json::Value;
using ProtocolCraft::Json::Object;

namespace probecraft {

namespace {

std::string JStr(const Value& v, const char* k)
{
    if (!v.is_object() || !v.contains(k)) { return std::string(); }
    const Value& f = v[k];
    return f.is_string() ? const_cast<Value&>(f).get<std::string>() : std::string();
}

std::string Dashless(std::string u)
{
    std::string o;
    for (char c : u) { if (c != '-') { o.push_back(c); } }
    return o;
}

// SHA1 digest (20 BE bytes) -> Minecraft's two's-complement signed hex string.
std::string SignedHex(std::vector<unsigned char> d)
{
    if (d.empty()) { return std::string(); }
    const bool neg = (d[0] & 0x80) != 0;
    if (neg) {
        int carry = 1;
        for (int i = static_cast<int>(d.size()) - 1; i >= 0; --i) {
            const int v = (d[i] ^ 0xFF) + carry;
            d[static_cast<std::size_t>(i)] = static_cast<unsigned char>(v & 0xFF);
            carry = v >> 8;
        }
    }
    std::string hex;
    char buf[3];
    for (unsigned char b : d) { std::snprintf(buf, sizeof buf, "%02x", b); hex += buf; }
    const std::size_t nz = hex.find_first_not_of('0');
    hex = (nz == std::string::npos) ? std::string("0") : hex.substr(nz);
    return neg ? ("-" + hex) : hex;
}

Value ParseJson(const std::string& s)
{
    return ProtocolCraft::Json::Parse(s, /*no_except=*/true);
}

} // namespace

std::string MinecraftServerHash(const std::string& server_id,
                                const std::vector<unsigned char>& shared_secret,
                                const std::vector<unsigned char>& public_key_der)
{
    std::vector<unsigned char> data;
    data.reserve(server_id.size() + shared_secret.size() + public_key_der.size());
    data.insert(data.end(), server_id.begin(), server_id.end());
    data.insert(data.end(), shared_secret.begin(), shared_secret.end());
    data.insert(data.end(), public_key_der.begin(), public_key_der.end());
    return SignedHex(Sha1(data));
}

bool McSessionJoin(const McCredentials& cred, const std::string& server_hash, std::string& err)
{
    if (cred.access_token.empty() || cred.uuid.empty()) { err = "missing access token / uuid"; return false; }
    Object body;
    body["accessToken"] = Value(cred.access_token);
    body["selectedProfile"] = Value(Dashless(cred.uuid));
    body["serverId"] = Value(server_hash);
    const HttpResponse r = HttpRequest("POST", "https://sessionserver.mojang.com/session/minecraft/join",
                                       {{"Content-Type", "application/json"}}, Value(body).Dump(-1));
    if (!r.error.empty()) { err = r.error; return false; }
    if (r.status == 204 || r.status == 200) { return true; }
    err = "sessionserver join: HTTP " + std::to_string(r.status) + (r.body.empty() ? "" : (" " + r.body));
    return false;
}

bool LoadCredsCache(const std::string& path, McCredentials& out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) { return false; }
    std::stringstream ss;
    ss << f.rdbuf();
    Value v = ParseJson(ss.str());
    out.access_token = JStr(v, "access_token");
    out.uuid = JStr(v, "uuid");
    out.name = JStr(v, "name");
    return !out.access_token.empty() && !out.uuid.empty();
}

} // namespace probecraft
