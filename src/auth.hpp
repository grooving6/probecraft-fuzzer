#pragma once
// Minecraft online-mode session join: authenticates a session for one server you run.

#include <string>
#include <vector>

namespace probecraft {

struct McCredentials {
    std::string access_token; // Minecraft (not MSA) bearer token
    std::string uuid;         // profile id, dashless
    std::string name;         // profile name
};

// Minecraft's signed-hex SHA1 of (serverId ASCII ++ sharedSecret ++ pubKeyDER).
std::string MinecraftServerHash(const std::string& server_id,
                                const std::vector<unsigned char>& shared_secret,
                                const std::vector<unsigned char>& public_key_der);

// POST sessionserver /join to authenticate this session for `server_hash`.
bool McSessionJoin(const McCredentials& cred, const std::string& server_hash, std::string& err);

// Credential cache (a small JSON file: access_token/uuid/name).
bool LoadCredsCache(const std::string& path, McCredentials& out);

} // namespace probecraft
