#include "mutator.hpp"

#include <cmath>
#include <limits>

#include <protocolCraft/BinaryReadWrite.hpp>
#include <protocolCraft/Packet.hpp>
#include <protocolCraft/Utilities/Json.hpp>
#include <protocolCraft/enums.hpp>

#include "nbt.hpp"
#include "registry.hpp"
#include "wire.hpp"

using ProtocolCraft::ReadData;
using ProtocolCraft::WriteData;
using ProtocolCraft::VarInt;
using ProtocolCraft::ReadIterator;
namespace Json = ProtocolCraft::Json;

namespace probecraft {

namespace {

// The fixed integer boundary set.
const std::vector<std::pair<const char*, long long>> kIntBoundaries = {
    {"0", 0},
    {"1", 1},
    {"-1", -1},
    {"INT_MIN", std::numeric_limits<int>::min()},
    {"INT_MAX", std::numeric_limits<int>::max()},
    {"2097151", 2097151}, // Netty framing cap
};

const std::vector<std::pair<const char*, double>> kFloatBoundaries = {
    {"0", 0.0},
    {"NaN", std::numeric_limits<double>::quiet_NaN()},
    {"+inf", std::numeric_limits<double>::infinity()},
    {"-inf", -std::numeric_limits<double>::infinity()},
    {"FLT_MAX", static_cast<double>(std::numeric_limits<float>::max())},
    {"-FLT_MAX", -static_cast<double>(std::numeric_limits<float>::max())},
};

// Valid-but-adversarial integers aimed at HANDLER LOGIC rather than the wire decoder.
const std::vector<std::pair<const char*, long long>> kIntLogicValues = {
    {"2", 2}, {"3", 3}, {"10", 10}, {"127", 127}, {"128", 128},
    {"255", 255}, {"256", 256}, {"1000", 1000}, {"65535", 65535},
    {"-2", -2}, {"-128", -128},
};

// Valid-but-adversarial strings.
std::vector<std::pair<std::string, std::string>> StringValues()
{
    std::string ctrl = "a\nb\r\tc";
    ctrl.push_back('\0');
    ctrl += "d";
    return {
        {"empty", std::string()},
        {"color-codes", "\xc2\xa7" "4\xc2\xa7l\xc2\xa7k\xc2\xa7r"},          // §4§l§k§r
        {"control+nul", ctrl},
        {"over-chat-limit-300", std::string(300, 'A')},
        {"huge-40000", std::string(40000, 'A')},
        {"unicode+rtl", "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xf0\x9f\x8e\xae\xe2\x80\xae" "RTL"},
        {"rl-trailing-colon", "minecraft:"},
        {"rl-uppercase", "MINECRAFT:Stone"},
        {"rl-spaces", "a b:c d"},
        {"rl-path-traversal", "minecraft:../../secret"},
        {"log4j-lookup", "${env:PATH}${date:yyyy}${sys:user.name}"},
        {"jndi-loopback", "${jndi:ldap://127.0.0.1:1/a}"},
        {"json-component", "{\"text\":\"x\",\"extra\":[{\"text\":\"y\",\"bold\":true}]}"},
    };
}

std::vector<unsigned char> VarIntBytes(int v)
{
    std::vector<unsigned char> out;
    WriteData<VarInt>(v, out);
    return out;
}

} // namespace

std::vector<Deliverable> GenerateMutations(const PacketInfo& info)
{
    std::vector<Deliverable> out;
    if (!info.set_field || !info.list_fields) { return out; }

    const Registry& reg = Registry::Instance();

    // Semantic: one boundary value per integer/float field
    std::shared_ptr<ProtocolCraft::Packet> probe = reg.Create(info);
    if (!probe) { return out; }
    const std::vector<FieldDesc> fields = info.list_fields(*probe);

    // Set one field to a crafted value on a fresh packet and queue it.
    auto emit = [&](const std::string& fname, const char* kind,
                    const std::string& label, const Json::Value& val) {
        auto p = reg.Create(info);
        if (!p) { return; }
        if (info.set_field(*p, fname, val) != SetResult::Ok) { return; }
        Deliverable d;
        d.kind = kind;
        d.field = fname;
        d.description = fname + "=" + label;
        d.packet = p;
        out.push_back(std::move(d));
    };

    for (const FieldDesc& f : fields) {
        if (f.kind == FieldKind::Integer) {
            for (const auto& [label, val] : kIntBoundaries) { emit(f.name, "semantic-int", label, Json::Value(val)); }
            for (const auto& [label, val] : kIntLogicValues) { emit(f.name, "semantic-int-logic", label, Json::Value(val)); }
        } else if (f.kind == FieldKind::Float) {
            for (const auto& [label, val] : kFloatBoundaries) { emit(f.name, "semantic-float", label, Json::Value(val)); }
        } else if (f.kind == FieldKind::String) {
            // Label by name only (values may be huge or contain NUL/non-print).
            for (const auto& [label, val] : StringValues()) { emit(f.name, "semantic-string", label, Json::Value(val)); }
        }
    }

    // Structural: break invariants on the valid serialized bytes
    std::shared_ptr<ProtocolCraft::Packet> valid = reg.Create(info);
    if (!valid) { return out; }
    std::vector<unsigned char> payload;
    valid->Write(payload); // VarInt(id) ++ body
    ReadIterator it = payload.begin();
    std::size_t len = payload.size();
    int id = 0;
    try { id = ReadData<VarInt>(it, len); } catch (const std::exception&) { return out; }
    const std::vector<unsigned char> body(it, payload.cend());

    auto push_raw_body = [&](const std::string& desc, std::vector<unsigned char> b) {
        Deliverable d;
        d.kind = "structural";
        d.description = desc;
        d.is_raw = true;
        d.raw_id = id;
        d.no_compress = true;
        d.raw_body = std::move(b);
        out.push_back(std::move(d));
    };

    if (!body.empty()) {
        std::vector<unsigned char> trunc(body.begin(), body.end() - 1);
        push_raw_body("body truncated by 1 byte", std::move(trunc));

        std::vector<unsigned char> flip = body;
        flip[0] = static_cast<unsigned char>(flip[0] ^ 0xFF);
        push_raw_body("first body byte XOR 0xFF", std::move(flip));
    }
    {
        std::vector<unsigned char> ext = body;
        ext.push_back(0xFF);
        push_raw_body("body with extra trailing 0xFF", std::move(ext));
    }

    // Frame-length lies: build the full uncompressed content ourselves and write a
    // dishonest length VarInt in front of it.
    std::vector<unsigned char> content;
    content.push_back(0x00); // compressed-mode uncompressed marker (data_len = 0)
    const std::vector<unsigned char> id_bytes = VarIntBytes(id);
    content.insert(content.end(), id_bytes.begin(), id_bytes.end());
    content.insert(content.end(), body.begin(), body.end());
    const int content_size = static_cast<int>(content.size());

    const std::vector<std::pair<std::string, int>> len_lies = {
        {"length prefix = content+1", content_size + 1},
        {"length prefix = content-1", content_size - 1},
        {"length prefix = 2097151 (Netty cap)", 2097151},
    };
    for (const auto& [desc, lv] : len_lies) {
        if (lv < 0) { continue; }
        Deliverable d;
        d.kind = "structural";
        d.description = desc;
        d.is_raw = true;
        d.raw_frame = true;      // raw_body is the whole content
        d.raw_body = content;
        d.length_override = lv;
        d.incomplete_frame = (lv > content_size); // declared > actual -> decoder buffers/waits
        out.push_back(std::move(d));
    }

    // VarInt decoder: a 6-byte all-continuation VarInt exceeds the 5-byte limit.
    push_raw_body("overlong leading VarInt (6 bytes)",
                  std::vector<unsigned char>{0x80, 0x80, 0x80, 0x80, 0x80, 0x00});

    // Huge leading length/count prefix with no payload following: the field reader is
    // told to read a giant string/array that isn't there.
    push_raw_body("leading length VarInt = 2097151, no payload", VarIntBytes(2097151));
    push_raw_body("leading length VarInt = INT_MAX, no payload",
                  VarIntBytes(std::numeric_limits<int>::max()));

    // NBT bombs: a packet body that is pathological NBT.
    push_raw_body("nbt deep-nesting (1024 compounds)", NbtDeepNesting(1024));
    push_raw_body("nbt huge byte-array length (INT_MAX)", NbtHugeByteArray(std::numeric_limits<int>::max()));
    push_raw_body("nbt huge list count (INT_MAX)", NbtHugeList(std::numeric_limits<int>::max()));
    push_raw_body("nbt huge string length (65535)", NbtHugeString(0xFFFF));

    // zlib decompression-size lie (only meaningful where compression is on, i.e.
    if (info.state == ProtocolCraft::ConnectionState::Play) {
        const std::vector<unsigned char> z = ZlibCompress(payload); // valid stream of id++body
        std::vector<unsigned char> comp_content = VarIntBytes(2097151); // lied data_length
        comp_content.insert(comp_content.end(), z.begin(), z.end());
        Deliverable d;
        d.kind = "structural";
        d.description = "compressed data_length lie = 2097151 (zlib size bomb)";
        d.is_raw = true;
        d.raw_frame = true;
        d.raw_body = std::move(comp_content);
        out.push_back(std::move(d));
    }

    return out;
}

} // namespace probecraft
