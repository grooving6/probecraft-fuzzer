#pragma once
// Packet registry: stable name <-> (direction, state, id), and the enumeration source
// for `describe`.

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <protocolCraft/enums.hpp>
#include <protocolCraft/Utilities/Json.hpp>

namespace ProtocolCraft { class Packet; }

namespace probecraft {

enum class Direction { Serverbound, Clientbound };

enum class SetResult { Ok, UnknownField, BadValue };

// Set one field by snake_case name on a packet of the entry's concrete type.
using SetFieldFn = SetResult (*)(ProtocolCraft::Packet& base,
                                 std::string_view name,
                                 const ProtocolCraft::Json::Value& value);

enum class FieldKind { Integer, Float, Bool, String, Bytes, Other };
const char* FieldKindName(FieldKind k);

struct FieldDesc {
    std::string name;
    FieldKind kind;
};

// Enumerate a packet's top-level fields with their kinds.
using ListFieldsFn = std::vector<FieldDesc> (*)(ProtocolCraft::Packet& base);

struct PacketInfo {
    std::string class_name;   // canonical agent-facing name, e.g. ServerboundClientIntentionPacket
    std::string human_name;   // protocolCraft packet_name, e.g. "Client Intention"
    Direction direction;
    ProtocolCraft::ConnectionState state;
    int id;                   // per-state packet id
    SetFieldFn set_field = nullptr;
    ListFieldsFn list_fields = nullptr;
};

const char* ToString(Direction d);
const char* ToString(ProtocolCraft::ConnectionState s);
std::optional<Direction> ParseDirection(std::string_view s);

class Registry {
public:
    static const Registry& Instance();

    const std::vector<PacketInfo>& All() const { return entries_; }

    // All entries whose class_name or (space-stripped) human_name matches `name`,
    // optionally filtered by direction.
    std::vector<const PacketInfo*> Find(std::string_view name,
                                        std::optional<Direction> dir = std::nullopt) const;

    // Default-construct the packet for an entry via protocolCraft's factory.
    std::shared_ptr<ProtocolCraft::Packet> Create(const PacketInfo& info) const;

private:
    Registry();
    std::vector<PacketInfo> entries_;
};

} // namespace probecraft
