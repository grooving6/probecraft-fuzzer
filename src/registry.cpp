#include "registry.hpp"
#include "fieldset.hpp"
#include "type_name.hpp"

#include <algorithm>
#include <cctype>
#include <string_view>
#include <tuple>
#include <utility>

#include <protocolCraft/AllClientboundPackets.hpp>
#include <protocolCraft/AllServerboundPackets.hpp>
#include <protocolCraft/Packet.hpp>
#include <protocolCraft/PacketFactory.hpp>

namespace probecraft {

namespace {

// Per-type field setter: downcast to the concrete type and walk its fields.
template <typename T>
SetResult SetFieldImpl(ProtocolCraft::Packet& base, std::string_view name, const ProtocolCraft::Json::Value& value)
{
    T& typed = static_cast<T&>(base);
    bool found = false;
    bool ok = false;
    typed.VisitFields([&](std::size_t, std::string_view fname, auto& ref) {
        if (!found && fname == name) {
            found = true;
            ok = AssignFromJson(ref, value);
        }
    });
    if (!found) { return SetResult::UnknownField; }
    return ok ? SetResult::Ok : SetResult::BadValue;
}

template <Direction Dir, typename T>
SetFieldFn MakeSetter()
{
    (void)0;
    return &SetFieldImpl<T>; // both directions: serverbound for send, clientbound for proxy mutation
}

template <typename T>
constexpr FieldKind KindOf()
{
    if constexpr (detail::is_optional_v<T>) { return KindOf<typename T::value_type>(); }
    else if constexpr (std::is_same_v<T, bool>) { return FieldKind::Bool; }
    else if constexpr (std::is_same_v<T, std::string>) { return FieldKind::String; }
    else if constexpr (std::is_enum_v<T>) { return FieldKind::Integer; }
    else if constexpr (std::is_floating_point_v<T>) { return FieldKind::Float; }
    else if constexpr (std::is_integral_v<T>) { return FieldKind::Integer; }
    else if constexpr (detail::is_byte_vector_v<T> || detail::is_std_array_u8_v<T>) { return FieldKind::Bytes; }
    else { return FieldKind::Other; }
}

template <typename T>
std::vector<FieldDesc> ListFieldsImpl(ProtocolCraft::Packet& base)
{
    T& typed = static_cast<T&>(base);
    std::vector<FieldDesc> out;
    typed.VisitFields([&](std::size_t, std::string_view name, auto& ref) {
        using R = std::remove_reference_t<decltype(ref)>;
        out.push_back(FieldDesc{std::string(name), KindOf<R>()});
    });
    return out;
}

template <Direction Dir, typename T>
ListFieldsFn MakeLister()
{
    (void)0;
    return &ListFieldsImpl<T>;
}

// Append one entry per type in Tuple; the tuple index is the packet id.
template <Direction Dir, ProtocolCraft::ConnectionState State, typename Tuple, std::size_t... I>
void AddSeq(std::vector<PacketInfo>& out, std::index_sequence<I...>)
{
    (out.push_back(PacketInfo{
        std::string(type_name<std::tuple_element_t<I, Tuple>>()),
        std::string(std::tuple_element_t<I, Tuple>::packet_name),
        Dir, State, static_cast<int>(I),
        MakeSetter<Dir, std::tuple_element_t<I, Tuple>>(),
        MakeLister<Dir, std::tuple_element_t<I, Tuple>>()}), ...);
}

template <Direction Dir, ProtocolCraft::ConnectionState State, typename Tuple>
void AddTuple(std::vector<PacketInfo>& out)
{
    AddSeq<Dir, State, Tuple>(out, std::make_index_sequence<std::tuple_size_v<Tuple>>{});
}

// Lowercase, spaces/underscores removed: lets "Client Intention", "ClientIntention" and
// "client_intention" all match one another.
std::string Normalize(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == ' ' || c == '_' || c == '-') { continue; }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

} // namespace

const char* ToString(Direction d)
{
    return d == Direction::Serverbound ? "serverbound" : "clientbound";
}

const char* FieldKindName(FieldKind k)
{
    switch (k) {
    case FieldKind::Integer: return "integer";
    case FieldKind::Float:   return "float";
    case FieldKind::Bool:    return "bool";
    case FieldKind::String:  return "string";
    case FieldKind::Bytes:   return "bytes";
    case FieldKind::Other:   return "other";
    }
    return "other";
}

const char* ToString(ProtocolCraft::ConnectionState s)
{
    using CS = ProtocolCraft::ConnectionState;
    switch (s) {
    case CS::None:          return "none";
    case CS::Handshake:     return "handshake";
    case CS::Status:        return "status";
    case CS::Login:         return "login";
    case CS::Play:          return "play";
#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
    case CS::Configuration: return "configuration";
#endif
    default:                return "unknown";
    }
}

std::optional<Direction> ParseDirection(std::string_view s)
{
    const std::string n = Normalize(s);
    if (n == "serverbound" || n == "sb" || n == "s") { return Direction::Serverbound; }
    if (n == "clientbound" || n == "cb" || n == "c") { return Direction::Clientbound; }
    return std::nullopt;
}

Registry::Registry()
{
    using CS = ProtocolCraft::ConnectionState;
    namespace PC = ProtocolCraft;

    // Serverbound (Handshake is serverbound-only).
    AddTuple<Direction::Serverbound, CS::Handshake, PC::AllServerboundHandshakingPackets>(entries_);
    AddTuple<Direction::Serverbound, CS::Status,    PC::AllServerboundStatusPackets>(entries_);
    AddTuple<Direction::Serverbound, CS::Login,     PC::AllServerboundLoginPackets>(entries_);
    AddTuple<Direction::Serverbound, CS::Play,      PC::AllServerboundPlayPackets>(entries_);
#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
    AddTuple<Direction::Serverbound, CS::Configuration, PC::AllServerboundConfigurationPackets>(entries_);
#endif

    // Clientbound.
    AddTuple<Direction::Clientbound, CS::Status, PC::AllClientboundStatusPackets>(entries_);
    AddTuple<Direction::Clientbound, CS::Login,  PC::AllClientboundLoginPackets>(entries_);
    AddTuple<Direction::Clientbound, CS::Play,   PC::AllClientboundPlayPackets>(entries_);
#if PROTOCOL_VERSION > 763 /* > 1.20.1 */
    AddTuple<Direction::Clientbound, CS::Configuration, PC::AllClientboundConfigurationPackets>(entries_);
#endif
}

const Registry& Registry::Instance()
{
    static const Registry instance;
    return instance;
}

std::vector<const PacketInfo*> Registry::Find(std::string_view name, std::optional<Direction> dir) const
{
    std::vector<const PacketInfo*> hits;

    // Exact class-name match first (case-sensitive, unambiguous).
    for (const PacketInfo& e : entries_) {
        if (e.class_name == name && (!dir || *dir == e.direction)) { hits.push_back(&e); }
    }
    if (!hits.empty()) { return hits; }

    // Fallback: normalized match against class name or human name.
    const std::string n = Normalize(name);
    for (const PacketInfo& e : entries_) {
        if (dir && *dir != e.direction) { continue; }
        if (Normalize(e.class_name) == n || Normalize(e.human_name) == n) { hits.push_back(&e); }
    }
    return hits;
}

std::shared_ptr<ProtocolCraft::Packet> Registry::Create(const PacketInfo& info) const
{
    return info.direction == Direction::Serverbound
        ? ProtocolCraft::CreateServerboundPacket(info.state, info.id)
        : ProtocolCraft::CreateClientboundPacket(info.state, info.id);
}

} // namespace probecraft
