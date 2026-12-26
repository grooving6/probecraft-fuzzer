#pragma once
// Generates a mutation campaign for a serverbound packet.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ProtocolCraft { class Packet; }

namespace probecraft {

struct PacketInfo;

struct Deliverable {
    std::string kind;          // "semantic-int" | "semantic-float" | "structural"
    std::string field;         // field name (semantic) or ""
    std::string description;   // human-readable, e.g. "salt=2147483647"

    // Exactly one delivery path is used:
    std::shared_ptr<ProtocolCraft::Packet> packet; // semantic: send via SendPacket

    bool is_raw = false;                 // structural: send via SendRaw
    std::vector<unsigned char> raw_body; // body (raw_frame=false) or full content (raw_frame=true)
    std::optional<int> raw_id;
    bool raw_frame = false;
    bool no_compress = false;
    std::optional<int> length_override;
    bool incomplete_frame = false;       // declared length exceeds bytes sent (decoder will buffer/wait)
};

// Build the campaign.
std::vector<Deliverable> GenerateMutations(const PacketInfo& info);

} // namespace probecraft
