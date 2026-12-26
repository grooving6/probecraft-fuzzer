#pragma once
// Minecraft packet framing: length prefix, optional zlib compression, packet id.
// Mirrors the encode/decode in SniffCraft's MinecraftProxy (PacketToBytes /
// ProcessData) but is our own implementation. Minecraft post-login compression is zlib
// format (not gzip), so we use zlib compress2/uncompress directly.

#include <cstddef>
#include <optional>
#include <vector>

namespace ProtocolCraft { class Packet; }

namespace probecraft {

std::vector<unsigned char> ZlibCompress(const std::vector<unsigned char>& in);
std::vector<unsigned char> ZlibDecompress(const unsigned char* in, std::size_t in_len, std::size_t expected_out);

// Wrap an already-serialized payload (id ++ body) into a complete frame.
std::vector<unsigned char> FrameFromPayload(const std::vector<unsigned char>& payload, int compression_threshold);

// Serialize a packet (Packet::Write -> id ++ body) and frame it.
std::vector<unsigned char> EncodePacket(const ProtocolCraft::Packet& pkt, int compression_threshold);

// Build a frame from literal bytes, bypassing the serializer.
std::vector<unsigned char> BuildRawFrame(std::optional<int> packet_id,
                                         const std::vector<unsigned char>& bytes,
                                         int compression_threshold,
                                         bool raw_frame,
                                         bool no_compress,
                                         std::optional<int> length_override);

// Decoded frame payload == id ++ body (decompressed).
struct Frame { std::vector<unsigned char> payload; };

// Extract one complete frame from the front of `buf`.
std::optional<Frame> TryReadFrame(const std::vector<unsigned char>& buf, std::size_t& consumed, int compression_threshold);

} // namespace probecraft
