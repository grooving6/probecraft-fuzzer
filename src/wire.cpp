#include "wire.hpp"

#include <stdexcept>
#include <string>

#include <zlib.h>

#include <protocolCraft/BinaryReadWrite.hpp>
#include <protocolCraft/Packet.hpp>

using ProtocolCraft::ReadData;
using ProtocolCraft::WriteData;
using ProtocolCraft::VarInt;
using ProtocolCraft::ReadIterator;

namespace probecraft {

std::vector<unsigned char> ZlibCompress(const std::vector<unsigned char>& in)
{
    uLongf bound = compressBound(static_cast<uLong>(in.size()));
    std::vector<unsigned char> out(bound);
    const int rc = compress2(out.data(), &bound,
                             in.data(), static_cast<uLong>(in.size()),
                             Z_DEFAULT_COMPRESSION);
    if (rc != Z_OK) { throw std::runtime_error("zlib compress2 failed: " + std::to_string(rc)); }
    out.resize(bound);
    return out;
}

std::vector<unsigned char> ZlibDecompress(const unsigned char* in, std::size_t in_len, std::size_t expected_out)
{
    std::vector<unsigned char> out(expected_out);
    uLongf out_len = static_cast<uLongf>(expected_out);
    const int rc = uncompress(out.data(), &out_len, in, static_cast<uLong>(in_len));
    if (rc != Z_OK) { throw std::runtime_error("zlib uncompress failed: " + std::to_string(rc)); }
    out.resize(out_len);
    return out;
}

std::vector<unsigned char> FrameFromPayload(const std::vector<unsigned char>& payload, int compression_threshold)
{
    std::vector<unsigned char> content;
    if (compression_threshold > -1) {
        if (payload.size() < static_cast<std::size_t>(compression_threshold)) {
            content.push_back(0x00); // VarInt data_len = 0 -> uncompressed
            content.insert(content.end(), payload.begin(), payload.end());
        } else {
            const std::vector<unsigned char> compressed = ZlibCompress(payload);
            WriteData<VarInt>(static_cast<int>(payload.size()), content);
            content.insert(content.end(), compressed.begin(), compressed.end());
        }
    } else {
        content = payload;
    }

    std::vector<unsigned char> framed;
    WriteData<VarInt>(static_cast<int>(content.size()), framed);
    framed.insert(framed.end(), content.begin(), content.end());
    return framed;
}

std::vector<unsigned char> EncodePacket(const ProtocolCraft::Packet& pkt, int compression_threshold)
{
    std::vector<unsigned char> payload;
    pkt.Write(payload); // VarInt(id) ++ body
    return FrameFromPayload(payload, compression_threshold);
}

std::vector<unsigned char> BuildRawFrame(std::optional<int> packet_id,
                                         const std::vector<unsigned char>& bytes,
                                         int compression_threshold,
                                         bool raw_frame,
                                         bool no_compress,
                                         std::optional<int> length_override)
{
    std::vector<unsigned char> content;
    if (raw_frame) {
        content = bytes; // caller owns id + any data_length prefix
    } else {
        std::vector<unsigned char> payload;
        if (packet_id) { WriteData<VarInt>(*packet_id, payload); }
        payload.insert(payload.end(), bytes.begin(), bytes.end());

        if (compression_threshold > -1) {
            if (no_compress || payload.size() < static_cast<std::size_t>(compression_threshold)) {
                content.push_back(0x00); // VarInt data_len = 0 -> uncompressed
                content.insert(content.end(), payload.begin(), payload.end());
            } else {
                const std::vector<unsigned char> compressed = ZlibCompress(payload);
                WriteData<VarInt>(static_cast<int>(payload.size()), content);
                content.insert(content.end(), compressed.begin(), compressed.end());
            }
        } else {
            content = payload;
        }
    }

    std::vector<unsigned char> framed;
    WriteData<VarInt>(length_override ? *length_override : static_cast<int>(content.size()), framed);
    framed.insert(framed.end(), content.begin(), content.end());
    return framed;
}

std::optional<Frame> TryReadFrame(const std::vector<unsigned char>& buf, std::size_t& consumed, int compression_threshold)
{
    if (buf.empty()) { return std::nullopt; }

    ReadIterator it = buf.begin();
    std::size_t avail = buf.size();

    int frame_len = 0;
    try {
        frame_len = ReadData<VarInt>(it, avail); // may throw if the length VarInt is incomplete
    } catch (const std::exception&) {
        return std::nullopt; // not enough bytes for the length prefix yet
    }
    if (frame_len < 0) { throw std::runtime_error("negative frame length"); }

    const std::size_t prefix_len = buf.size() - avail;
    if (avail < static_cast<std::size_t>(frame_len)) { return std::nullopt; } // full frame not arrived

    // `it` now points at the first byte of the frame body; the frame is frame_len
    // bytes.
    std::size_t frame_remaining = static_cast<std::size_t>(frame_len);
    Frame out;

    if (compression_threshold > -1) {
        const int data_len = ReadData<VarInt>(it, frame_remaining);
        if (data_len != 0) {
            out.payload = ZlibDecompress(&(*it), frame_remaining, static_cast<std::size_t>(data_len));
        } else {
            out.payload.assign(it, it + static_cast<std::ptrdiff_t>(frame_remaining));
        }
    } else {
        out.payload.assign(it, it + static_cast<std::ptrdiff_t>(frame_remaining));
    }

    consumed = prefix_len + static_cast<std::size_t>(frame_len);
    return out;
}

} // namespace probecraft
