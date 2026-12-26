#include "clientparse.hpp"

#include <exception>
#include <new>

#include <protocolCraft/BinaryReadWrite.hpp>
#include <protocolCraft/Handler.hpp>        // pulls AllPackets (all packet classes)
#include <protocolCraft/Packet.hpp>
#include <protocolCraft/PacketFactory.hpp>

#ifdef _WIN32
#include <excpt.h>
#include <malloc.h>  // _resetstkoflw
#endif

using ProtocolCraft::ReadData;
using ProtocolCraft::VarInt;
using ProtocolCraft::ReadIterator;
using ProtocolCraft::Packet;
using ProtocolCraft::CreateClientboundPacket;

namespace probecraft {

const char* ParseResultName(ParseResult r)
{
    switch (r) {
    case ParseResult::Parsed:        return "parsed";
    case ParseResult::LeftoverBytes: return "leftover_bytes";
    case ParseResult::Rejected:      return "rejected";
    case ParseResult::BadAlloc:      return "bad_alloc";
    case ParseResult::NativeCrash:   return "native_crash";
    }
    return "unknown";
}

const char* ParseResultInterest(ParseResult r)
{
    switch (r) {
    case ParseResult::Parsed:
    case ParseResult::LeftoverBytes:
    case ParseResult::Rejected:      return "boring";
    case ParseResult::BadAlloc:      return "interesting"; // allocation DoS from a declared size
    case ParseResult::NativeCrash:   return "jackpot";     // memory-safety bug in the decoder
    }
    return "boring";
}

namespace {

// The actual decode.
int DoParse(ProtocolCraft::ConnectionState state,
            const std::vector<unsigned char>* content, ParseOutcome* out) noexcept
{
    try {
        ReadIterator it = content->begin();
        std::size_t len = content->size();
        int id = ReadData<VarInt>(it, len);              // may throw on a bad VarInt
        std::shared_ptr<Packet> pkt = CreateClientboundPacket(state, id);
        if (!pkt) {
            out->result = ParseResult::Rejected;
            out->packet_name = "<unknown id>";
            out->error = "no clientbound packet for id/state";
            return 0;
        }
        out->packet_name = std::string(pkt->GetName());
        pkt->Read(it, len);                               // the body parse under test
        out->leftover = len;
        out->result = (len == 0) ? ParseResult::Parsed : ParseResult::LeftoverBytes;
    } catch (const std::bad_alloc&) {
        out->result = ParseResult::BadAlloc;
        out->error = "std::bad_alloc";
    } catch (const std::exception& e) {
        out->result = ParseResult::Rejected;
        out->error = e.what();
    } catch (...) {
        out->result = ParseResult::Rejected;
        out->error = "non-standard C++ exception";
    }
    return 0;
}

#ifdef _WIN32
// SEH wrapper.
int SehParse(ProtocolCraft::ConnectionState state,
             const std::vector<unsigned char>* content, ParseOutcome* out,
             unsigned long* code) noexcept
{
    __try {
        return DoParse(state, content, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *code = static_cast<unsigned long>(GetExceptionCode());
        if (*code == 0xC00000FDul) { _resetstkoflw(); } // stack overflow: restore guard page
        return 1;
    }
}
#endif

} // namespace

ParseOutcome ParseClientbound(ProtocolCraft::ConnectionState state,
                              const std::vector<unsigned char>& content)
{
    ParseOutcome out;
#ifdef _WIN32
    unsigned long code = 0;
    if (SehParse(state, &content, &out, &code) != 0) {
        out.result = ParseResult::NativeCrash;
        out.seh_code = code;
        out.error = (code == 0xC0000005ul) ? "access violation"
                  : (code == 0xC00000FDul) ? "stack overflow"
                  : "native exception";
    }
#else
    // POSIX: no SEH; a native fault would terminate the process.
    DoParse(state, &content, &out);
#endif
    return out;
}

} // namespace probecraft
