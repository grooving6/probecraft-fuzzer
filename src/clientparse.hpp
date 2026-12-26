#pragma once
// In-process fuzzing of protocolCraft's CLIENTBOUND decoder -- the parser our harness
// and the whole botcraft client family rely on.

#include <cstdint>
#include <string>
#include <vector>

#include <protocolCraft/enums.hpp>

namespace probecraft {

enum class ParseResult {
    Parsed,        // decoded cleanly, whole body consumed (boring)
    LeftoverBytes, // decoded but left trailing bytes unread (parser under-read)
    Rejected,      // threw a std::exception -- the decoder rejecting bad input (boring)
    BadAlloc,      // std::bad_alloc -- an attacker-controlled size tried a huge allocation
    NativeCrash,   // SEH: access violation / stack overflow -- a real memory-safety bug
};

const char* ParseResultName(ParseResult r);
const char* ParseResultInterest(ParseResult r); // boring | interesting | jackpot

struct ParseOutcome {
    ParseResult result = ParseResult::Rejected;
    std::string packet_name;        // resolved name, or "<unknown id>"
    std::string error;              // exception message / SEH description
    unsigned long seh_code = 0;     // SEH exception code on NativeCrash
    std::size_t leftover = 0;       // unread bytes on LeftoverBytes
};

// Parse `content` (= VarInt(packet id) ++ body) as a clientbound packet in the given
// state, catching C++ and (on Windows) native exceptions.
ParseOutcome ParseClientbound(ProtocolCraft::ConnectionState state,
                              const std::vector<unsigned char>& content);

} // namespace probecraft
