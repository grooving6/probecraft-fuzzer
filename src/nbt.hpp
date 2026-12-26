#pragma once
// Pathological NBT payloads (network NBT: nameless root compound, big-endian lengths).

#include <cstdint>
#include <vector>

namespace probecraft {

// `depth` nested compounds then matching End tags (deep but well-formed): probes the
// parser's recursion/depth limit.
std::vector<unsigned char> NbtDeepNesting(int depth);

// A tag whose declared length/count is huge but with little/no payload: probes
// allocation guards (the classic "NBT bomb").
std::vector<unsigned char> NbtHugeByteArray(std::int32_t len);
std::vector<unsigned char> NbtHugeIntArray(std::int32_t len);
std::vector<unsigned char> NbtHugeList(std::int32_t count);
std::vector<unsigned char> NbtHugeString(int len);

} // namespace probecraft
