#include "nbt.hpp"

namespace probecraft {

namespace {

constexpr unsigned char TAG_End = 0x00;
constexpr unsigned char TAG_ByteArray = 0x07;
constexpr unsigned char TAG_String = 0x08;
constexpr unsigned char TAG_List = 0x09;
constexpr unsigned char TAG_Compound = 0x0A;
constexpr unsigned char TAG_IntArray = 0x0B;

void PushBE32(std::vector<unsigned char>& b, std::int32_t v)
{
    b.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
    b.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
    b.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    b.push_back(static_cast<unsigned char>(v & 0xFF));
}

// A named entry header inside a compound: tag type + 2-byte-BE name length + name.
void Entry(std::vector<unsigned char>& b, unsigned char type)
{
    b.push_back(type);
    b.push_back(0x00);
    b.push_back(0x01);
    b.push_back('a'); // name "a"
}

} // namespace

std::vector<unsigned char> NbtDeepNesting(int depth)
{
    std::vector<unsigned char> b;
    b.push_back(TAG_Compound); // nameless network-NBT root
    for (int i = 0; i < depth; ++i) { Entry(b, TAG_Compound); }
    for (int i = 0; i < depth + 1; ++i) { b.push_back(TAG_End); }
    return b;
}

std::vector<unsigned char> NbtHugeByteArray(std::int32_t len)
{
    std::vector<unsigned char> b;
    b.push_back(TAG_Compound);
    Entry(b, TAG_ByteArray);
    PushBE32(b, len); // claimed length, no payload follows
    return b;
}

std::vector<unsigned char> NbtHugeIntArray(std::int32_t len)
{
    std::vector<unsigned char> b;
    b.push_back(TAG_Compound);
    Entry(b, TAG_IntArray);
    PushBE32(b, len);
    return b;
}

std::vector<unsigned char> NbtHugeList(std::int32_t count)
{
    std::vector<unsigned char> b;
    b.push_back(TAG_Compound);
    Entry(b, TAG_List);
    b.push_back(0x01); // element type = Byte
    PushBE32(b, count);
    return b;
}

std::vector<unsigned char> NbtHugeString(int len)
{
    std::vector<unsigned char> b;
    b.push_back(TAG_Compound);
    Entry(b, TAG_String);
    b.push_back(static_cast<unsigned char>((len >> 8) & 0xFF)); // 2-byte-BE length
    b.push_back(static_cast<unsigned char>(len & 0xFF));
    return b;
}

} // namespace probecraft
