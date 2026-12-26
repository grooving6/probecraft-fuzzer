#include "coverage.hpp"

#include <string>

#include "netcompat.hpp"

namespace probecraft {

namespace {
// JaCoCo block/stream constants (org.jacoco.core.data / runtime).
constexpr unsigned char BLOCK_HEADER = 0x01;
constexpr unsigned char BLOCK_SESSIONINFO = 0x10;
constexpr unsigned char BLOCK_EXECUTIONDATA = 0x11;
constexpr unsigned char BLOCK_CMDOK = 0x20;
constexpr unsigned char BLOCK_CMDDUMP = 0x40;
constexpr unsigned char MAGIC_HI = 0xC0, MAGIC_LO = 0xC0;
} // namespace

CoverageClient::CoverageClient(std::string host, std::uint16_t port)
    : host_(std::move(host)), port_(port), sock_(static_cast<std::uintptr_t>(kInvalidSocket))
{
    if (NetStartup()) { wsa_ = true; }
}

CoverageClient::~CoverageClient()
{
    Close();
    if (wsa_) { NetCleanup(); }
}

void CoverageClient::Close()
{
    if (sock_ != static_cast<std::uintptr_t>(kInvalidSocket)) {
        SockClose(static_cast<socket_t>(sock_));
        sock_ = static_cast<std::uintptr_t>(kInvalidSocket);
    }
}

bool CoverageClient::ReadFully(unsigned char* buf, std::size_t n)
{
    std::size_t got = 0;
    while (got < n) {
        const int r = recv(static_cast<socket_t>(sock_), reinterpret_cast<char*>(buf + got),
                           static_cast<int>(n - got), 0);
        if (r <= 0) { return false; }
        got += static_cast<std::size_t>(r);
    }
    return true;
}

bool CoverageClient::WriteFully(const unsigned char* buf, std::size_t n)
{
    std::size_t sent = 0;
    while (sent < n) {
        const int r = send(static_cast<socket_t>(sock_), reinterpret_cast<const char*>(buf + sent),
                           static_cast<int>(n - sent), 0);
        if (r == SOCKET_ERROR) { return false; }
        sent += static_cast<std::size_t>(r);
    }
    return true;
}

bool CoverageClient::ReadU8(unsigned& out)
{
    unsigned char b;
    if (!ReadFully(&b, 1)) { return false; }
    out = b;
    return true;
}

bool CoverageClient::ReadBE16(unsigned& out)
{
    unsigned char b[2];
    if (!ReadFully(b, 2)) { return false; }
    out = (static_cast<unsigned>(b[0]) << 8) | b[1];
    return true;
}

bool CoverageClient::ReadBE64(std::uint64_t& out)
{
    unsigned char b[8];
    if (!ReadFully(b, 8)) { return false; }
    out = 0;
    for (int i = 0; i < 8; ++i) { out = (out << 8) | b[i]; }
    return true;
}

// CompactDataInput varint: 7-bit groups, low first, high bit = continuation.
bool CoverageClient::ReadVarInt(unsigned& out)
{
    out = 0;
    int shift = 0;
    while (shift < 35) {
        unsigned b;
        if (!ReadU8(b)) { return false; }
        out |= (b & 0x7F) << shift;
        if ((b & 0x80) == 0) { return true; }
        shift += 7;
    }
    return false;
}

bool CoverageClient::Connect(std::string& err)
{
    if (!wsa_) { err = "WSAStartup failed"; return false; }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string ps = std::to_string(port_);
    if (getaddrinfo(host_.c_str(), ps.c_str(), &hints, &res) != 0 || !res) {
        err = "coverage getaddrinfo failed";
        return false;
    }
    socket_t s = kInvalidSocket;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == kInvalidSocket) { continue; }
        if (connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) { break; }
        SockClose(s);
        s = kInvalidSocket;
    }
    freeaddrinfo(res);
    if (s == kInvalidSocket) {
        err = "coverage connect failed to " + host_ + ":" + ps;
        return false;
    }
    sock_ = static_cast<std::uintptr_t>(s);

    // Agent sends its header on connect: BLOCK_HEADER, magic (2), version (2).
    unsigned char hdr[5];
    if (!ReadFully(hdr, 5) || hdr[0] != BLOCK_HEADER) { err = "bad JaCoCo header"; Close(); return false; }
    version_[0] = hdr[3];
    version_[1] = hdr[4];

    // We must send a matching header before commands (agent's reader expects it).
    const unsigned char our_hdr[5] = {BLOCK_HEADER, MAGIC_HI, MAGIC_LO, version_[0], version_[1]};
    if (!WriteFully(our_hdr, 5)) { err = "coverage header write failed"; Close(); return false; }
    return true;
}

long long CoverageClient::Sample(std::string& err)
{
    if (sock_ == static_cast<std::uintptr_t>(kInvalidSocket)) { err = "coverage not connected"; return -1; }

    // Dump command: BLOCK_CMDDUMP, dump=true, reset=false (cumulative).
    const unsigned char cmd[3] = {BLOCK_CMDDUMP, 1, 0};
    if (!WriteFully(cmd, 3)) { err = "coverage dump write failed"; return -1; }

    long long new_edges = 0;
    while (true) {
        unsigned block;
        if (!ReadU8(block)) { err = "coverage stream ended"; return -1; }

        if (block == BLOCK_CMDOK) {
            break;
        } else if (block == BLOCK_SESSIONINFO) {
            unsigned len;
            if (!ReadBE16(len)) { err = "sessioninfo len"; return -1; }
            std::string skip(len, '\0');
            if (len && !ReadFully(reinterpret_cast<unsigned char*>(skip.data()), len)) { err = "sessioninfo id"; return -1; }
            std::uint64_t t;
            if (!ReadBE64(t) || !ReadBE64(t)) { err = "sessioninfo times"; return -1; } // start, dump
        } else if (block == BLOCK_EXECUTIONDATA) {
            std::uint64_t class_id;
            if (!ReadBE64(class_id)) { err = "execdata classid"; return -1; }
            unsigned nlen;
            if (!ReadBE16(nlen)) { err = "execdata namelen"; return -1; }
            std::string name(nlen, '\0');
            if (nlen && !ReadFully(reinterpret_cast<unsigned char*>(name.data()), nlen)) { err = "execdata name"; return -1; }
            unsigned probes;
            if (!ReadVarInt(probes)) { err = "execdata probelen"; return -1; }
            const unsigned nbytes = (probes + 7) / 8;
            std::string bits(nbytes, '\0');
            if (nbytes && !ReadFully(reinterpret_cast<unsigned char*>(bits.data()), nbytes)) { err = "execdata probes"; return -1; }
            for (unsigned i = 0; i < probes; ++i) {
                if ((static_cast<unsigned char>(bits[i / 8]) >> (i % 8)) & 1u) {
                    const std::uint64_t key = (class_id * 1099511628211ull) ^ i;
                    if (covered_.insert(key).second) { ++new_edges; }
                }
            }
        } else if (block == BLOCK_HEADER) {
            unsigned char rest[4];
            if (!ReadFully(rest, 4)) { err = "stray header"; return -1; }
        } else {
            err = "unknown JaCoCo block 0x" + std::to_string(block);
            return -1;
        }
    }
    return new_edges;
}

} // namespace probecraft
