#pragma once
// Minimal client for JaCoCo's TCP-server remote protocol.

#include <cstdint>
#include <string>
#include <unordered_set>

namespace probecraft {

class CoverageClient {
public:
    CoverageClient(std::string host, std::uint16_t port);
    ~CoverageClient();
    CoverageClient(const CoverageClient&) = delete;
    CoverageClient& operator=(const CoverageClient&) = delete;

    bool Connect(std::string& err);     // connect + JaCoCo header handshake
    void Close();

    // Dump cumulative coverage, fold into the tracked set.
    long long Sample(std::string& err);

    std::size_t TotalEdges() const { return covered_.size(); }
    void ResetTracking() { covered_.clear(); }

    // The set of probe keys covered in the current JVM session.
    const std::unordered_set<std::uint64_t>& Covered() const { return covered_; }

private:
    bool ReadFully(unsigned char* buf, std::size_t n);
    bool WriteFully(const unsigned char* buf, std::size_t n);
    bool ReadU8(unsigned& out);
    bool ReadBE16(unsigned& out);
    bool ReadBE64(std::uint64_t& out);
    bool ReadVarInt(unsigned& out);

    std::string host_;
    std::uint16_t port_;
    std::uintptr_t sock_;
    bool wsa_ = false;
    unsigned char version_[2]{0, 0};
    std::unordered_set<std::uint64_t> covered_;
};

} // namespace probecraft
