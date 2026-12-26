#pragma once
// A pool of pre-authenticated connections held in Play.

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#include <protocolCraft/enums.hpp>

namespace probecraft {

class Connection;

class ConnectionPool {
public:
    ConnectionPool(std::string host, std::uint16_t port, int capacity, int login_timeout_ms,
                   ProtocolCraft::ConnectionState target = ProtocolCraft::ConnectionState::Play);
    ~ConnectionPool();
    ConnectionPool(const ConnectionPool&) = delete;
    ConnectionPool& operator=(const ConnectionPool&) = delete;

    void Start();
    void Stop();

    // Block up to timeout_ms for a pre-authenticated (in Play) connection.
    std::unique_ptr<Connection> Acquire(int timeout_ms);

    int ReadyCount();

private:
    void Worker();

    const std::string host_;
    const std::uint16_t port_;
    const int capacity_;
    const int login_timeout_ms_;
    const ProtocolCraft::ConnectionState target_;

    std::mutex m_;
    std::condition_variable cv_ready_;
    std::condition_variable cv_slot_;
    std::queue<std::unique_ptr<Connection>> ready_;
    int inflight_ = 0;

    std::atomic<bool> running_{false};
    std::atomic<int> uname_counter_{0};
    std::vector<std::thread> workers_;
};

} // namespace probecraft
