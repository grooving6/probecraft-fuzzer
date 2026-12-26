#include "pool.hpp"

#include <algorithm>
#include <chrono>

#include <protocolCraft/enums.hpp>

#include "connection.hpp"

namespace probecraft {

ConnectionPool::ConnectionPool(std::string host, std::uint16_t port, int capacity, int login_timeout_ms,
                               ProtocolCraft::ConnectionState target)
    : host_(std::move(host)), port_(port), capacity_(std::max(1, capacity)),
      login_timeout_ms_(login_timeout_ms), target_(target)
{
}

ConnectionPool::~ConnectionPool()
{
    Stop();
}

void ConnectionPool::Start()
{
    if (running_.exchange(true)) { return; }
    const int n = std::min(capacity_, 6);
    for (int i = 0; i < n; ++i) { workers_.emplace_back(&ConnectionPool::Worker, this); }
}

void ConnectionPool::Stop()
{
    if (!running_.exchange(false)) { return; }
    cv_slot_.notify_all();
    cv_ready_.notify_all();
    for (std::thread& t : workers_) {
        if (t.joinable()) { t.join(); }
    }
    workers_.clear();
    std::lock_guard<std::mutex> lk(m_);
    while (!ready_.empty()) { ready_.pop(); }
}

void ConnectionPool::Worker()
{
    while (running_.load()) {
        {
            std::unique_lock<std::mutex> lk(m_);
            cv_slot_.wait(lk, [&] {
                return !running_.load() || static_cast<int>(ready_.size()) + inflight_ < capacity_;
            });
            if (!running_.load()) { return; }
            ++inflight_;
        }

        auto c = std::make_unique<Connection>();
        std::string err;
        bool ok = false;
        const std::string user = "pb" + std::to_string(uname_counter_.fetch_add(1));
        if (c->Connect(host_, port_, err)) {
            const LoginResult r = c->DriveTo(target_, user, login_timeout_ms_);
            ok = r.success;
        }

        {
            std::lock_guard<std::mutex> lk(m_);
            --inflight_;
            if (ok && running_.load()) {
                ready_.push(std::move(c));
                cv_ready_.notify_one();
            }
        }
        if (!ok) {
            // Server down / booting / full: back off so we don't spin.
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        cv_slot_.notify_one();
    }
}

std::unique_ptr<Connection> ConnectionPool::Acquire(int timeout_ms)
{
    std::unique_lock<std::mutex> lk(m_);
    if (!cv_ready_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                            [&] { return !ready_.empty() || !running_.load(); })) {
        return nullptr;
    }
    if (ready_.empty()) { return nullptr; }
    std::unique_ptr<Connection> c = std::move(ready_.front());
    ready_.pop();
    cv_slot_.notify_one();
    return c;
}

int ConnectionPool::ReadyCount()
{
    std::lock_guard<std::mutex> lk(m_);
    return static_cast<int>(ready_.size());
}

} // namespace probecraft
