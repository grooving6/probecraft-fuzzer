#pragma once
// Owns a Minecraft server subprocess: launch, wait-for-ready, tail its log, sample RSS,
// detect death, and stop it.

#include <cstdint>
#include <string>

namespace probecraft {

class Supervisor {
public:
    Supervisor() = default;
    ~Supervisor();
    Supervisor(const Supervisor&) = delete;
    Supervisor& operator=(const Supervisor&) = delete;

    // Launch: java_exe -Xmx<xmx> -jar server.jar nogui, cwd = server_dir, stdout+stderr
    // -> server_dir/console.log (truncated).
    bool Start(const std::string& server_dir, const std::string& java_exe,
               const std::string& xmx, std::string& err,
               const std::string& extra_jvm_args = "");

    // Poll the log until "Done (" appears, the process dies, or timeout.
    bool WaitForReady(int timeout_ms);

    bool IsAlive();
    long long RssBytes();          // working set size, or -1 if unknown
    long long LogSize();           // current console.log size (a tail mark)
    std::string LogSince(long long offset); // bytes appended since offset

    void Stop();
    unsigned long Pid() const { return pid_; }

private:
    void* hproc_ = nullptr; // HANDLE (Windows); unused on POSIX
    unsigned long pid_ = 0;
    bool exited_ = false;   // POSIX: child reaped
    std::string log_path_;
};

} // namespace probecraft
