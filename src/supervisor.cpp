#include "supervisor.hpp"

#include <algorithm>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#pragma comment(lib, "Psapi.lib")

#else // POSIX

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#endif

namespace probecraft {

Supervisor::~Supervisor()
{
    Stop();
}

// Platform-agnostic: poll the server log for the "Done (" ready line.
bool Supervisor::WaitForReady(int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    long long from = 0;
    std::string acc;
    while (std::chrono::steady_clock::now() < deadline) {
        acc += LogSince(from);
        from = LogSize();
        if (acc.find("Done (") != std::string::npos) { return true; }
        if (!IsAlive()) { return false; }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return acc.find("Done (") != std::string::npos;
}

#ifdef _WIN32

bool Supervisor::Start(const std::string& server_dir, const std::string& java_exe,
                       const std::string& xmx, std::string& err, const std::string& extra_jvm_args)
{
    log_path_ = server_dir + "\\console.log";

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE log = CreateFileA(log_path_.c_str(), GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (log == INVALID_HANDLE_VALUE) { err = "could not create log file " + log_path_; return false; }

    std::string cmd = "\"" + java_exe + "\" ";
    if (!extra_jvm_args.empty()) { cmd += extra_jvm_args + " "; }
    cmd += "-Xmx" + xmx + " -jar server.jar nogui";
    std::vector<char> cmd_mut(cmd.begin(), cmd.end());
    cmd_mut.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = log;
    si.hStdError = log;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessA(nullptr, cmd_mut.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, server_dir.c_str(), &si, &pi);
    CloseHandle(log);
    if (!ok) { err = "CreateProcess failed (" + std::to_string(GetLastError()) + ") for: " + cmd; return false; }
    CloseHandle(pi.hThread);
    hproc_ = pi.hProcess;
    pid_ = pi.dwProcessId;
    return true;
}

bool Supervisor::IsAlive()
{
    if (hproc_ == nullptr) { return false; }
    return WaitForSingleObject(static_cast<HANDLE>(hproc_), 0) == WAIT_TIMEOUT;
}

long long Supervisor::RssBytes()
{
    if (hproc_ == nullptr) { return -1; }
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(static_cast<HANDLE>(hproc_), &pmc, sizeof(pmc))) {
        return static_cast<long long>(pmc.WorkingSetSize);
    }
    return -1;
}

long long Supervisor::LogSize()
{
    HANDLE h = CreateFileA(log_path_.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { return 0; }
    LARGE_INTEGER sz{};
    const BOOL ok = GetFileSizeEx(h, &sz);
    CloseHandle(h);
    return ok ? static_cast<long long>(sz.QuadPart) : 0;
}

std::string Supervisor::LogSince(long long offset)
{
    HANDLE h = CreateFileA(log_path_.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { return {}; }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= offset) { CloseHandle(h); return {}; }
    LARGE_INTEGER pos{};
    pos.QuadPart = offset;
    SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    std::string out;
    const long long remaining = static_cast<long long>(sz.QuadPart) - offset;
    out.resize(static_cast<size_t>(remaining));
    DWORD read_total = 0;
    while (read_total < remaining) {
        DWORD got = 0;
        const DWORD want = static_cast<DWORD>(std::min<long long>(remaining - read_total, 1 << 20));
        if (!ReadFile(h, out.data() + read_total, want, &got, nullptr) || got == 0) { break; }
        read_total += got;
    }
    out.resize(read_total);
    CloseHandle(h);
    return out;
}

void Supervisor::Stop()
{
    if (hproc_ == nullptr) { return; }
    HANDLE h = static_cast<HANDLE>(hproc_);
    if (WaitForSingleObject(h, 0) == WAIT_TIMEOUT) {
        TerminateProcess(h, 0);
        WaitForSingleObject(h, 5000);
    }
    CloseHandle(h);
    hproc_ = nullptr;
}

#else // ===== POSIX =====

bool Supervisor::Start(const std::string& server_dir, const std::string& java_exe,
                       const std::string& xmx, std::string& err, const std::string& extra_jvm_args)
{
    log_path_ = server_dir + "/console.log";

    std::vector<std::string> argv_s;
    argv_s.push_back(java_exe.empty() ? "java" : java_exe);
    { std::istringstream iss(extra_jvm_args); std::string t; while (iss >> t) { argv_s.push_back(t); } }
    argv_s.push_back("-Xmx" + xmx);
    argv_s.push_back("-jar");
    argv_s.push_back("server.jar");
    argv_s.push_back("nogui");

    std::vector<char*> argv;
    for (std::string& s : argv_s) { argv.push_back(const_cast<char*>(s.c_str())); }
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid < 0) { err = "fork failed"; return false; }
    if (pid == 0) {
        const int fd = open(log_path_.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (fd >= 0) { dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO); close(fd); }
        if (chdir(server_dir.c_str()) != 0) { _exit(127); }
        execvp(argv[0], argv.data());
        _exit(127);
    }
    pid_ = static_cast<unsigned long>(pid);
    exited_ = false;
    return true;
}

bool Supervisor::IsAlive()
{
    if (pid_ == 0 || exited_) { return false; }
    int st = 0;
    const pid_t r = waitpid(static_cast<pid_t>(pid_), &st, WNOHANG);
    if (r == 0) { return true; }   // still running
    exited_ = true;                // reaped (or error): treat as gone
    return false;
}

long long Supervisor::RssBytes()
{
    if (pid_ == 0) { return -1; }
    std::ifstream f("/proc/" + std::to_string(pid_) + "/statm");
    long long total = 0, resident = 0;
    if (f >> total >> resident) { return resident * static_cast<long long>(sysconf(_SC_PAGESIZE)); }
    return -1;
}

long long Supervisor::LogSize()
{
    struct stat st{};
    if (stat(log_path_.c_str(), &st) == 0) { return static_cast<long long>(st.st_size); }
    return 0;
}

std::string Supervisor::LogSince(long long offset)
{
    std::ifstream f(log_path_, std::ios::binary);
    if (!f) { return {}; }
    f.seekg(0, std::ios::end);
    const long long sz = static_cast<long long>(f.tellg());
    if (sz <= offset) { return {}; }
    f.seekg(offset, std::ios::beg);
    std::string out(static_cast<std::size_t>(sz - offset), '\0');
    f.read(out.data(), sz - offset);
    out.resize(static_cast<std::size_t>(f.gcount()));
    return out;
}

void Supervisor::Stop()
{
    if (pid_ == 0) { return; }
    const pid_t pid = static_cast<pid_t>(pid_);
    if (!exited_) {
        kill(pid, SIGTERM);
        for (int i = 0; i < 50; ++i) {
            int st = 0;
            if (waitpid(pid, &st, WNOHANG) != 0) { exited_ = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (!exited_) { kill(pid, SIGKILL); waitpid(pid, nullptr, 0); exited_ = true; }
    }
    pid_ = 0;
}

#endif

} // namespace probecraft
