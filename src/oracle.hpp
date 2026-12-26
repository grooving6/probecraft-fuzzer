#pragma once
// Classifies one probe run into exactly one bucket, combining client-side signal
// (kick/disconnect reason, connection state) with server-side signal (process death,
// new log since the input, RSS/OOM, liveness).

#include <optional>
#include <string>
#include <vector>

namespace probecraft {

enum class Verdict {
    SilentlyIgnored,        // boring: parsed, no effect, no log
    CleanKick,              // boring: disconnected with a plain reason
    RejectedInput,          // boring: the frame/packet decoder rejected malformed
                            // bytes the normal way (a DecoderException whose cause is
                            // EOF/underflow/overflow/bad-id) — the pipeline working as
                            // designed, NOT a bug
    ServerException,        // interesting: a genuine throwable past/around the
                            // decoder (NPE, IllegalState, Encoder fault…)
    NettyDecoderException,  // very interesting: the DECODE path itself hit a genuine
                            // fault (NPE / NegativeArraySize / array-index /
                            // StackOverflow in a reader)
    Oom,                    // jackpot: OutOfMemoryError / runaway allocation
    ProcessDeath,           // jackpot: server process exited
    Livelock,               // jackpot: alive but unresponsive
    LoginFailed,            // could not reach the state to deliver the input
};

const char* VerdictName(Verdict v);
const char* VerdictInterest(Verdict v); // boring | interesting | very_interesting | jackpot | error
int VerdictExitCode(Verdict v);         // 0 | 10 | 11 | 20 | 2

struct OracleInput {
    bool login_success = false;
    bool disconnected = false;                 // received a Disconnect packet
    bool closed = false;                        // socket closed by peer
    std::optional<std::string> disconnect_reason;
    std::string new_server_log;                 // log appended since the input was sent
    bool process_alive = true;
    bool liveness_checked = false;
    bool liveness_ok = false;                   // a fresh status ping got a response
    long long rss_bytes = -1;                   // RSS sampled after the input
    long long rss_ceiling_bytes = -1;           // >0: RSS above this => runaway/OOM
    bool incomplete_frame_input = false;        // we declared a longer frame than we sent
};

struct OracleResult {
    Verdict verdict = Verdict::SilentlyIgnored;
    std::string rationale;
    std::vector<std::string> log_evidence;      // notable lines from new_server_log
    std::optional<std::string> exception_type;  // e.g. io.netty...DecoderException, java.lang.NullPointerException
    std::string signature;                      // stable key for crash dedup/triage
};

OracleResult Classify(const OracleInput& in);

} // namespace probecraft
