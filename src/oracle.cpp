#include "oracle.hpp"

#include <cctype>
#include <sstream>

namespace probecraft {

const char* VerdictName(Verdict v)
{
    switch (v) {
    case Verdict::SilentlyIgnored:       return "silently_ignored";
    case Verdict::CleanKick:             return "clean_kick";
    case Verdict::RejectedInput:         return "rejected_input";
    case Verdict::ServerException:       return "server_exception";
    case Verdict::NettyDecoderException: return "netty_decoder_exception";
    case Verdict::Oom:                   return "oom";
    case Verdict::ProcessDeath:          return "process_death";
    case Verdict::Livelock:              return "livelock";
    case Verdict::LoginFailed:           return "login_failed";
    }
    return "unknown";
}

const char* VerdictInterest(Verdict v)
{
    switch (v) {
    case Verdict::SilentlyIgnored:
    case Verdict::CleanKick:
    case Verdict::RejectedInput:         return "boring";
    case Verdict::ServerException:       return "interesting";
    case Verdict::NettyDecoderException: return "very_interesting";
    case Verdict::Oom:
    case Verdict::ProcessDeath:
    case Verdict::Livelock:              return "jackpot";
    case Verdict::LoginFailed:           return "error";
    }
    return "error";
}

int VerdictExitCode(Verdict v)
{
    switch (v) {
    case Verdict::SilentlyIgnored:
    case Verdict::CleanKick:
    case Verdict::RejectedInput:         return 0;
    case Verdict::ServerException:       return 10;
    case Verdict::NettyDecoderException: return 11;
    case Verdict::Oom:
    case Verdict::ProcessDeath:
    case Verdict::Livelock:              return 20;
    case Verdict::LoginFailed:           return 2;
    }
    return 1;
}

namespace {

bool Contains(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

// Collect up to `max` notable lines (exceptions / stack frames / fatal markers).
std::vector<std::string> ExtractEvidence(const std::string& log, std::size_t max = 12)
{
    std::vector<std::string> out;
    std::istringstream ss(log);
    std::string line;
    while (std::getline(ss, line) && out.size() < max) {
        if (!line.empty() && line.back() == '\r') { line.pop_back(); }
        if (Contains(line, "Exception") || Contains(line, "\tat ") ||
            Contains(line, "Caused by") || Contains(line, "OutOfMemoryError") ||
            Contains(line, "ERROR]") || Contains(line, "FATAL")) {
            out.push_back(line);
        }
    }
    return out;
}

bool IsTokenChar(char c)
{
    return std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '$';
}

// First fully-qualified-ish Java throwable token (e.g. ...DecoderException,
// java.lang.NullPointerException) found in `s`.
std::optional<std::string> FindExceptionToken(const std::string& s)
{
    for (const char* kw : {"Exception", "Error"}) {
        const std::string key = kw;
        std::size_t pos = 0;
        while ((pos = s.find(key, pos)) != std::string::npos) {
            const std::size_t end = pos + key.size();
            std::size_t start = pos;
            while (start > 0 && IsTokenChar(s[start - 1])) { --start; }
            if (end - start > key.size()) { return s.substr(start, end - start); }
            pos = end;
        }
    }
    return std::nullopt;
}

// Top stack frame (class.method), stripped of the (File:line) suffix so the signature
// is stable across line numbers.
std::optional<std::string> TopFrame(const std::string& log)
{
    std::istringstream ss(log);
    std::string line;
    while (std::getline(ss, line)) {
        const std::size_t at = line.find("at ");
        if (at == std::string::npos) { continue; }
        if (at > 0 && line[at - 1] != '\t' && line[at - 1] != ' ') { continue; }
        std::string f = line.substr(at + 3);
        const std::size_t paren = f.find('(');
        if (paren != std::string::npos) { f = f.substr(0, paren); }
        while (!f.empty() && (f.back() == ' ' || f.back() == '\r')) { f.pop_back(); }
        if (!f.empty()) { return f; }
    }
    return std::nullopt;
}

// The packet a decoder failed on, e.g.
std::optional<std::string> DecodeTarget(const std::string& s)
{
    for (const char* p : {"serverbound/", "clientbound/"}) {
        const std::size_t pos = s.find(p);
        if (pos == std::string::npos) { continue; }
        std::size_t end = pos;
        while (end < s.size() && (IsTokenChar(s[end]) || s[end] == '/' || s[end] == ':' || s[end] == '-')) { ++end; }
        return s.substr(pos, end - pos);
    }
    return std::nullopt;
}

// "Programming-error" throwables: these mean the input got past framing and hit code
// that mishandled it (a genuine fault), as opposed to the frame/packet decoder
// correctly rejecting malformed bytes (EOF/underflow/overflow/bad-id).
const char* const kSuspicious[] = {
    "NullPointerException",
    "NegativeArraySizeException",
    "ArrayIndexOutOfBoundsException",
    "StringIndexOutOfBoundsException",
    "ClassCastException",
    "NumberFormatException",
    "ArithmeticException",
    "IllegalStateException",
    "IllegalArgumentException",
    "ConcurrentModificationException",
    "UnsupportedOperationException",
    "StackOverflowError",
    "AssertionError",
};

// The first genuine-fault throwable mentioned in `s`, if any.
std::optional<std::string> FindSuspicious(const std::string& s)
{
    std::size_t best = std::string::npos;
    const char* which = nullptr;
    for (const char* t : kSuspicious) {
        const std::size_t p = s.find(t);
        if (p != std::string::npos && p < best) { best = p; which = t; }
    }
    if (!which) { return std::nullopt; }
    // Recover the fully-qualified token around the match for a stable signature.
    std::size_t start = best;
    while (start > 0 && IsTokenChar(s[start - 1])) { --start; }
    std::size_t end = best;
    while (end < s.size() && IsTokenChar(s[end])) { ++end; }
    return s.substr(start, end - start);
}

// The signature is used as a JSON object key in the persistent crash DB, and
// protocolCraft's JSON writer does not escape object keys -- so a backslash, quote, or
// control char (e.g. a Windows path in an exception's top frame) would produce a file
// that cannot be re-parsed, silently wiping the DB on reload.
std::string JsonKeySafe(std::string s)
{
    for (char& c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (c == '\\' || c == '"' || u < 0x20) { c = '_'; }
    }
    return s;
}

} // namespace

OracleResult Classify(const OracleInput& in)
{
    OracleResult r;
    r.log_evidence = ExtractEvidence(in.new_server_log);

    const std::string& log = in.new_server_log;
    const std::string reason = in.disconnect_reason.value_or("");

    const bool log_oom = Contains(log, "OutOfMemoryError");
    const bool rss_over = (in.rss_ceiling_bytes > 0 && in.rss_bytes > in.rss_ceiling_bytes);
    const bool watchdog = Contains(log, "Watchdog") || Contains(log, "Can't keep up") ||
                          Contains(log, "Considering it to be crashed") ||
                          Contains(log, "single server tick took") || Contains(log, "running behind");
    const bool log_netty = Contains(log, "DecoderException");
    const bool reason_netty = Contains(reason, "DecoderException");
    const bool decoder_involved = log_netty || reason_netty;
    const bool has_server_trace = Contains(log, "\tat ") || Contains(log, "Caused by");

    // Does the evidence name a genuine-fault throwable (NPE, NegativeArraySize,
    // array-index, StackOverflow, …)?
    std::optional<std::string> suspicious = FindSuspicious(log);
    if (!suspicious) { suspicious = FindSuspicious(reason); }

    r.exception_type = FindExceptionToken(reason);
    if (!r.exception_type) { r.exception_type = FindExceptionToken(log); }

    if (!in.login_success) {
        r.verdict = Verdict::LoginFailed;
        r.rationale = "did not reach the target state to deliver the input";
        r.signature = "login_failed";
        return r;
    }

    if (watchdog) {
        r.verdict = Verdict::Livelock;
        r.rationale = "server watchdog / overload (tick hang)";
    } else if (!in.process_alive) {
        r.verdict = (log_oom || rss_over) ? Verdict::Oom : Verdict::ProcessDeath;
        r.rationale = (log_oom || rss_over) ? "server exited out of memory" : "server process exited after the input";
    } else if (log_oom || rss_over) {
        r.verdict = Verdict::Oom;
        r.rationale = log_oom ? "OutOfMemoryError logged (process still up)"
                              : "RSS exceeded the configured ceiling (runaway memory)";
    } else if (suspicious) {
        // A genuine-fault throwable reached the server.
        r.exception_type = suspicious;
        if (decoder_involved) {
            r.verdict = Verdict::NettyDecoderException;
            r.rationale = "decode path threw " + *suspicious + " (genuine fault, not a plain rejection)";
        } else {
            r.verdict = Verdict::ServerException;
            r.rationale = "server logged " + *suspicious;
        }
    } else if (decoder_involved) {
        // A DecoderException with no genuine-fault cause: the frame/packet decoder
        // rejected malformed bytes the normal way.
        r.verdict = Verdict::RejectedInput;
        r.rationale = "malformed input rejected by the packet/frame decoder (expected)";
    } else if (has_server_trace) {
        // A server-side stack trace we could not type (e.g.
        r.verdict = Verdict::ServerException;
        r.rationale = r.exception_type ? ("server logged " + *r.exception_type)
                                       : "server logged an exception / stack trace";
    } else if (in.incomplete_frame_input) {
        // We declared a longer frame than we sent: Netty buffers, waiting for bytes
        // that never arrive.
        if (in.liveness_checked && !in.liveness_ok) {
            r.verdict = Verdict::Livelock;
            r.rationale = "over-declared frame left the server unresponsive (resource held while buffering)";
        } else {
            r.verdict = Verdict::SilentlyIgnored;
            r.rationale = "over-declared frame buffered by the frame decoder; server healthy";
        }
    } else if (in.liveness_checked && !in.liveness_ok && !in.disconnected && !in.closed) {
        r.verdict = Verdict::Livelock;
        r.rationale = "process alive but a fresh status ping got no response";
    } else if (in.disconnected || in.closed) {
        r.verdict = Verdict::CleanKick;
        r.rationale = in.disconnected ? "disconnected with a plain reason, no exception"
                                      : "connection closed, no exception";
    } else {
        r.verdict = Verdict::SilentlyIgnored;
        r.rationale = "connection survived; no server-side reaction observed";
    }

    // Dedup signature: group identical crashes, separate distinct ones.
    switch (r.verdict) {
    case Verdict::NettyDecoderException: {
        // A genuine decode-path fault: key on the fault type + where it surfaced so
        // distinct bugs stay distinct and the same bug on one packet collapses.
        const std::string where = DecodeTarget(reason + "\n" + log).value_or(TopFrame(log).value_or("?"));
        r.signature = "decode-fault:" + r.exception_type.value_or("?") + "@" + where;
        break;
    }
    case Verdict::RejectedInput:
        // Benign per-packet rejection; one bucket per packet keeps counts legible.
        r.signature = "rejected:" + DecodeTarget(reason + "\n" + log).value_or("frame");
        break;
    case Verdict::ServerException: {
        const auto tf = TopFrame(log);
        r.signature = r.exception_type.value_or("exception") + (tf ? "@" + *tf : "");
        break;
    }
    case Verdict::Oom:         r.signature = "oom"; break;
    case Verdict::Livelock:    r.signature = watchdog ? "livelock:watchdog" : "livelock:unresponsive"; break;
    case Verdict::ProcessDeath:r.signature = "process_death"; break;
    default:                   r.signature = VerdictName(r.verdict); break;
    }
    r.signature = JsonKeySafe(r.signature);
    return r;
}

} // namespace probecraft
