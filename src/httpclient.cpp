#include "httpclient.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

#include <string>

namespace probecraft {

namespace {

std::wstring Widen(const std::string& s)
{
    if (s.empty()) { return std::wstring(); }
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

struct Handle {
    HINTERNET h = nullptr;
    explicit Handle(HINTERNET x) : h(x) {}
    ~Handle() { if (h) { WinHttpCloseHandle(h); } }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    operator HINTERNET() const { return h; }
};

} // namespace

HttpResponse HttpRequest(const std::string& method, const std::string& url,
                         const std::vector<std::pair<std::string, std::string>>& headers,
                         const std::string& body)
{
    HttpResponse res;

    const std::wstring wurl = Widen(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host; uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 2047;
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) { res.error = "bad url"; return res; }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) { res.error = "only https is supported"; return res; }

    Handle session(WinHttpOpen(L"probecraft/1.0",
                               WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) { res.error = "WinHttpOpen failed"; return res; }

    Handle connect(WinHttpConnect(session, host, uc.nPort, 0));
    if (!connect) { res.error = "WinHttpConnect failed"; return res; }

    Handle request(WinHttpOpenRequest(connect, Widen(method).c_str(), path, nullptr,
                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                      WINHTTP_FLAG_SECURE));
    if (!request) { res.error = "WinHttpOpenRequest failed"; return res; }

    std::wstring hdr;
    for (const auto& [k, v] : headers) { hdr += Widen(k) + L": " + Widen(v) + L"\r\n"; }
    if (!hdr.empty()) {
        WinHttpAddRequestHeaders(request, hdr.c_str(), static_cast<DWORD>(-1L),
                                 WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
                            static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0)) {
        res.error = "WinHttpSendRequest failed (" + std::to_string(GetLastError()) + ")";
        return res;
    }
    if (!WinHttpReceiveResponse(request, nullptr)) {
        res.error = "WinHttpReceiveResponse failed (" + std::to_string(GetLastError()) + ")";
        return res;
    }

    DWORD code = 0, codelen = sizeof(code);
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &codelen, WINHTTP_NO_HEADER_INDEX);
    res.status = static_cast<long>(code);

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request, &avail)) { break; }
        if (avail == 0) { break; }
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request, chunk.data(), avail, &read)) { break; }
        chunk.resize(read);
        res.body += chunk;
        if (read == 0) { break; }
    }
    return res;
}

} // namespace probecraft

#else // non-Windows: the auth/HTTPS path is not built here

namespace probecraft {

HttpResponse HttpRequest(const std::string&, const std::string&,
                         const std::vector<std::pair<std::string, std::string>>&, const std::string&)
{
    HttpResponse res;
    res.error = "HTTPS client not implemented on this platform";
    return res;
}

} // namespace probecraft

#endif
