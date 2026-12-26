#pragma once
// Minimal HTTPS client for the Microsoft/Mojang auth and session APIs.

#include <string>
#include <utility>
#include <vector>

namespace probecraft {

struct HttpResponse {
    long status = 0;            // HTTP status code, 0 on transport failure
    std::string body;
    std::string error;          // non-empty on transport/setup failure
};

// Perform an HTTPS request.
HttpResponse HttpRequest(const std::string& method, const std::string& url,
                         const std::vector<std::pair<std::string, std::string>>& headers,
                         const std::string& body);

} // namespace probecraft
