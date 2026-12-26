#pragma once
// Coerce a protocolCraft Json::Value into a packet field of arbitrary storage type T.

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <optional>
#include <string>
#include <tuple>
#include <type_traits>
#include <vector>

#include <protocolCraft/Utilities/Json.hpp>

namespace probecraft {

namespace detail {

template <class> struct is_optional : std::false_type {};
template <class U> struct is_optional<std::optional<U>> : std::true_type {};
template <class T> inline constexpr bool is_optional_v = is_optional<T>::value;

template <class> struct is_std_array_u8 : std::false_type {};
template <std::size_t N> struct is_std_array_u8<std::array<unsigned char, N>> : std::true_type {};
template <class T> inline constexpr bool is_std_array_u8_v = is_std_array_u8<T>::value;

template <class T> inline constexpr bool is_byte_vector_v = std::is_same_v<T, std::vector<unsigned char>>;

inline std::optional<std::vector<unsigned char>> ParseBytes(const ProtocolCraft::Json::Value& v)
{
    using ProtocolCraft::Json::Value;
    if (v.is_string()) {
        const std::string& s = const_cast<Value&>(v).get<std::string>();
        std::string hex;
        hex.reserve(s.size());
        for (char c : s) {
            if (c == '-' || c == ' ' || c == ':') { continue; }
            hex.push_back(c);
        }
        if (hex.size() % 2 != 0) { return std::nullopt; }
        std::vector<unsigned char> out;
        out.reserve(hex.size() / 2);
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') { return c - '0'; }
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
            return -1;
        };
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            const int hi = nib(hex[i]);
            const int lo = nib(hex[i + 1]);
            if (hi < 0 || lo < 0) { return std::nullopt; }
            out.push_back(static_cast<unsigned char>((hi << 4) | lo));
        }
        return out;
    }
    if (v.is_array()) {
        std::vector<unsigned char> out;
        for (const Value& e : const_cast<Value&>(v).get_array()) {
            if (!e.is_number()) { return std::nullopt; }
            out.push_back(static_cast<unsigned char>(const_cast<Value&>(e).get_number<long long>() & 0xFF));
        }
        return out;
    }
    return std::nullopt;
}

} // namespace detail

template <typename T>
bool AssignFromJson(T& ref, const ProtocolCraft::Json::Value& v)
{
    using ProtocolCraft::Json::Value;
    Value& nv = const_cast<Value&>(v); // get<>/get_number<> are non-const in protocolCraft

    if constexpr (std::is_same_v<T, bool>) {
        if (nv.is_bool()) { ref = nv.get<bool>(); return true; }
        if (nv.is_number()) { ref = nv.get_number<long long>() != 0; return true; }
        return false;
    } else if constexpr (std::is_same_v<T, std::string>) {
        if (!nv.is_string()) { return false; }
        ref = nv.get<std::string>();
        return true;
    } else if constexpr (std::is_enum_v<T>) {
        if (!nv.is_number()) { return false; }
        ref = static_cast<T>(nv.get_number<long long>());
        return true;
    } else if constexpr (std::is_arithmetic_v<T>) {
        if (nv.is_number()) { ref = nv.get_number<T>(); return true; }
        if (nv.is_bool()) { ref = static_cast<T>(nv.get<bool>()); return true; }
        return false;
    } else if constexpr (detail::is_optional_v<T>) {
        if (nv.is_null()) { ref = std::nullopt; return true; }
        typename T::value_type inner{};
        if (!AssignFromJson(inner, v)) { return false; }
        ref = std::move(inner);
        return true;
    } else if constexpr (detail::is_byte_vector_v<T>) {
        auto bytes = detail::ParseBytes(v);
        if (!bytes) { return false; }
        ref = std::move(*bytes);
        return true;
    } else if constexpr (detail::is_std_array_u8_v<T>) {
        auto bytes = detail::ParseBytes(v);
        if (!bytes || bytes->size() != std::tuple_size<T>::value) { return false; }
        std::copy(bytes->begin(), bytes->end(), ref.begin());
        return true;
    } else {
        (void)ref;
        return false; // unsupported type for flat override
    }
}

} // namespace probecraft
