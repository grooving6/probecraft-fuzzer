#pragma once
// Compile-time type name extraction, no RTTI, no codegen.

#include <cstddef>
#include <string_view>

namespace probecraft {

template <typename T>
constexpr std::string_view wrapped_type_name()
{
#if defined(_MSC_VER)
    return __FUNCSIG__;
#elif defined(__clang__) || defined(__GNUC__)
    return __PRETTY_FUNCTION__;
#else
#error "probecraft::type_name: unsupported compiler"
#endif
}

constexpr std::size_t type_name_prefix_len()
{
    return wrapped_type_name<void>().find("void");
}

constexpr std::size_t type_name_suffix_len()
{
    const std::string_view probe = wrapped_type_name<void>();
    return probe.size() - type_name_prefix_len() - std::string_view("void").size();
}

// Fully-qualified, possibly with a "class "/"struct " keyword (MSVC).
template <typename T>
constexpr std::string_view type_name_qualified()
{
    const std::string_view w = wrapped_type_name<T>();
    return w.substr(type_name_prefix_len(), w.size() - type_name_prefix_len() - type_name_suffix_len());
}

// Bare class name: keyword and namespace qualifiers stripped.
template <typename T>
constexpr std::string_view type_name()
{
    std::string_view s = type_name_qualified<T>();

    constexpr std::string_view kw_class = "class ";
    constexpr std::string_view kw_struct = "struct ";
    constexpr std::string_view kw_enum = "enum ";
    if (s.substr(0, kw_class.size()) == kw_class) { s.remove_prefix(kw_class.size()); }
    else if (s.substr(0, kw_struct.size()) == kw_struct) { s.remove_prefix(kw_struct.size()); }
    else if (s.substr(0, kw_enum.size()) == kw_enum) { s.remove_prefix(kw_enum.size()); }

    const std::size_t ns = s.rfind("::");
    if (ns != std::string_view::npos) { s.remove_prefix(ns + 2); }
    return s;
}

} // namespace probecraft
