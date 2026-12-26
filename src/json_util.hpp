#pragma once
// Helpers for protocolCraft Json::Value trees.

#include <protocolCraft/Utilities/Json.hpp>

namespace probecraft {

// Recursively replace detailed-parsing wrappers {content,start_offset,end_offset} with
// their content.
inline ProtocolCraft::Json::Value SimplifyFieldTree(const ProtocolCraft::Json::Value& v)
{
    using ProtocolCraft::Json::Value;
    using ProtocolCraft::Json::Object;
    using ProtocolCraft::Json::Array;

    if (v.is_object()) {
        const Object& o = v.get_object();
        if (o.size() == 3 && o.count("content") && o.count("start_offset") && o.count("end_offset")) {
            return SimplifyFieldTree(o.at("content"));
        }
        Object out;
        for (const auto& kv : o) { out[kv.first] = SimplifyFieldTree(kv.second); }
        return Value(out);
    }
    if (v.is_array()) {
        Array out;
        for (const Value& e : v.get_array()) { out.push_back(SimplifyFieldTree(e)); }
        return Value(out);
    }
    return v;
}

} // namespace probecraft
