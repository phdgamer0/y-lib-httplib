// small helpers shared by the Http and Socket libraries
#pragma once
#include "ymmlib.hpp"

inline Value dictOf(const std::vector<std::pair<std::string, Value>> &kv) {
	std::unordered_map<Value, Value, ValueHash, ValueEqual> items;
	for (const auto &p : kv)
		items[Value::String(p.first)] = p.second;
	return Value::Dict(items);
}
// a str argument is its bytes; a list[int] is bytes
inline std::string dataOf(const Value &v, const std::string &fn, int l, int c) {
	return v.type == ValueType::STRING ? v.asString() : ymmlib::bytesOf(v, fn, l, c);
}
