// small helpers shared by the Http and Socket libraries
#pragma once
#include "ymmlib.hpp"
#include <algorithm>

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
inline std::string lowerStr(std::string s) {
	for (char &ch : s)
		ch = (char)tolower((unsigned char)ch);
	return s;
}
inline std::string upperStr(std::string s) {
	for (char &ch : s)
		ch = (char)toupper((unsigned char)ch);
	return s;
}
inline Value strList(const std::vector<std::string> &v) {
	std::vector<Value> out;
	for (const auto &s : v)
		out.push_back(Value::String(s));
	return Value::List(out);
}
inline std::vector<std::string> strsOf(const Value &v) { // a checked list[str]
	std::vector<std::string> out;
	for (const auto &e : static_cast<ListObject *>(v.ref.get())->elements)
		out.push_back(e.asString());
	return out;
}
// a dict with str keys; a value that is not a str is written as text (a number, a bool)
inline std::vector<std::pair<std::string, std::string>> pairsOf(const Value &v, const std::string &what, int l, int c) {
	std::vector<std::pair<std::string, std::string>> out;
	for (const auto &kv : static_cast<DictObject *>(v.ref.get())->items) {
		if (kv.first.type != ValueType::STRING)
			throw TypeError(what + ": the keys must be str", l, c);
		out.push_back({kv.first.asString(), kv.second.type == ValueType::STRING ? kv.second.asString() : valueToString(kv.second)});
	}
	return out;
}

inline std::string secondsText(double d) {
	char buf[32];
	snprintf(buf, sizeof buf, "%.3f", d);
	std::string s = buf;
	while (s.back() == '0')
		s.pop_back();
	if (s.back() == '.')
		s.pop_back();
	return s;
}
