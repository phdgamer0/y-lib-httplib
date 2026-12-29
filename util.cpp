// URL, header, MIME, base64, multipart and gzip helpers: plain C++, no Boost, no y-- values.
#include "http.hpp"
#include <cstring>
#include <ctime>
#include <openssl/evp.h>
#include <openssl/sha.h>
#ifdef YHTTP_ZLIB
#include <zlib.h>
#endif

std::string urlDecode(const std::string &s, bool plus) {
	std::string o;
	o.reserve(s.size());
	for (size_t i = 0; i < s.size(); i++) {
		char c = s[i];
		if (c == '%' && i + 2 < s.size() + 0 && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) {
			o += (char)std::stoi(s.substr(i + 1, 2), nullptr, 16);
			i += 2;
		} else if (c == '+' && plus)
			o += ' ';
		else
			o += c;
	}
	return o;
}
std::string urlEncode(const std::string &s, bool keepSlash) {
	static const char *hex = "0123456789ABCDEF";
	std::string o;
	for (unsigned char c : s) {
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || (keepSlash && (c == '/' || c == '!' || c == '*' || c == '\'' || c == '(' || c == ')' || c == ':' || c == '@' || c == ';' || c == '=' || c == '+' || c == '$' || c == ',' || c == '&')))
			o += (char)c;
		else {
			o += '%';
			o += hex[c >> 4];
			o += hex[c & 15];
		}
	}
	return o;
}
Params parseQuery(const std::string &q) {
	Params out;
	size_t i = 0;
	while (i <= q.size()) {
		size_t amp = q.find('&', i);
		std::string part = q.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
		if (!part.empty()) {
			size_t eq = part.find('=');
			out.emplace_back(urlDecode(part.substr(0, eq), true), eq == std::string::npos ? "" : urlDecode(part.substr(eq + 1), true));
		}
		if (amp == std::string::npos)
			break;
		i = amp + 1;
	}
	return out;
}
std::string reasonOf(int s) {
	switch (s) {
	case 100: return "Continue"; case 101: return "Switching Protocols"; case 200: return "OK"; case 201: return "Created"; case 202: return "Accepted";
	case 203: return "Non-Authoritative Information"; case 204: return "No Content"; case 205: return "Reset Content"; case 206: return "Partial Content"; case 207: return "Multi-Status";
	case 300: return "Multiple Choices"; case 301: return "Moved Permanently"; case 302: return "Found"; case 303: return "See Other"; case 304: return "Not Modified";
	case 307: return "Temporary Redirect"; case 308: return "Permanent Redirect"; case 400: return "Bad Request"; case 401: return "Unauthorized"; case 402: return "Payment Required";
	case 403: return "Forbidden"; case 404: return "Not Found"; case 405: return "Method Not Allowed"; case 406: return "Not Acceptable"; case 407: return "Proxy Authentication Required";
	case 408: return "Request Timeout"; case 409: return "Conflict"; case 410: return "Gone"; case 411: return "Length Required"; case 412: return "Precondition Failed";
	case 413: return "Content Too Large"; case 414: return "URI Too Long"; case 415: return "Unsupported Media Type"; case 416: return "Range Not Satisfiable"; case 417: return "Expectation Failed";
	case 418: return "I'm a Teapot"; case 421: return "Misdirected Request"; case 422: return "Unprocessable Content"; case 425: return "Too Early"; case 426: return "Upgrade Required";
	case 428: return "Precondition Required"; case 429: return "Too Many Requests"; case 431: return "Request Header Fields Too Large"; case 451: return "Unavailable For Legal Reasons";
	case 500: return "Internal Server Error"; case 501: return "Not Implemented"; case 502: return "Bad Gateway"; case 503: return "Service Unavailable"; case 504: return "Gateway Timeout";
	case 505: return "HTTP Version Not Supported"; case 507: return "Insufficient Storage"; case 511: return "Network Authentication Required";
	default: return "";
	}
}
std::string mimeOf(const std::string &path) {
	size_t dot = path.find_last_of('.');
	std::string e = dot == std::string::npos ? "" : lowerStr(path.substr(dot + 1));
	static const std::map<std::string, const char *> t = {
		{"html", "text/html; charset=utf-8"}, {"htm", "text/html; charset=utf-8"}, {"css", "text/css; charset=utf-8"}, {"js", "text/javascript; charset=utf-8"}, {"mjs", "text/javascript; charset=utf-8"},
		{"json", "application/json"}, {"txt", "text/plain; charset=utf-8"}, {"xml", "application/xml"}, {"csv", "text/csv; charset=utf-8"}, {"md", "text/markdown; charset=utf-8"},
		{"png", "image/png"}, {"jpg", "image/jpeg"}, {"jpeg", "image/jpeg"}, {"gif", "image/gif"}, {"svg", "image/svg+xml"}, {"ico", "image/x-icon"}, {"webp", "image/webp"},
		{"pdf", "application/pdf"}, {"zip", "application/zip"}, {"gz", "application/gzip"}, {"wasm", "application/wasm"}, {"mp3", "audio/mpeg"}, {"mp4", "video/mp4"}, {"woff2", "font/woff2"}, {"woff", "font/woff"}};
	auto it = t.find(e);
	return it == t.end() ? "application/octet-stream" : it->second;
}
bool validHeaderName(const std::string &n) {
	if (n.empty())
		return false;
	for (unsigned char c : n)
		if (!(isalnum(c) || strchr("!#$%&'*+-.^_`|~", c)))
			return false;
	return true;
}
bool validHeaderValue(const std::string &v) {
	for (unsigned char c : v)
		if (c == '\r' || c == '\n' || c == 0)
			return false;
	return true;
}
std::string httpDate() {
	static thread_local time_t last = 0;
	static thread_local char buf[40];
	time_t now = time(nullptr);
	if (now != last) {
		last = now;
		tm g;
#ifdef _WIN32
		gmtime_s(&g, &now);
#else
		gmtime_r(&now, &g);
#endif
		strftime(buf, sizeof buf, "%a, %d %b %Y %H:%M:%S GMT", &g);
	}
	return buf;
}
std::string base64(const std::string &in) {
	static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string o;
	size_t i = 0;
	for (; i + 2 < in.size(); i += 3) {
		unsigned v = ((unsigned char)in[i] << 16) | ((unsigned char)in[i + 1] << 8) | (unsigned char)in[i + 2];
		o += t[v >> 18]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63]; o += t[v & 63];
	}
	if (i + 1 == in.size()) {
		unsigned v = (unsigned char)in[i] << 16;
		o += t[v >> 18]; o += t[(v >> 12) & 63]; o += "==";
	} else if (i + 2 == in.size()) {
		unsigned v = ((unsigned char)in[i] << 16) | ((unsigned char)in[i + 1] << 8);
		o += t[v >> 18]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63]; o += '=';
	}
	return o;
}
std::string base64Decode(const std::string &in) {
	std::string o;
	unsigned v = 0;
	int bits = 0;
	for (unsigned char c : in) {
		int d = isupper(c) ? c - 'A' : islower(c) ? c - 'a' + 26 : isdigit(c) ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
		if (d < 0)
			continue;
		v = (v << 6) | (unsigned)d;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			o += (char)((v >> bits) & 255);
		}
	}
	return o;
}
std::string sha1(const std::string &in) {
	unsigned char h[20];
	SHA1((const unsigned char *)in.data(), in.size(), h);
	return std::string((char *)h, 20);
}

// ---- multipart
static std::string paramOf(const std::string &line, const std::string &key) { // name="x" inside a header value
	size_t p = line.find(key + "=\"");
	if (p == std::string::npos)
		return "";
	p += key.size() + 2;
	size_t e = line.find('"', p);
	return line.substr(p, e == std::string::npos ? std::string::npos : e - p);
}
bool parseMultipart(const std::string &body, const std::string &boundary, ReqData &out) {
	std::string delim = "--" + boundary;
	size_t pos = body.find(delim);
	if (pos == std::string::npos)
		return false;
	for (;;) {
		pos += delim.size();
		if (body.compare(pos, 2, "--") == 0)
			return true;
		if (body.compare(pos, 2, "\r\n") != 0)
			return false;
		pos += 2;
		size_t hend = body.find("\r\n\r\n", pos);
		if (hend == std::string::npos)
			return false;
		std::string head = body.substr(pos, hend - pos);
		size_t next = body.find("\r\n" + delim, hend + 4);
		if (next == std::string::npos)
			return false;
		FormPart p;
		p.content = body.substr(hend + 4, next - hend - 4);
		size_t ls = 0;
		while (ls < head.size()) {
			size_t le = head.find("\r\n", ls);
			std::string line = head.substr(ls, le == std::string::npos ? std::string::npos : le - ls);
			std::string l = lowerStr(line);
			if (l.rfind("content-disposition:", 0) == 0) {
				p.name = paramOf(line, "name");
				p.filename = paramOf(line, "filename");
				p.file = line.find("filename=") != std::string::npos;
			} else if (l.rfind("content-type:", 0) == 0) {
				size_t c = line.find(':');
				p.type = line.substr(c + 1);
				p.type.erase(0, p.type.find_first_not_of(" \t"));
			}
			if (le == std::string::npos)
				break;
			ls = le + 2;
		}
		if (p.file)
			out.files.push_back(p);
		else
			out.form.emplace_back(p.name, p.content);
		pos = next + 2;
	}
}
std::string multipartBody(const std::vector<FormPart> &parts, const std::string &b) {
	std::string o;
	for (const auto &p : parts) {
		o += "--" + b + "\r\nContent-Disposition: form-data; name=\"" + p.name + "\"";
		if (p.file)
			o += "; filename=\"" + p.filename + "\"";
		o += "\r\n";
		if (!p.type.empty())
			o += "Content-Type: " + p.type + "\r\n";
		o += "\r\n" + p.content + "\r\n";
	}
	return o + "--" + b + "--\r\n";
}

// ---- gzip (when zlib was found at build time)
std::string gunzip(const std::string &in, bool &ok) {
#ifdef YHTTP_ZLIB
	z_stream z{};
	if (inflateInit2(&z, 15 + 32) != Z_OK) {
		ok = false;
		return "";
	}
	z.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(in.data()));
	z.avail_in = (uInt)in.size();
	std::string out;
	char buf[16384];
	int r;
	do {
		z.next_out = (Bytef *)buf;
		z.avail_out = sizeof buf;
		r = inflate(&z, Z_NO_FLUSH);
		if (r != Z_OK && r != Z_STREAM_END) {
			inflateEnd(&z);
			ok = false;
			return "";
		}
		out.append(buf, sizeof buf - z.avail_out);
		if (out.size() > (1u << 30)) { // a decompression bomb
			inflateEnd(&z);
			ok = false;
			return "";
		}
	} while (r != Z_STREAM_END);
	inflateEnd(&z);
	ok = true;
	return out;
#else
	(void)in;
	ok = false;
	return "";
#endif
}
std::string gzipText(const std::string &in) {
#ifdef YHTTP_ZLIB
	z_stream z{};
	if (deflateInit2(&z, 6, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
		return "";
	z.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(in.data()));
	z.avail_in = (uInt)in.size();
	std::string out;
	char buf[16384];
	int r;
	do {
		z.next_out = (Bytef *)buf;
		z.avail_out = sizeof buf;
		r = deflate(&z, Z_FINISH);
		out.append(buf, sizeof buf - z.avail_out);
	} while (r != Z_STREAM_END && r == Z_OK);
	deflateEnd(&z);
	return out;
#else
	(void)in;
	return "";
#endif
}

bool parseUrl(const std::string &u, Url &o) {
	size_t se = u.find("://");
	if (se == std::string::npos)
		return false;
	o.scheme = lowerStr(u.substr(0, se));
	if (o.scheme != "http" && o.scheme != "https" && o.scheme != "ws" && o.scheme != "wss")
		return false;
	size_t as = se + 3, pe = u.find_first_of("/?#", as);
	std::string auth = u.substr(as, pe == std::string::npos ? std::string::npos : pe - as);
	std::string rest = pe == std::string::npos ? "" : u.substr(pe);
	size_t hash = rest.find('#');
	if (hash != std::string::npos)
		rest.erase(hash);
	o.path = rest.empty() ? "/" : rest[0] == '?' ? "/" + rest : rest;
	size_t at = auth.rfind('@');
	if (at != std::string::npos) {
		std::string ui = auth.substr(0, at);
		auth = auth.substr(at + 1);
		size_t c = ui.find(':');
		o.user = urlDecode(ui.substr(0, c), false);
		o.password = c == std::string::npos ? "" : urlDecode(ui.substr(c + 1), false);
	}
	bool tls = o.scheme == "https" || o.scheme == "wss";
	o.port = tls ? 443 : 80;
	if (!auth.empty() && auth[0] == '[') {
		size_t rb = auth.find(']');
		if (rb == std::string::npos)
			return false;
		o.host = auth.substr(1, rb - 1);
		o.ipv6 = true;
		if (rb + 1 < auth.size() && auth[rb + 1] == ':')
			auth = auth.substr(rb + 2);
		else
			auth.clear();
	} else {
		size_t c = auth.rfind(':');
		if (c != std::string::npos) {
			o.host = auth.substr(0, c);
			auth = auth.substr(c + 1);
		} else {
			o.host = auth;
			auth.clear();
		}
	}
	if (!auth.empty()) {
		try {
			o.port = std::stoi(auth);
		} catch (...) {
			return false;
		}
		if (o.port < 1 || o.port > 65535)
			return false;
	}
	return !o.host.empty() && validHeaderValue(o.host) && validHeaderValue(o.path) && o.host.find(' ') == std::string::npos && o.path.find(' ') == std::string::npos;
}
