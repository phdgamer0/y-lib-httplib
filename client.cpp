// HTTP client: Client, Response, streams and server-sent events.
#include "state.hpp"
#include <fstream>
#include <openssl/pem.h>
#include <openssl/ssl.h>
using namespace ymmlib;

struct Cfg { // everything a connection is set up with
	httplib::Headers headers;
	std::string user, password, token, caFile, caDir, caPem, certPem, keyPem, keyPassword, proxyHost, proxyUser, proxyPassword, proxyToken, iface;
	int proxyPort = 0;
	bool digest = false, proxyDigest = false;
	std::map<std::string, std::string> hostMap;
	double connectT = 30, readT = 30, writeT = 30, maxTime = 0;
	long long maxBody = -1, family = 0, minTls = 0, maxTls = 0;
	bool follow = true, verify = true, verifyHost = true, compress = false, decompress = true, noDelay = false, keepAlive = true, pathEncode = true, urlEncode = true;
};
struct ClientState {
	std::string base, prefix, host; // "https://host:port", "/api" (or ""), the host name
	bool tls = false;
	Cfg cfg;
	std::unique_ptr<httplib::Client> cli;
	Value onDownload, onUpload, onLog, onError;
};

static void splitTime(double d, time_t &sec, time_t &usec) {
	sec = (time_t)d;
	usec = (time_t)((d - (double)sec) * 1e6);
}
static std::unique_ptr<httplib::Client> buildClient(const std::string &base, const Cfg &o, ClientState *st, const std::string &fn, int l, int c) {
	std::unique_ptr<httplib::Client> cli(new httplib::Client(base));
	if (!cli->is_valid())
		throw ValueError(fn + ": cannot use '" + base + "' as a server address", l, c);
	time_t sec, usec;
	splitTime(o.connectT, sec, usec);
	cli->set_connection_timeout(sec, usec);
	splitTime(o.readT, sec, usec);
	cli->set_read_timeout(sec, usec);
	splitTime(o.writeT, sec, usec);
	cli->set_write_timeout(sec, usec);
	if (o.maxTime > 0)
		cli->set_max_timeout((time_t)(o.maxTime * 1000));
	cli->set_follow_location(o.follow);
	cli->enable_server_certificate_verification(o.verify);
	cli->enable_server_hostname_verification(o.verifyHost);
	cli->set_compress(o.compress);
	cli->set_decompress(o.decompress);
	cli->set_tcp_nodelay(o.noDelay);
	cli->set_keep_alive(o.keepAlive);
	cli->set_path_encode(o.pathEncode);
	cli->set_url_encode(o.urlEncode);
	cli->set_default_headers(o.headers);
	if (o.maxBody >= 0)
		cli->set_payload_max_length((size_t)o.maxBody);
	if (o.family)
		cli->set_address_family(o.family == 4 ? AF_INET : AF_INET6);
	if (!o.iface.empty())
		cli->set_interface(o.iface);
	if (!o.hostMap.empty())
		cli->set_hostname_addr_map(o.hostMap);
	if (!o.caFile.empty() || !o.caDir.empty())
		cli->set_ca_cert_path(o.caFile, o.caDir);
	if (!o.caPem.empty())
		cli->load_ca_cert_store(o.caPem.data(), o.caPem.size());
	if (!o.user.empty()) {
		if (o.digest)
			cli->set_digest_auth(o.user, o.password);
		else
			cli->set_basic_auth(o.user, o.password);
	}
	if (!o.token.empty())
		cli->set_bearer_token_auth(o.token);
	if (!o.proxyHost.empty()) {
		cli->set_proxy(o.proxyHost, o.proxyPort);
		if (!o.proxyUser.empty()) {
			if (o.proxyDigest)
				cli->set_proxy_digest_auth(o.proxyUser, o.proxyPassword);
			else
				cli->set_proxy_basic_auth(o.proxyUser, o.proxyPassword);
		}
		if (!o.proxyToken.empty())
			cli->set_proxy_bearer_token_auth(o.proxyToken);
	}
	if (!o.certPem.empty() || o.minTls || o.maxTls) {
		void *ctx = cli->tls_context();
		if (!ctx)
			throw ValueError(fn + ": a client certificate or a TLS version needs an https address", l, c);
		if (!o.certPem.empty() && !httplib::tls::set_client_cert_pem(ctx, o.certPem.c_str(), o.keyPem.c_str(), o.keyPassword.empty() ? nullptr : o.keyPassword.c_str())) {
			ERR_clear_error();
			throw ValueError(fn + ": the client certificate and key are not usable (a PEM certificate, and its private key; give the password of an encrypted key)", l, c);
		}
		if (o.minTls)
			SSL_CTX_set_min_proto_version(static_cast<SSL_CTX *>(ctx), (int)o.minTls);
		if (o.maxTls)
			SSL_CTX_set_max_proto_version(static_cast<SSL_CTX *>(ctx), (int)o.maxTls);
	}
	if (st && isFn(st->onLog))
		cli->set_logger([st](const httplib::Request &req, const httplib::Response &res) {
			bool ok;
			callY(st->onLog, {Value::String(req.method), Value::String(req.path), Value::Int(res.status)}, ok, "the client log function");
		});
	if (st && isFn(st->onError))
		cli->set_error_logger([st](const httplib::Error &err, const httplib::Request *req) {
			bool ok;
			callY(st->onError, {Value::String(httplib::to_string(err)), Value::String(req ? req->path : "")}, ok, "the client error function");
		});
	return cli;
}

Class *responseClass = nullptr;
static Value responseValue(const httplib::Response &r) {
	Value v = responseClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["status"] = Value::Int(r.status);
	f["ok"] = Value::Bool(r.status >= 200 && r.status < 300);
	f["reason"] = Value::String(r.reason);
	f["body"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	f["trailers"] = headersDict(r.trailers);
	f["location"] = Value::String(r.location);
	f["version"] = Value::String(r.version);
	return v;
}
// elapsed: how long the request ran. A failed read after most of the timeout is a timeout; an early one is a connection that broke
[[noreturn]] static void failRequest(Args &a, const std::string &fn, httplib::Error err, const std::string &base, double timeout, double elapsed = -1) {
	std::string why = httplib::to_string(err);
	if (err == httplib::Error::ConnectionTimeout || err == httplib::Error::Timeout || (err == httplib::Error::Read && elapsed >= timeout * 0.8))
		throw TimeoutError(fn + ": no answer from " + base + " within " + secondsText(timeout) + " s (" + why + ")", a.line, a.col);
	if (err == httplib::Error::Canceled)
		throw IOError(fn + ": the request was cancelled (a progress function said stop, or failed)", a.line, a.col);
	throw IOError(fn + ": request to " + base + " failed: " + why + (err == httplib::Error::SSLServerVerification || err == httplib::Error::SSLConnection || err == httplib::Error::SSLServerHostnameVerification ? " (the server's certificate was not accepted; see set_ca_pem, set_ca_file and set_verify)" : ""), a.line, a.col);
}
static httplib::Headers headersArg(Args &a, size_t i, const std::string &fn) {
	httplib::Headers h;
	if (a.has(i))
		for (const auto &kv : pairsOf(a.v(i), fn + ": headers", a.line, a.col))
			h.emplace(kv.first, kv.second);
	return h;
}
static std::string pathOf(Args &a, ClientState *s, const std::string &path, const std::string &fn, size_t params) {
	if (path.empty() || path[0] != '/')
		throw ValueError(fn + ": the path must start with \"/\", got '" + path + "'", a.line, a.col);
	std::string out = s->prefix + path;
	if (params != (size_t)-1 && a.has(params)) {
		std::string q;
		for (const auto &kv : pairsOf(a.v(params), fn + ": params", a.line, a.col))
			q += std::string(q.empty() ? "" : "&") + httplib::encode_uri_component(kv.first) + "=" + httplib::encode_uri_component(kv.second);
		if (!q.empty())
			out += std::string(out.find('?') == std::string::npos ? "?" : "&") + q;
	}
	return out;
}

struct Call {
	std::string method, path, body, type, saveTo;
	bool hasBody = false;
	httplib::Headers headers;
	const httplib::UploadFormDataItems *form = nullptr;
	Value producer; // upload
};
static httplib::DownloadProgress downloadProgress(ClientState *s) {
	if (!isFn(s->onDownload))
		return nullptr;
	return [s](size_t done, size_t total) {
		bool ok;
		Value v = callY(s->onDownload, {Value::Int((long long)done), Value::Int((long long)total)}, ok, "the download progress function");
		return ok && !(v.type == ValueType::BOOL && !v.asBool());
	};
}
static httplib::UploadProgress uploadProgress(ClientState *s) {
	if (!isFn(s->onUpload))
		return nullptr;
	return [s](size_t done, size_t total) {
		bool ok;
		Value v = callY(s->onUpload, {Value::Int((long long)done), Value::Int((long long)total)}, ok, "the upload progress function");
		return ok && !(v.type == ValueType::BOOL && !v.asBool());
	};
}
// one request; raises IOError (no connection, TLS failure) or TimeoutError
static Value perform(Args &a, const std::string &fn, ClientState *s, Call c) {
	if (!c.type.empty())
		c.headers.emplace("Content-Type", c.type);
	else if (c.hasBody && !isFn(c.producer))
		c.headers.emplace("Content-Type", "text/plain; charset=utf-8");
	struct Out {
		httplib::Error err = httplib::Error::Success;
		httplib::Response res;
		bool got = false, fileError = false;
	};
	httplib::Client &cli = *s->cli;
	auto started = std::chrono::steady_clock::now();
	Out out = blocking([&]() {
		Out r;
		httplib::Result res;
		if (c.form)
			res = cli.Post(c.path, c.headers, *c.form, uploadProgress(s));
		else if (isFn(c.producer)) {
			Value fnv = c.producer;
			httplib::ContentProviderWithoutLength provider = [fnv](size_t, httplib::DataSink &sink) {
				bool ok;
				Value v = callY(fnv, {}, ok, "the upload function");
				if (!ok)
					return false;
				if (v.type == ValueType::NONE) {
					sink.done();
					return true;
				}
				std::string d;
				if (v.type == ValueType::STRING)
					d = v.asString();
				else if (v.type == ValueType::LIST) {
					try { d = bytesOf(v, "the upload function", 0, 0); } catch (const LangError &) { return false; }
				} else
					return false;
				if (d.empty()) {
					sink.done();
					return true;
				}
				return sink.write(d.data(), d.size());
			};
			if (c.method == "PUT")
				res = cli.Put(c.path, c.headers, provider, c.type, uploadProgress(s));
			else if (c.method == "PATCH")
				res = cli.Patch(c.path, c.headers, provider, c.type, uploadProgress(s));
			else
				res = cli.Post(c.path, c.headers, provider, c.type, uploadProgress(s));
		} else {
			httplib::Request req;
			req.method = c.method;
			req.path = c.path;
			req.headers = c.headers;
			req.body = c.body;
			req.download_progress = downloadProgress(s);
			req.upload_progress = uploadProgress(s);
			std::ofstream file;
			if (!c.saveTo.empty()) {
				file.open(c.saveTo, std::ios::binary);
				if (!file) {
					r.fileError = true;
					return r;
				}
				req.content_receiver = [&file](const char *d, size_t n, size_t, size_t) { return (bool)file.write(d, (std::streamsize)n); };
			}
			res = cli.send(req);
		}
		r.err = res.error();
		if (res) {
			r.res = *res;
			r.got = true;
		}
		return r;
	});
	if (out.fileError)
		throw IOError(fn + ": cannot write '" + c.saveTo + "'", a.line, a.col);
	if (!out.got)
		failRequest(a, fn, out.err, s->base, s->cfg.readT, std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count());
	return responseValue(out.res);
}

// ------------------------------------------------------------------------------------------- streams
struct StreamState {
	std::unique_ptr<httplib::Client> owned;
	httplib::ClientImpl::StreamHandle handle;
	std::string base, pending, path, lastId, method, body, type; // pending: bytes read but not yet given out (server-sent events)
	httplib::Headers headers;
	double timeout = 30;
	bool ended = false, reconnect = false;
	int retryMs = 3000;
};
static bool openStream(StreamState *s) {
	httplib::Headers h = s->headers;
	if (!s->lastId.empty())
		h.emplace("Last-Event-ID", s->lastId);
	s->handle = blocking([&] { return s->owned->open_stream(s->method, s->path, {}, h, s->body, s->type); });
	s->ended = false;
	return s->handle.is_valid();
}
// up to n more bytes; "" at the end of the body
static std::string readSome(Args &a, StreamState *s, size_t n, const std::string &fn) {
	if (s->ended)
		return "";
	std::string buf(n, '\0');
	auto began = std::chrono::steady_clock::now();
	ssize_t got = blocking([&] { return s->handle.read(&buf[0], n); });
	if (got < 0 || s->handle.has_read_error()) {
		httplib::Error e = s->handle.get_read_error();
		if (e == httplib::Error::Timeout || e == httplib::Error::ConnectionTimeout || (e == httplib::Error::Read && std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count() >= s->timeout * 0.8))
			throw TimeoutError(fn + ": nothing arrived from " + s->base + " within " + secondsText(s->timeout) + " s", a.line, a.col);
		throw IOError(fn + ": the stream from " + s->base + " broke: " + httplib::to_string(e), a.line, a.col);
	}
	if (got == 0)
		s->ended = true;
	buf.resize((size_t)got);
	return buf;
}

void registerClient(Module &m) {
	Class &R = m.cls("Response", "The answer to a request. Fields: status (int, compare with Status.OK and the others), ok (true for 200 to 299), reason (str), body (str), headers (dict, names in lower case; a repeated header is joined with \", \"), trailers (dict), location (the redirect target, \"\"), version (\"HTTP/1.1\").");
	responseClass = &R;
	R.method("bytes", {}, "list[int]", "The body as bytes, for content that is not text.", [](Args &a) { return bytesValue(a.self()->fields["body"].asString()); });
	R.method("header", {{"name", "str"}, {"fallback?", "str"}}, "str", "One header, by name in any case; fallback (default \"\") when it is absent.", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		auto it = items.find(Value::String(lowerStr(a.s(0))));
		return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
	});
	R.method("has_header", {{"name", "str"}}, "bool", "True when the answer has this header (name in any case).", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		return Value::Bool(items.count(Value::String(lowerStr(a.s(0)))) > 0);
	});

	Class &C = m.cls("Client", "A connection to one server that stays open between requests: Client(\"https://example.org\"), then client.get(\"/items\"). Settings are made with the set_ methods before or between requests. A failed request raises IOError, or TimeoutError when no answer comes in time; a status such as 404 or 500 is a normal Response. Verb methods: get, head, options (path, params?, headers?) and post, put, patch, remove (path, body?, content_type?, headers?, params?); params is a dict added to the path as a query; remove is DELETE.");
	C.resource([](void *p) {
		auto *s = static_cast<ClientState *>(p);
		httplib::Client *raw = s->cli.release();
		delete s; // the y-- values it holds are released here, on the program's thread
		blocking([raw] { delete raw; return 0; }); // closing the connection talks to the server, which may need the program
	});
	C.ctor({{"base_url", "str"}}, "base_url is \"http://host\", \"https://host:port\" or with a path prefix \"https://host/api\" that is put before every path. TLS certificates are checked unless set_verify(false).", [](Args &a) -> void * {
		std::string u = a.s(0);
		bool secure = u.compare(0, 8, "https://") == 0;
		if (!secure && u.compare(0, 7, "http://") != 0)
			throw ValueError("Http.Client: the url must start with http:// or https://, got '" + u + "'", a.line, a.col);
		size_t scheme = u.find("://"), slash = u.find_first_of("/?#", scheme + 3);
		std::string base = u.substr(0, slash), rest = slash == std::string::npos ? "" : u.substr(slash);
		if (base.size() == scheme + 3)
			throw ValueError("Http.Client: the url has no host: '" + u + "'", a.line, a.col);
		if (rest.find_first_of("?#") != std::string::npos)
			throw ValueError("Http.Client: the base url takes no query or fragment; pass them with each request: '" + u + "'", a.line, a.col);
		while (!rest.empty() && rest.back() == '/')
			rest.pop_back();
		std::unique_ptr<ClientState> s(new ClientState);
		s->base = base;
		s->prefix = rest;
		s->tls = secure;
		s->cli = buildClient(base, s->cfg, s.get(), "Http.Client", a.line, a.col);
		s->host = s->cli->host();
		return s.release();
	});

	auto self = [](Args &a) { return a.handle<ClientState>(); };
	// a setter: change the settings, then make the connection object anew (the next request connects again)
	auto setter = [&C, self](const char *name, std::vector<Param> params, const char *doc, std::function<void(ClientState &, Args &)> f) {
		std::string fn = std::string("Http.Client.") + name;
		C.method(name, params, "None", doc, [self, f, fn](Args &a) {
			ClientState *s = self(a);
			Cfg keep = s->cfg;
			f(*s, a);
			try {
				s->cli = buildClient(s->base, s->cfg, s, fn, a.line, a.col);
			} catch (...) {
				s->cfg = keep;
				throw;
			}
			return Value::None();
		});
	};
	auto positive = [](Args &a, size_t i, const char *fn) {
		if (a.f(i) <= 0)
			throw ValueError(std::string("Http.Client.") + fn + ": the seconds must be greater than 0", a.line, a.col);
	};
	setter("set_timeout", {{"seconds", "float"}}, "Seconds to wait for connecting, for reading and for writing (each step; default 30).", [positive](ClientState &s, Args &a) {
		positive(a, 0, "set_timeout");
		s.cfg.connectT = s.cfg.readT = s.cfg.writeT = a.f(0);
	});
	setter("set_connection_timeout", {{"seconds", "float"}}, "Seconds to wait for the connection to be made.", [positive](ClientState &s, Args &a) { positive(a, 0, "set_connection_timeout"); s.cfg.connectT = a.f(0); });
	setter("set_read_timeout", {{"seconds", "float"}}, "Seconds to wait for data from the server.", [positive](ClientState &s, Args &a) { positive(a, 0, "set_read_timeout"); s.cfg.readT = a.f(0); });
	setter("set_write_timeout", {{"seconds", "float"}}, "Seconds to wait to send data.", [positive](ClientState &s, Args &a) { positive(a, 0, "set_write_timeout"); s.cfg.writeT = a.f(0); });
	setter("set_max_time", {{"seconds", "float"}}, "Seconds a whole request may take, redirects and slow reading included (0: no limit).", [](ClientState &s, Args &a) {
		if (a.f(0) < 0)
			throw ValueError("Http.Client.set_max_time: the seconds must not be negative", a.line, a.col);
		s.cfg.maxTime = a.f(0);
	});
	setter("set_default_headers", {{"headers", "dict"}}, "Headers sent with every request.", [](ClientState &s, Args &a) {
		s.cfg.headers.clear();
		for (const auto &kv : pairsOf(a.v(0), "Http.Client.set_default_headers", a.line, a.col))
			s.cfg.headers.emplace(kv.first, kv.second);
	});
	setter("set_follow_redirects", {{"on", "bool"}}, "Follow redirects (default true).", [](ClientState &s, Args &a) { s.cfg.follow = a.b(0); });
	setter("set_verify", {{"on", "bool"}}, "Check the server's certificate (default true). Switching it off makes the connection open to impersonation.", [](ClientState &s, Args &a) { s.cfg.verify = a.b(0); });
	setter("set_verify_hostname", {{"on", "bool"}}, "Check that the certificate belongs to the host name (default true).", [](ClientState &s, Args &a) { s.cfg.verifyHost = a.b(0); });
	setter("set_ca_pem", {{"pem", "str"}}, "Trust the certificate authorities in this PEM text (a private authority; see the Crypto library).", [](ClientState &s, Args &a) {
		X509_STORE *st = storeFromPem(a.s(0));
		if (!st)
			throw ValueError("Http.Client.set_ca_pem: the text holds no certificate in PEM form", a.line, a.col);
		X509_STORE_free(st);
		s.cfg.caPem = a.s(0);
	});
	setter("set_ca_file", {{"file", "str"}, {"folder?", "str"}}, "Trust the authorities in a PEM file and/or in a folder of hashed certificates.", [](ClientState &s, Args &a) {
		s.cfg.caFile = a.s(0);
		s.cfg.caDir = a.has(1) ? a.s(1) : "";
	});
	setter("set_certificate", {{"cert_pem", "str"}, {"key_pem", "str"}, {"key_password?", "str"}}, "The client's own certificate and private key as PEM text, for a server that asks for one (mutual TLS). https only.", [](ClientState &s, Args &a) {
		s.cfg.certPem = a.s(0);
		s.cfg.keyPem = a.s(1);
		s.cfg.keyPassword = a.has(2) ? a.s(2) : "";
	});
	setter("set_tls_versions", {{"lowest", "TlsVersion"}, {"highest?", "TlsVersion"}}, "Allow only TLS versions from lowest to highest (default: 1.2 and up). https only.", [](ClientState &s, Args &a) {
		s.cfg.minTls = a.i(0);
		s.cfg.maxTls = a.has(1) ? a.i(1) : 0;
		if (s.cfg.maxTls && s.cfg.maxTls < s.cfg.minTls)
			throw ValueError("Http.Client.set_tls_versions: highest is lower than lowest", a.line, a.col);
	});
	setter("set_basic_auth", {{"user", "str"}, {"password", "str"}}, "Send HTTP basic authentication with every request.", [](ClientState &s, Args &a) { s.cfg.user = a.s(0); s.cfg.password = a.s(1); s.cfg.digest = false; });
	setter("set_digest_auth", {{"user", "str"}, {"password", "str"}}, "Answer a server's digest authentication.", [](ClientState &s, Args &a) { s.cfg.user = a.s(0); s.cfg.password = a.s(1); s.cfg.digest = true; });
	setter("set_bearer_token", {{"token", "str"}}, "Send \"Authorization: Bearer token\" with every request.", [](ClientState &s, Args &a) { s.cfg.token = a.s(0); });
	setter("set_proxy", {{"host", "str"}, {"port", "int"}}, "Send requests through an HTTP proxy.", [](ClientState &s, Args &a) {
		if (a.i(1) < 1 || a.i(1) > 65535)
			throw ValueError("Http.Client.set_proxy: port must be from 1 to 65535", a.line, a.col);
		s.cfg.proxyHost = a.s(0);
		s.cfg.proxyPort = (int)a.i(1);
	});
	setter("set_proxy_basic_auth", {{"user", "str"}, {"password", "str"}}, "Basic authentication for the proxy.", [](ClientState &s, Args &a) { s.cfg.proxyUser = a.s(0); s.cfg.proxyPassword = a.s(1); s.cfg.proxyDigest = false; });
	setter("set_proxy_digest_auth", {{"user", "str"}, {"password", "str"}}, "Digest authentication for the proxy.", [](ClientState &s, Args &a) { s.cfg.proxyUser = a.s(0); s.cfg.proxyPassword = a.s(1); s.cfg.proxyDigest = true; });
	setter("set_proxy_bearer_token", {{"token", "str"}}, "Bearer token for the proxy.", [](ClientState &s, Args &a) { s.cfg.proxyToken = a.s(0); });
	setter("set_compress", {{"on", "bool"}}, "Compress the bodies that are sent (gzip; default false).", [](ClientState &s, Args &a) { s.cfg.compress = a.b(0); });
	setter("set_decompress", {{"on", "bool"}}, "Unpack compressed answers (default true; false gives the body as it came, see headers[\"content-encoding\"]).", [](ClientState &s, Args &a) { s.cfg.decompress = a.b(0); });
	setter("set_keep_alive", {{"on", "bool"}}, "Keep the connection open between requests (default true).", [](ClientState &s, Args &a) { s.cfg.keepAlive = a.b(0); });
	setter("set_no_delay", {{"on", "bool"}}, "Send small pieces at once (TCP_NODELAY).", [](ClientState &s, Args &a) { s.cfg.noDelay = a.b(0); });
	setter("set_path_encode", {{"on", "bool"}}, "Percent-encode characters of the path that need it (default true).", [](ClientState &s, Args &a) { s.cfg.pathEncode = a.b(0); });
	setter("set_url_encode", {{"on", "bool"}}, "Percent-encode the query part (default true).", [](ClientState &s, Args &a) { s.cfg.urlEncode = a.b(0); });
	setter("set_max_body", {{"bytes", "int"}}, "The largest answer body accepted, in bytes.", [](ClientState &s, Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Client.set_max_body: bytes must not be negative", a.line, a.col);
		s.cfg.maxBody = a.i(0);
	});
	setter("set_family", {{"family", "Family"}}, "Connect with IPv4, IPv6, or either (default).", [](ClientState &s, Args &a) { s.cfg.family = a.i(0); });
	setter("set_interface", {{"name", "str"}}, "Send from this local network interface (for example \"eth0\").", [](ClientState &s, Args &a) { s.cfg.iface = a.s(0); });
	setter("set_host_map", {{"hosts", "dict"}}, "Use these addresses for host names instead of asking DNS: {\"example.org\": \"127.0.0.1\"}.", [](ClientState &s, Args &a) {
		s.cfg.hostMap.clear();
		for (const auto &kv : pairsOf(a.v(0), "Http.Client.set_host_map", a.line, a.col))
			s.cfg.hostMap[kv.first] = kv.second;
	});

	// callbacks run on the program's thread
	auto callback = [&C, self](const char *name, const char *doc, Value ClientState::*field) {
		C.method(name, {{"handler", "function | None"}}, "None", doc, [self, field](Args &a) {
			ClientState *s = self(a);
			s->*field = a.v(0);
			s->cli = buildClient(s->base, s->cfg, s, "Http.Client", a.line, a.col);
			return Value::None();
		});
	};
	callback("on_download_progress", "Call handler(done, total) while an answer arrives (total is 0 when unknown). Return false to cancel the request. None removes it.", &ClientState::onDownload);
	callback("on_upload_progress", "Call handler(done, total) while a body is sent. Return false to cancel the request. None removes it.", &ClientState::onUpload);
	callback("on_log", "Call handler(method, path, status) after every answer, for a log. None removes it.", &ClientState::onLog);
	callback("on_error", "Call handler(message, path) when a request fails. None removes it.", &ClientState::onError);

	C.method("request", {{"method", "Method | str"}, {"path", "str"}, {"body?", "str | list[int]"}, {"content_type?", "str"}, {"headers?", "dict"}, {"params?", "dict"}}, "Response", "Send any request (Method.GET, or a str such as \"PROPFIND\").", [self](Args &a) {
		Call c;
		c.method = methodOf(a.v(0), "Http.Client.request", a.line, a.col);
		c.path = pathOf(a, self(a), a.s(1), "Http.Client.request", 5);
		if (a.has(2)) {
			c.body = dataOf(a.v(2), "Http.Client.request", a.line, a.col);
			c.hasBody = true;
		}
		c.type = a.has(3) ? a.s(3) : "";
		c.headers = headersArg(a, 4, "Http.Client.request");
		return perform(a, "Http.Client.request", self(a), c);
	});
	for (const auto &verb : std::vector<std::pair<const char *, const char *>>{{"get", "GET"}, {"head", "HEAD"}, {"options", "OPTIONS"}}) {
		std::string fn = std::string("Http.Client.") + verb.first, v = verb.second;
		C.method(verb.first, {{"path", "str"}, {"params?", "dict"}, {"headers?", "dict"}}, "Response", v + " a path.", [self, fn, v](Args &a) {
			Call c;
			c.method = v;
			c.path = pathOf(a, self(a), a.s(0), fn, 1);
			c.headers = headersArg(a, 2, fn);
			return perform(a, fn, self(a), c);
		});
	}
	for (const auto &verb : std::vector<std::pair<const char *, const char *>>{{"post", "POST"}, {"put", "PUT"}, {"patch", "PATCH"}, {"remove", "DELETE"}}) {
		std::string fn = std::string("Http.Client.") + verb.first, v = verb.second;
		C.method(verb.first, {{"path", "str"}, {"body?", "str | list[int]"}, {"content_type?", "str"}, {"headers?", "dict"}, {"params?", "dict"}}, "Response", v + " a body to a path. content_type defaults to \"text/plain; charset=utf-8\" when there is a body; for JSON pass \"application/json\".", [self, fn, v](Args &a) {
			Call c;
			c.method = v;
			c.path = pathOf(a, self(a), a.s(0), fn, 4);
			if (a.has(1)) {
				c.body = dataOf(a.v(1), fn, a.line, a.col);
				c.hasBody = true;
			}
			c.type = a.has(2) ? a.s(2) : "";
			c.headers = headersArg(a, 3, fn);
			return perform(a, fn, self(a), c);
		});
	}
	C.method("post_form", {{"path", "str"}, {"fields", "dict"}, {"headers?", "dict"}, {"params?", "dict"}}, "Response", "POST a form as application/x-www-form-urlencoded. fields is a dict from name to text.", [self](Args &a) {
		Call c;
		c.method = "POST";
		c.path = pathOf(a, self(a), a.s(0), "Http.Client.post_form", 3);
		for (const auto &kv : pairsOf(a.v(1), "Http.Client.post_form: fields", a.line, a.col))
			c.body += std::string(c.body.empty() ? "" : "&") + httplib::encode_uri_component(kv.first) + "=" + httplib::encode_uri_component(kv.second);
		c.hasBody = true;
		c.type = "application/x-www-form-urlencoded";
		c.headers = headersArg(a, 2, "Http.Client.post_form");
		return perform(a, "Http.Client.post_form", self(a), c);
	});
	C.method("post_multipart", {{"path", "str"}, {"items", "list[FormItem]"}, {"headers?", "dict"}, {"params?", "dict"}}, "Response", "POST a multipart form (text fields and file uploads) made of FormItem objects.", [self](Args &a) {
		Call c;
		c.method = "POST";
		c.path = pathOf(a, self(a), a.s(0), "Http.Client.post_multipart", 3);
		httplib::UploadFormDataItems items;
		for (const auto &e : static_cast<ListObject *>(a.v(1).ref.get())->elements) {
			auto &f = static_cast<InstanceObject *>(e.ref.get())->fields;
			auto str = [&](const char *k) { auto it = f.find(k); return it != f.end() && it->second.type == ValueType::STRING ? it->second.asString() : std::string(); };
			items.push_back({str("name"), str("content"), str("filename"), str("content_type")});
		}
		c.form = &items;
		c.headers = headersArg(a, 2, "Http.Client.post_multipart");
		return perform(a, "Http.Client.post_multipart", self(a), c);
	});
	C.method("upload", {{"path", "str"}, {"next", "function"}, {"content_type?", "str"}, {"method?", "Method | str"}, {"headers?", "dict"}}, "Response", "Send a body made piece by piece (chunked): next() is called again and again and returns a str or list[int]; None or \"\" ends the body. method is POST (default), PUT or PATCH.", [self](Args &a) {
		Call c;
		c.method = a.has(3) ? methodOf(a.v(3), "Http.Client.upload", a.line, a.col) : "POST";
		if (c.method != "POST" && c.method != "PUT" && c.method != "PATCH")
			throw ValueError("Http.Client.upload: the method must be POST, PUT or PATCH", a.line, a.col);
		c.path = pathOf(a, self(a), a.s(0), "Http.Client.upload", (size_t)-1);
		c.producer = a.v(1);
		c.hasBody = true;
		c.type = a.has(2) ? a.s(2) : "application/octet-stream";
		c.headers = headersArg(a, 4, "Http.Client.upload");
		return perform(a, "Http.Client.upload", self(a), c);
	});
	C.method("download", {{"path", "str"}, {"file", "str"}, {"headers?", "dict"}, {"params?", "dict"}}, "Response", "GET a path and write the body to a file as it arrives (the Response's body is then empty).", [self](Args &a) {
		Call c;
		c.method = "GET";
		c.path = pathOf(a, self(a), a.s(0), "Http.Client.download", 3);
		c.saveTo = a.s(1);
		c.headers = headersArg(a, 2, "Http.Client.download");
		return perform(a, "Http.Client.download", self(a), c);
	});
	C.method("base_url", {}, "str", "The address this client talks to, without the path prefix.", [self](Args &a) { return Value::String(self(a)->base); });
	C.method("host", {}, "str", "The server's host name.", [self](Args &a) { return Value::String(self(a)->host); });
	C.method("port", {}, "int", "The server's port.", [self](Args &a) { return Value::Int(self(a)->cli->port()); });
	C.method("is_connected", {}, "bool", "True while the connection of the last request is still open.", [self](Args &a) { return Value::Bool(self(a)->cli->is_socket_open() != 0); });

	Class &T = m.cls("ResponseStream", "The answer to a request whose body is read piece by piece (Client.stream). Fields: status, ok, reason, headers.");
	T.resource([](void *p) { auto *s = static_cast<StreamState *>(p); blocking([s] { delete s; return 0; }); });
	Class &E = m.cls("EventStream", "Server-sent events from a server (Client.events). Fields: status, ok, headers.");
	E.resource([](void *p) { auto *s = static_cast<StreamState *>(p); blocking([s] { delete s; return 0; }); });
	Class *tp = &T, *ep = &E;
	auto makeStream = [self](Args &a, const std::string &fn, const std::string &method, const std::string &path, const std::string &body, const std::string &type, const httplib::Headers &headers, Class *cls, bool events) {
		ClientState *cs = self(a);
		std::unique_ptr<StreamState> s(new StreamState);
		s->owned = buildClient(cs->base, cs->cfg, nullptr, fn, a.line, a.col);
		s->base = cs->base;
		s->path = path;
		s->method = method;
		s->body = body;
		s->type = type;
		s->headers = headers;
		s->timeout = cs->cfg.readT;
		if (events)
			s->headers.emplace("Accept", "text/event-stream");
		if (!openStream(s.get()))
			failRequest(a, fn, s->handle.error, cs->base, s->timeout);
		const auto &resp = *s->handle.response;
		Value hv = headersDict(resp.headers);
		int status = resp.status;
		std::string reason = resp.reason;
		StreamState *raw = s.release();
		Value v = cls->make(raw);
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["status"] = Value::Int(status);
		f["ok"] = Value::Bool(status >= 200 && status < 300);
		f["reason"] = Value::String(reason);
		f["headers"] = hv;
		return std::make_pair(v, raw);
	};
	C.method("stream", {{"path", "str"}, {"method?", "Method | str"}, {"body?", "str | list[int]"}, {"content_type?", "str"}, {"headers?", "dict"}, {"params?", "dict"}}, "ResponseStream", "Send a request (default GET) on a connection of its own and return as soon as the headers arrive; the body is then read with read(). For large or endless answers.", [self, makeStream, tp](Args &a) {
		std::string fn = "Http.Client.stream", path = pathOf(a, self(a), a.s(0), fn, 5), body = a.has(2) ? dataOf(a.v(2), fn, a.line, a.col) : "";
		std::string type = a.has(3) ? a.s(3) : a.has(2) ? "text/plain; charset=utf-8" : "";
		return makeStream(a, fn, a.has(1) ? methodOf(a.v(1), fn, a.line, a.col) : "GET", path, body, type, headersArg(a, 4, fn), tp, false).first;
	});
	C.method("events", {{"path", "str"}, {"headers?", "dict"}, {"params?", "dict"}, {"reconnect?", "bool"}}, "EventStream", "Open a stream of server-sent events (text/event-stream) on a connection of its own. With reconnect true, a stream that ends is opened again from the last event id.", [self, makeStream, ep](Args &a) {
		std::string fn = "Http.Client.events";
		auto made = makeStream(a, fn, "GET", pathOf(a, self(a), a.s(0), fn, 2), "", "", headersArg(a, 1, fn), ep, true);
		made.second->reconnect = a.has(3) && a.b(3);
		return made.first;
	});
	T.method("read", {{"size?", "int"}}, "str", "The next piece of the body, up to size bytes (default 8192). \"\" at the end.", [](Args &a) {
		if (a.has(0) && (a.i(0) < 1 || a.i(0) > (1 << 26)))
			throw ValueError("Http.ResponseStream.read: size must be from 1 to 67108864", a.line, a.col);
		return Value::String(readSome(a, a.handle<StreamState>(), a.has(0) ? (size_t)a.i(0) : 8192, "Http.ResponseStream.read"));
	});
	T.method("read_bytes", {{"size?", "int"}}, "list[int]", "The next piece of the body as bytes. An empty list at the end.", [](Args &a) {
		if (a.has(0) && (a.i(0) < 1 || a.i(0) > (1 << 26)))
			throw ValueError("Http.ResponseStream.read_bytes: size must be from 1 to 67108864", a.line, a.col);
		return bytesValue(readSome(a, a.handle<StreamState>(), a.has(0) ? (size_t)a.i(0) : 8192, "Http.ResponseStream.read_bytes"));
	});
	T.method("read_all", {}, "str", "The rest of the body.", [](Args &a) {
		auto *s = a.handle<StreamState>();
		std::string all, piece;
		while (!(piece = readSome(a, s, 65536, "Http.ResponseStream.read_all")).empty())
			all += piece;
		return Value::String(all);
	});
	T.method("ended", {}, "bool", "True once the whole body was read.", [](Args &a) { return Value::Bool(a.handle<StreamState>()->ended); });

	E.method("next", {}, "ServerEvent | None", "The next event as a ServerEvent (event is \"message\" unless the server names one). None when the stream has ended. Waits for an event; raises TimeoutError after the client's read timeout.", [](Args &a) {
		auto *s = a.handle<StreamState>();
		std::string event = "message", data, id = s->lastId;
		long long retry = 0;
		bool any = false;
		for (;;) {
			size_t nl = s->pending.find('\n');
			if (nl == std::string::npos) {
				std::string more = readSome(a, s, 4096, "Http.EventStream.next");
				if (more.empty()) {
					if (!s->reconnect)
						return Value::None();
					std::this_thread::sleep_for(std::chrono::milliseconds(s->retryMs));
					if (!openStream(s))
						throw IOError("Http.EventStream.next: cannot reconnect to " + s->base, a.line, a.col);
					s->pending.clear();
					continue;
				}
				s->pending += more;
				continue;
			}
			std::string line = s->pending.substr(0, nl);
			s->pending.erase(0, nl + 1);
			if (!line.empty() && line.back() == '\r')
				line.pop_back();
			if (line.empty()) { // a blank line ends one event
				if (!any)
					continue;
				if (!data.empty() && data.back() == '\n')
					data.pop_back();
				s->lastId = id;
				return eventValue(data, event, id, retry);
			}
			if (line[0] == ':')
				continue; // a comment, used as a keep-alive
			size_t colon = line.find(':');
			std::string field = line.substr(0, colon), value = colon == std::string::npos ? "" : line.substr(colon + 1);
			if (!value.empty() && value[0] == ' ')
				value.erase(0, 1);
			if (field == "event") event = value, any = true;
			else if (field == "data") data += value + "\n", any = true;
			else if (field == "id") id = value, any = true;
			else if (field == "retry" && atoi(value.c_str()) > 0) s->retryMs = atoi(value.c_str()), retry = s->retryMs;
		}
	});
	E.method("last_id", {}, "str", "The id of the last event received.", [](Args &a) { return Value::String(a.handle<StreamState>()->lastId); });
}
