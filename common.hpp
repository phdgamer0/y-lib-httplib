// the HTTP library header with its build switches
#pragma once
#ifdef _WIN32
#define IN
#define CONST const
#endif
#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.h"
#ifdef _WIN32
#undef IN
#undef CONST
#undef DELETE
#endif
#include "util.hpp"

void registerHttp(ymmlib::Module &m);
