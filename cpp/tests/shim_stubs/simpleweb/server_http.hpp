#pragma once
// Minimal Simple-Web-Server stub: only what fasten_reader_simplehttp.hpp
// uses. A test calls a route's handler with a Request it builds.
#include <functional>
#include <map>
#include <memory>
#include <string>

namespace SimpleWeb {

using CaseInsensitiveMultimap = std::multimap<std::string, std::string>;

enum class StatusCode { success_ok = 200 };

struct HTTP {};

template <class socket_type>
class Server {
public:
    class Response {
    public:
        int status = 0;
        std::string body;
        void write(StatusCode code, const std::string& content, const CaseInsensitiveMultimap& = {}) {
            status = static_cast<int>(code);
            body = content;
        }
    };

    struct Address {
        std::string ip;
        std::string to_string() const { return ip; }
    };

    struct Endpoint {
        Address addr;
        unsigned short port_ = 0;
        Address address() const { return addr; }
        unsigned short port() const { return port_; }
    };

    class Request {
    public:
        std::string path;
        CaseInsensitiveMultimap header;
        CaseInsensitiveMultimap query;
        Endpoint local;
        CaseInsensitiveMultimap parse_query_string() const { return query; }
        Endpoint local_endpoint() const { return local; }
    };

    struct Config {
        unsigned short port = 80;
    } config;

    std::map<std::string, std::map<std::string, std::function<void(std::shared_ptr<Response>, std::shared_ptr<Request>)>>>
        resource;

    // Called by start() with the server, so a test can serve a request on
    // a server it did not build.
    static std::function<void(Server&)> on_start;

    // A port start() fails to bind; 0 for none.
    static unsigned short port_in_use;

    // The port start() binds for port 0.
    static constexpr unsigned short assigned_port = 49152;

    // As the real one: calls `callback` with the bound port once it listens.
    // The real one throws when the bind fails; this one returns.
    void start(const std::function<void(unsigned short)>& callback = nullptr) {
        if (port_in_use != 0 && config.port == port_in_use) return;
        if (callback) callback(config.port != 0 ? config.port : assigned_port);
        if (on_start) on_start(*this);
    }
};

template <class socket_type>
std::function<void(Server<socket_type>&)> Server<socket_type>::on_start;

template <class socket_type>
unsigned short Server<socket_type>::port_in_use = 0;

template <class socket_type>
constexpr unsigned short Server<socket_type>::assigned_port;

}  // namespace SimpleWeb
