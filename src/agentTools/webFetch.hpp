#pragma once

#include "../http/outbound.hpp"
#include "../http/serializer.hpp"
#include <arpa/inet.h>
#include <cstring>
#include <netdb.h>

namespace mynet::agent::detail
{

    [[nodiscard]] inline bool isPrivateAddress(const sockaddr *sa) noexcept
    {
        if (sa == nullptr)
        {
            return true;
        }
        if (sa->sa_family == AF_INET)
        {
            const auto *sin = reinterpret_cast<const sockaddr_in *>(sa);
            const uint32_t a = ntohl(sin->sin_addr.s_addr);
            const uint8_t b0 = static_cast<uint8_t>(a >> 24);
            if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224)
            {
                return true;
            }
            if ((a & 0xFFC00000u) == 0x64400000u)
                return true;
            if ((a & 0xFFFF0000u) == 0xA9FE0000u)
                return true;
            if ((a & 0xFFF00000u) == 0xAC100000u)
                return true;
            if ((a & 0xFFFFFF00u) == 0xC0000000u)
                return true;
            if ((a & 0xFFFFFF00u) == 0xC0000200u)
                return true;
            if ((a & 0xFFFFFF00u) == 0xC0586300u)
                return true;
            if ((a & 0xFFFF0000u) == 0xC0A80000u)
                return true;
            if ((a & 0xFFFE0000u) == 0xC6120000u)
                return true;
            if ((a & 0xFFFFFF00u) == 0xC6336400u)
                return true;
            if ((a & 0xFFFFFF00u) == 0xCB007100u)
                return true;
            return false;
        }
        if (sa->sa_family == AF_INET6)
        {
            const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(sa);
            const unsigned char *b = sin6->sin6_addr.s6_addr;
            bool v4Mapped = true;
            for (int i = 0; i < 10; ++i)
            {
                if (b[i] != 0)
                {
                    v4Mapped = false;
                    break;
                }
            }
            if (v4Mapped && b[10] == 0xFF && b[11] == 0xFF)
            {
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                std::memcpy(&sin.sin_addr, b + 12, 4);
                return isPrivateAddress(reinterpret_cast<const sockaddr *>(&sin));
            }
            bool allZero = true;
            for (int i = 0; i < 16; ++i)
            {
                if (b[i] != 0)
                {
                    allZero = false;
                    break;
                }
            }
            if (allZero)
                return true;
            bool loopback = true;
            for (int i = 0; i < 15; ++i)
            {
                if (b[i] != 0)
                {
                    loopback = false;
                    break;
                }
            }
            if (loopback && b[15] == 0x01)
                return true;
            if (b[0] == 0xFF)
                return true;
            if ((b[0] & 0xFE) == 0xFC)
                return true;
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
                return true;
            return false;
        }
        return true;
    }

    [[nodiscard]] inline std::expected<void, std::string> ssrfCheckUrl(std::string_view url, bool resolveDns = true)
    {
        auto parsed = handler::HandlerOutboundHttp::parseUrl(url);
        if (!parsed)
        {
            return std::unexpected(parsed.error());
        }

        // 先检查字面量 IP（无论是否走代理都拦截明显的内网/回环字面量地址）
        sockaddr_in sin4{};
        if (::inet_pton(AF_INET, parsed->host.c_str(), &sin4.sin_addr) == 1)
        {
            sin4.sin_family = AF_INET;
            if (isPrivateAddress(reinterpret_cast<const sockaddr *>(&sin4)))
            {
                return std::unexpected("refused: private/reserved network address");
            }
            return {};
        }
        sockaddr_in6 sin6{};
        if (::inet_pton(AF_INET6, parsed->host.c_str(), &sin6.sin6_addr) == 1)
        {
            sin6.sin6_family = AF_INET6;
            if (isPrivateAddress(reinterpret_cast<const sockaddr *>(&sin6)))
            {
                return std::unexpected("refused: private/reserved network address");
            }
            return {};
        }

        if (!resolveDns)
        {
            return {};
        }

        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *res = nullptr;
        if (::getaddrinfo(parsed->host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr)
        {
            return std::unexpected("cannot resolve host: " + parsed->host);
        }
        for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next)
        {
            if (isPrivateAddress(ai->ai_addr))
            {
                ::freeaddrinfo(res);
                return std::unexpected("refused: private/reserved network address");
            }
        }
        ::freeaddrinfo(res);
        return {};
    }

    struct WebFetchRequestOptions
    {
        std::string method{"GET"};
        std::string url{};
        std::vector<std::pair<std::string, std::string>> headers{};
        std::string body{};
        size_t maxResponseBytes{1u << 20};
        std::chrono::milliseconds timeout{std::chrono::seconds(30)};
        handler::HandlerOutboundHttp::ClientLoopHooks loopHooks{};
        std::string outbound{};
        std::string inboundTag{"agent-tool"};
    };

    struct WebFetchResponse
    {
        int status{0};
        std::vector<std::pair<std::string, std::string>> headers{};
        std::string body{};
        bool truncated{false};
        std::string error{};

        [[nodiscard]] inline bool ok() const noexcept { return error.empty() && status >= 200 && status < 300; }
    };

    class HandlerWebFetchClient final : public http::HttpParser<http::HTTP_MODE::RESPONSE>,
                                        public handler::HandlerOutbound
    {
    public:
        using ChunkCallback = std::function<void(
            int status, const std::vector<std::pair<std::string, std::string>> &headers, std::string_view chunk)>;

        struct SharedState
        {
            WebFetchResponse response{};
            bool headersReceived{false};
            bool completed{false};
            bool cancelled{false};
            bool timedOut{false};
        };

    private:
        std::string rawRequest_{};
        size_t maxResponseBytes_{1u << 20};
        std::shared_ptr<SharedState> state_{};
        ChunkCallback onChunk_{nullptr};
        std::function<void()> onDone_{nullptr};
        bool requestSent_{false};

    public:
        HandlerWebFetchClient(std::string rawRequest, size_t maxResponseBytes, std::shared_ptr<SharedState> state,
                              ChunkCallback onChunk = nullptr, std::function<void()> onDone = nullptr)
            : rawRequest_(std::move(rawRequest)),
              maxResponseBytes_(maxResponseBytes),
              state_(std::move(state)),
              onChunk_(std::move(onChunk)),
              onDone_(std::move(onDone))
        {
            enableStreamingBody(true);
        }

        void reset() noexcept override
        {
            handler::HandlerOutbound::reset();
            http::HttpParser<http::HTTP_MODE::RESPONSE>::resetParser();
            enableStreamingBody(true);
            requestSent_ = false;
        }

        void handle() override
        {
            if (!requestSent_ && outboundStage() == handler::OutboundStage::INITIAL)
            {
                requestSent_ = true;
                setStage(handler::OutboundStage::CONNECTING);
                if (!rawRequest_.empty())
                {
                    [[maybe_unused]] auto _ = pushResponse(std::move(rawRequest_));
                }
            }
            if (requestBytes() == 0)
            {
                return;
            }
            const std::string input(requestBegin(), requestBytes());
            const auto result = http::HttpParser<http::HTTP_MODE::RESPONSE>::parse(input);
            if (result.consumed > 0)
            {
                requestConsume(result.consumed);
            }
        }

        void onEof() noexcept override { http::HttpParser<http::HTTP_MODE::RESPONSE>::onEof(); }
        void onUpgrade() noexcept override { handler::HandlerOutbound::onUpgrade(); }

        void onHeadersComplete() noexcept override
        {
            if (state_ != nullptr)
            {
                state_->headersReceived = true;
                state_->response.status = statusCode();
                state_->response.headers = headers();
            }
        }

        void onBodyChunk(std::string_view chunk) noexcept override
        {
            if (state_ == nullptr || chunk.empty())
            {
                return;
            }
            if (onChunk_)
            {
                onChunk_(state_->response.status, state_->response.headers, chunk);
                return;
            }
            if (state_->response.body.size() < maxResponseBytes_)
            {
                const size_t available = maxResponseBytes_ - state_->response.body.size();
                if (chunk.size() <= available)
                {
                    state_->response.body.append(chunk);
                }
                else
                {
                    state_->response.body.append(chunk.substr(0, available));
                    state_->response.truncated = true;
                }
            }
            else
            {
                state_->response.truncated = true;
            }
        }

        void onMessageComplete() noexcept override
        {
            if (state_ != nullptr && !state_->completed)
            {
                state_->completed = true;
                state_->response.status = statusCode();
                if (state_->response.headers.empty())
                {
                    state_->response.headers = headers();
                }
                if (state_->response.truncated)
                {
                    state_->response.body += "\n...[truncated]";
                }
            }
            setStage(handler::OutboundStage::STREAMING);
            setCloseAfterResponse(true);
            if (onDone_)
            {
                onDone_();
            }
        }

        void onParseError(const char *reason) noexcept override
        {
            if (state_ != nullptr && !state_->completed)
            {
                state_->completed = true;
                state_->response.error = reason != nullptr ? reason : "HTTP parse error";
            }
            setStage(handler::OutboundStage::ERROR);
            setCloseAfterResponse(true);
            if (onDone_)
            {
                onDone_();
            }
        }
    };

    [[nodiscard]] inline std::string
    buildWebFetchRequest(std::string_view method, std::string_view path, std::string_view host, uint16_t port,
                         bool https, const std::vector<std::pair<std::string, std::string>> &headers,
                         std::string_view body)
    {
        http::Request req;
        req.method = std::string(method);
        req.target = path.empty() ? "/" : std::string(path);
        req.authority = std::string(host);
        if ((https && port != 443) || (!https && port != 80))
        {
            req.authority.push_back(':');
            req.authority.append(std::to_string(port));
        }
        req.headers.push_back({"User-Agent", "mynet/1.0"});
        req.headers.push_back({"Connection", "close"});

        bool hasAccept = false;
        for (const auto &[name, value] : headers)
        {
            if (http::iequals(name, "accept"))
            {
                hasAccept = true;
            }
            req.headers.push_back({name, value});
        }
        if (!hasAccept)
        {
            req.headers.push_back({"Accept", "*/*"});
        }
        req.body = std::string(body);
        return http::HttpSerializer<http::HTTP_MODE::REQUEST>::serialize(req);
    }

    class WebFetchClient
    {
    public:
        [[nodiscard]] static WebFetchResponse request(const WebFetchRequestOptions &options,
                                                      HandlerWebFetchClient::ChunkCallback onChunk = nullptr,
                                                      std::stop_token stopToken = {})
        {
            WebFetchResponse errorResponse;
            if (stopToken.stop_requested())
            {
                errorResponse.error = "request cancelled";
                return errorResponse;
            }

            auto parsed = handler::HandlerOutboundHttp::parseUrl(options.url);
            if (!parsed)
            {
                errorResponse.error = parsed.error();
                return errorResponse;
            }

            int dialFd = -1;
            sockaddr_in peerAddr{};
            std::unique_ptr<Handler> proxyHandler;
            const Address target = Address::fromHostPort(parsed->host, parsed->port);
            if (options.loopHooks.routeAndDialTunnel)
            {
                handler::HandlerOutboundHttp::RoutedDialResult routed;
                if (!options.loopHooks.routeAndDialTunnel(target, options.outbound, options.inboundTag, routed,
                                                          errorResponse.error))
                {
                    return errorResponse;
                }
                dialFd = routed.fd;
                peerAddr = routed.peerAddr;
                proxyHandler = std::move(routed.proxyHandler);
            }
            else if (options.loopHooks.routeAndDial)
            {
                if (!options.loopHooks.routeAndDial(target, dialFd, peerAddr, errorResponse.error))
                {
                    return errorResponse;
                }
            }
            else
            {
                Connector connector;
                auto dialResult = connector.connectTcp(parsed->host, parsed->port);
                if (!dialResult)
                {
                    errorResponse.error = "cannot connect to " + parsed->host + ":" + std::to_string(parsed->port);
                    return errorResponse;
                }
                dialFd = dialResult->fd;
                peerAddr = dialResult->peerAddr;
            }

            const std::string rawRequest = buildWebFetchRequest(
                options.method, parsed->path, parsed->host, parsed->port, parsed->https, options.headers, options.body);
            auto state = std::make_shared<HandlerWebFetchClient::SharedState>();
            auto wait = std::make_shared<handler::HandlerOutboundHttp::ClientWaitBlock>();
            auto handler =
                std::make_unique<HandlerWebFetchClient>(rawRequest, options.maxResponseBytes, state, std::move(onChunk),
                                                        [wait]()
                                                        {
                                                            std::function<void()> notify;
                                                            {
                                                                std::lock_guard<std::mutex> lock(wait->mu);
                                                                notify = wait->onDoneNotify;
                                                            }
                                                            if (notify)
                                                            {
                                                                notify();
                                                            }
                                                        });
            handler->setTarget(Address::fromHostPort(parsed->host, parsed->port));

            transport::TransportConfig transportConfig{};
            if (parsed->https)
            {
                transportConfig.enableTls = true;
            }
            const bool useTransport =
                transportConfig.enableTls || transportConfig.type != transport::TransportType::TCP;
            handler::HandlerOutboundHttp::runClientHandlerOnEngine(
                dialFd, peerAddr, std::move(handler), state, state->response.error,
                useTransport ? &transportConfig : nullptr, parsed->host, options.loopHooks, wait, options.timeout,
                stopToken, "incomplete HTTP response", std::move(proxyHandler));
            return std::move(state->response);
        }
    };

} // namespace mynet::agent::detail
