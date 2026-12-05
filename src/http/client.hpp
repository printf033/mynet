#pragma once

/**
 * @file http/client.hpp
 * @brief 复用 mynet 核心传输与事件循环的通用非阻塞 HTTP/1.x + HTTPS 客户端。
 *
 * 深度复用：
 *  - Connector：非阻塞 TCP 建连、StickyIpCache、SO_MARK / SO_BINDTODEVICE / DSCP；
 *  - transport::attachConfiguredTransport：基于内存 BIO 的 OpenSSL TlsTransport（SNI/ALPN/kTLS）；
 *  - http::v1::HandlerHttp<HTTP_MODE::RESPONSE>：基于 llhttp 的零拷贝流式分块解析；
 *  - Reactor<>：单次请求的纯事件驱动连接托管、超时定时器与 std::stop_token 取消唤醒。
 */

#include "../configHolder.hpp"
#include "../connector.hpp"
#include "../connection.hpp"
#include "../error.hpp"
#include "../reactor.hpp"
#include "../transportStack.hpp"
#include "v1/handler.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::http
{

    struct ParsedHttpUrl
    {
        bool https{false};
        std::string host{};
        uint16_t port{80};
        std::string path{"/"};
    };

    [[nodiscard]] inline std::expected<ParsedHttpUrl, std::string> parseHttpUrl(std::string_view urlStr)
    {
        ParsedHttpUrl parsed;
        if (urlStr.starts_with("https://"))
        {
            parsed.https = true;
            parsed.port = 443;
            urlStr.remove_prefix(8);
        }
        else if (urlStr.starts_with("http://"))
        {
            parsed.https = false;
            parsed.port = 80;
            urlStr.remove_prefix(7);
        }
        else
        {
            return std::unexpected("unsupported URL scheme (use http/https)");
        }

        const size_t slash = urlStr.find('/');
        std::string_view authority = (slash == std::string_view::npos) ? urlStr : urlStr.substr(0, slash);
        if (slash != std::string_view::npos)
        {
            parsed.path = std::string(urlStr.substr(slash));
        }

        const size_t at = authority.rfind('@');
        if (at != std::string_view::npos)
        {
            authority.remove_prefix(at + 1);
        }

        if (!authority.empty() && authority.front() == '[')
        {
            const size_t close = authority.find(']');
            if (close == std::string_view::npos)
            {
                return std::unexpected("malformed IPv6 host");
            }
            parsed.host = std::string(authority.substr(1, close - 1));
            std::string_view rest = authority.substr(close + 1);
            if (rest.starts_with(':'))
            {
                const int p = std::atoi(std::string(rest.substr(1)).c_str());
                if (p <= 0 || p > 65535)
                {
                    return std::unexpected("invalid URL port");
                }
                parsed.port = static_cast<uint16_t>(p);
            }
        }
        else
        {
            const size_t colon = authority.rfind(':');
            if (colon != std::string_view::npos)
            {
                parsed.host = std::string(authority.substr(0, colon));
                const int p = std::atoi(std::string(authority.substr(colon + 1)).c_str());
                if (p <= 0 || p > 65535)
                {
                    return std::unexpected("invalid URL port");
                }
                parsed.port = static_cast<uint16_t>(p);
            }
            else
            {
                parsed.host = std::string(authority);
            }
        }

        if (parsed.host.empty())
        {
            return std::unexpected("missing host");
        }
        return parsed;
    }

    /**
     * @brief 判断 sockaddr 是否指向本机/私网/保留地址（SSRF 防护）
     */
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
            if ((a & 0xFFC00000u) == 0x64400000u) return true; // 100.64.0.0/10 CGNAT
            if ((a & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16 link-local
            if ((a & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
            if ((a & 0xFFFFFF00u) == 0xC0000000u) return true; // 192.0.0.0/24
            if ((a & 0xFFFFFF00u) == 0xC0000200u) return true; // 192.0.2.0/24 TEST-NET
            if ((a & 0xFFFFFF00u) == 0xC0586300u) return true; // 192.88.99.0/24 6to4
            if ((a & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
            if ((a & 0xFFFE0000u) == 0xC6120000u) return true; // 198.18.0.0/15
            if ((a & 0xFFFFFF00u) == 0xC6336400u) return true; // 198.51.100.0/24
            if ((a & 0xFFFFFF00u) == 0xCB007100u) return true; // 203.0.113.0/24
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
            if (allZero) return true;
            bool loopback = true;
            for (int i = 0; i < 15; ++i)
            {
                if (b[i] != 0)
                {
                    loopback = false;
                    break;
                }
            }
            if (loopback && b[15] == 0x01) return true;
            if (b[0] == 0xFF) return true;
            if ((b[0] & 0xFE) == 0xFC) return true;
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
            return false;
        }
        return true;
    }

    /**
     * @brief 校验目标 URL 是否允许出站访问（拒绝私网/回环/保留地址）
     */
    [[nodiscard]] inline std::expected<void, std::string> ssrfCheckUrl(std::string_view urlStr)
    {
        auto parsed = parseHttpUrl(urlStr);
        if (!parsed)
        {
            return std::unexpected(parsed.error());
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

    struct ClientWaitBlock
    {
        std::mutex mu{};
        std::condition_variable cv{};
        bool finished{false};
        bool cancelRequested{false};
        Handler *handler{nullptr};
        int fd{-1};
        std::string asyncError{};
        std::function<void()> onDoneNotify{};
    };

    /**
     * @brief 将已装配 TLS / HTTP / OpenAI 客户端状态的 Handler 适配为 ForwarderStreamSession 的本端 Inbound 端点
     *
     * 用于把 Core 核内发起的对外请求（如 Agent 调用 LLM API、Webfetch）直接接入 Forwarder 数据面，
     * 经由 Router 分流 + DialerManager 拨号 + ForwarderStreamSession 统一转发与统计。
     */
    class ForwardClientAdapterHandler final : public Handler
    {
    public:
        ForwardClientAdapterHandler(std::unique_ptr<Handler> inner, const Address &target,
                                    std::function<void()> onEofNotify = {})
            : inner_(std::move(inner)), onEofNotify_(std::move(onEofNotify))
        {
            setTarget(target);
            setStage(handler::InboundStage::STREAMING);
            drainInnerWireTx();
        }

        [[nodiscard]] bool canSplice() const noexcept override { return false; }
        [[nodiscard]] bool isPassthrough() const noexcept override { return false; }
        [[nodiscard]] inline Handler *inner() noexcept { return inner_.get(); }

        inline void drainInnerWireTx() noexcept
        {
            if (inner_ == nullptr)
            {
                return;
            }
            while (inner_->hasResponse())
            {
                std::string wire = inner_->takeResponse();
                if (!wire.empty())
                {
                    [[maybe_unused]] auto _ = requestBuffer_.append(wire.data(), wire.size());
                }
            }
            if (inner_->closeAfterResponse())
            {
                setCloseAfterResponse(true);
            }
        }

        [[nodiscard]] Result<> sendPayload(std::string_view wireFromRemote) noexcept override
        {
            if (inner_ == nullptr)
            {
                return {};
            }
            if (!wireFromRemote.empty())
            {
                auto r = inner_->appendRequest(wireFromRemote);
                inner_->drive();
                drainInnerWireTx();
                if (!r)
                {
                    setCloseAfterResponse(true);
                    return r;
                }
            }
            return {};
        }

        void onEof() noexcept override
        {
            if (!eofHandled_)
            {
                eofHandled_ = true;
                if (inner_ != nullptr)
                {
                    inner_->onEof();
                }
                drainInnerWireTx();
                setCloseAfterResponse(true);
                if (onEofNotify_)
                {
                    onEofNotify_();
                }
            }
        }

    private:
        std::unique_ptr<Handler> inner_{};
        std::function<void()> onEofNotify_{};
        bool eofHandled_{false};
    };

    /**
     * @brief 宿主 Reactor / Proactor 客户端连接注入钩子（避免为单次 HTTP/OpenAI 出站新开独立事件循环）
     */
    struct ClientLoopHooks
    {
        using ForwardSessionLauncher = std::function<std::function<void()>(
            const Address &target, std::unique_ptr<Handler> clientInboundAdapter,
            const std::shared_ptr<ClientWaitBlock> &wait, std::string &errOut)>;

        std::function<void(std::function<void()>)> postTask{};
        std::function<bool(Connection *)> adoptConn{};
        std::function<void(int)> flushConn{};
        std::function<bool()> isInLoopThread{};
        std::function<bool()> isForwardReady{};
        ForwardSessionLauncher launchForwardSession{};

        [[nodiscard]] inline bool active() const noexcept
        {
            return static_cast<bool>(postTask) && static_cast<bool>(adoptConn);
        }

        [[nodiscard]] inline bool canLaunchForwardSession() const noexcept
        {
            return static_cast<bool>(postTask) && static_cast<bool>(launchForwardSession) &&
                   (!isForwardReady || isForwardReady()) && (!isInLoopThread || !isInLoopThread());
        }
    };

    template <typename EngineT>
    [[nodiscard]] inline ClientLoopHooks makeClientLoopHooks(EngineT &engine)
    {
        ClientLoopHooks h;
        h.postTask = [&engine](std::function<void()> task) { engine.loop().queueInLoop(std::move(task)); };
        h.adoptConn = [&engine](Connection *conn) { return engine.adoptConnection(conn); };
        h.flushConn = [&engine](int fd) { engine.flushConnection(fd); };
        h.isInLoopThread = [&engine]() { return engine.loop().isInLoopThread(); };
        return h;
    }

    struct HttpClientOptions
    {
        std::string method{"GET"};
        std::string url{};
        std::vector<std::pair<std::string, std::string>> headers{};
        std::string body{};
        size_t maxResponseBytes{1u << 20};
        std::chrono::milliseconds timeout{std::chrono::seconds(30)};
        bool checkSsrf{false};
        DialerOptions dialerOptions{};
        std::optional<transport::TransportConfig> transportConfig{std::nullopt};
        ClientLoopHooks loopHooks{};
    };

    struct HttpClientResponse
    {
        int status{0};
        std::vector<std::pair<std::string, std::string>> headers{};
        std::string body{};
        bool truncated{false};
        std::string error{};

        [[nodiscard]] inline bool ok() const noexcept { return error.empty() && status >= 200 && status < 300; }
    };

    /**
     * @brief 基于 HandlerHttp<RESPONSE> 的可流式客户端状态机处理器
     */
    class HandlerHttpClient final : public http::v1::HandlerHttp<http::v1::HTTP_MODE::RESPONSE>
    {
    public:
        using ChunkCallback = std::function<void(int status, const std::vector<std::pair<std::string, std::string>> &hdrs,
                                                 std::string_view chunk)>;
        using DoneCallback = std::function<void()>;

        struct SharedState
        {
            HttpClientResponse response{};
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
        DoneCallback onDone_{nullptr};
        bool requestSent_{false};

    public:
        HandlerHttpClient(std::string rawRequest, size_t maxResponseBytes, std::shared_ptr<SharedState> state,
                          ChunkCallback onChunk = nullptr, DoneCallback onDone = nullptr)
            : rawRequest_(std::move(rawRequest)),
              maxResponseBytes_(maxResponseBytes),
              state_(std::move(state)),
              onChunk_(std::move(onChunk)),
              onDone_(std::move(onDone))
        {
            enableStreamingBody(true);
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
            HandlerHttp<http::v1::HTTP_MODE::RESPONSE>::handle();
        }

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
                const size_t avail = maxResponseBytes_ - state_->response.body.size();
                if (chunk.size() <= avail)
                {
                    state_->response.body.append(chunk);
                }
                else
                {
                    state_->response.body.append(chunk.substr(0, avail));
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

    /**
     * @brief 构建标准 HTTP/1.1 请求报文
     */
    [[nodiscard]] inline std::string buildHttp1Request(std::string_view method, std::string_view path,
                                                       std::string_view host, uint16_t port, bool https,
                                                       const std::vector<std::pair<std::string, std::string>> &headers,
                                                       std::string_view body)
    {
        std::string req;
        req.reserve(256 + path.size() + body.size());
        req.append(method);
        req.push_back(' ');
        req.append(path.empty() ? "/" : path);
        req.append(" HTTP/1.1\r\nHost: ");
        req.append(host);
        if ((https && port != 443) || (!https && port != 80))
        {
            req.push_back(':');
            req.append(std::to_string(port));
        }
        req.append("\r\nUser-Agent: mynet/1.0\r\nConnection: close\r\n");

        bool hasAccept = false;
        bool hasContentLength = false;
        for (const auto &[k, v] : headers)
        {
            if (http::iequals(k, "accept"))
            {
                hasAccept = true;
            }
            if (http::iequals(k, "content-length"))
            {
                hasContentLength = true;
            }
            req.append(k);
            req.append(": ");
            req.append(v);
            req.append("\r\n");
        }
        if (!hasAccept)
        {
            req.append("Accept: */*\r\n");
        }
        if (!body.empty() && !hasContentLength)
        {
            req.append("Content-Length: ");
            req.append(std::to_string(body.size()));
            req.append("\r\n");
        }
        req.append("\r\n");
        req.append(body);
        return req;
    }

    /**
     * @brief 非阻塞驱动客户端请求（优先经由 Core 的 Router + ForwarderStreamSession 出站，或复用宿主引擎/局部 Reactor）
     */
    template <typename StateT>
    inline void runClientHandlerOnEngine(int fd, const sockaddr_in &peerAddr, std::unique_ptr<Handler> handler,
                                         std::shared_ptr<StateT> state, std::string &errOut,
                                         const transport::TransportConfig *transportCfg, std::string_view sniFallback,
                                         const ClientLoopHooks &loopHooks, std::shared_ptr<ClientWaitBlock> wait,
                                         std::chrono::milliseconds timeout, std::stop_token stopToken,
                                         std::string_view incompleteMsg)
    {
        const bool useForwardSession = (wait != nullptr) && loopHooks.canLaunchForwardSession();
        if (handler == nullptr || (!useForwardSession && fd < 0))
        {
            if (fd >= 0)
            {
                ::close(fd);
            }
            errOut = "invalid client connection";
            return;
        }
        if (fd >= 0)
        {
            handler->onConnect(fd);
        }

        if (transportCfg != nullptr &&
            (transportCfg->enableTls || transportCfg->type != transport::TransportType::TCP))
        {
            transport::TransportConfig tCfg = *transportCfg;
            if (tCfg.sni.empty() && tCfg.host.empty() && !sniFallback.empty())
            {
                tCfg.sni = std::string(sniFallback);
            }
            if (auto tr = transport::attachConfiguredTransport(*handler, tCfg, false); !tr)
            {
                if (fd >= 0)
                {
                    ::close(fd);
                }
                errOut = "TLS/transport setup failed: ";
                errOut += toString(tr.error());
                return;
            }
            if (auto hs = handler->startTransportHandshake(); !hs)
            {
                if (fd >= 0)
                {
                    ::close(fd);
                }
                errOut = "TLS handshake init failed: ";
                errOut += toString(hs.error());
                return;
            }
        }

        const bool useHostEngine =
            !useForwardSession && wait != nullptr && loopHooks.active() &&
            (!loopHooks.isInLoopThread || !loopHooks.isInLoopThread());

        if (useForwardSession || useHostEngine)
        {
            {
                std::lock_guard<std::mutex> lk(wait->mu);
                wait->fd = fd;
                wait->handler = handler.get();
                wait->onDoneNotify = [wait]()
                {
                    {
                        std::lock_guard<std::mutex> lk2(wait->mu);
                        wait->finished = true;
                    }
                    wait->cv.notify_all();
                };
            }

            std::function<void()> closeOnHost;

            if (useForwardSession)
            {
                const Address target =
                    handler->targetAddress().has_value()
                        ? *handler->targetAddress()
                        : Address::fromHostPort(std::string(sniFallback), 0);
                handler->handle();
                auto notifyIncomplete = [wait, state, incompleteMsg]()
                {
                    {
                        std::lock_guard<std::mutex> lk(wait->mu);
                        wait->handler = nullptr;
                        if (!state->completed && wait->asyncError.empty())
                        {
                            if (state->cancelled || wait->cancelRequested)
                            {
                                wait->asyncError = "request cancelled";
                            }
                            else if (state->timedOut)
                            {
                                wait->asyncError = "request timed out";
                            }
                            else
                            {
                                wait->asyncError = std::string(incompleteMsg);
                            }
                        }
                        wait->finished = true;
                    }
                    wait->cv.notify_all();
                };
                auto adapter = std::make_unique<ForwardClientAdapterHandler>(
                    std::move(handler), target, notifyIncomplete);
                [[maybe_unused]] auto detachTok = adapter->addExternalDetachHook(notifyIncomplete);
                closeOnHost = loopHooks.launchForwardSession(target, std::move(adapter), wait, errOut);
                if (!closeOnHost && errOut.empty())
                {
                    errOut = "failed to launch Forwarder session";
                }
                if (!errOut.empty())
                {
                    std::lock_guard<std::mutex> lk(wait->mu);
                    wait->handler = nullptr;
                    wait->finished = true;
                    return;
                }
            }
            else
            {
                [[maybe_unused]] auto detachTok = handler->addExternalDetachHook(
                    [wait, state, incompleteMsg]()
                    {
                        {
                            std::lock_guard<std::mutex> lk(wait->mu);
                            wait->handler = nullptr;
                            if (!state->completed && wait->asyncError.empty())
                            {
                                if (state->cancelled)
                                {
                                    wait->asyncError = "request cancelled";
                                }
                                else if (state->timedOut)
                                {
                                    wait->asyncError = "request timed out";
                                }
                                else
                                {
                                    wait->asyncError = std::string(incompleteMsg);
                                }
                            }
                            wait->finished = true;
                        }
                        wait->cv.notify_all();
                    });

                handler->handle();

                auto *conn = new Connection();
                conn->setFd(fd);
                conn->setPeerAddr(peerAddr);
                conn->setTransport(TransportType::TCP);
                conn->setHandler(std::move(handler));

                loopHooks.postTask(
                    [wait, conn, adopt = loopHooks.adoptConn, flush = loopHooks.flushConn]()
                    {
                        {
                            std::lock_guard<std::mutex> lk(wait->mu);
                            if (wait->cancelRequested || wait->finished)
                            {
                                wait->handler = nullptr;
                                wait->finished = true;
                                wait->cv.notify_all();
                                delete conn;
                                return;
                            }
                        }
                        if (!adopt(conn))
                        {
                            {
                                std::lock_guard<std::mutex> lk(wait->mu);
                                wait->handler = nullptr;
                                wait->asyncError = "failed to register connection in host engine";
                                wait->finished = true;
                            }
                            wait->cv.notify_all();
                            return;
                        }
                        conn->handle();
                        if (flush)
                        {
                            flush(conn->fd());
                        }
                    });

                closeOnHost = [wait, &loopHooks]()
                {
                    loopHooks.postTask(
                        [wait, flush = loopHooks.flushConn]()
                        {
                            Handler *h = nullptr;
                            int hfd = -1;
                            {
                                std::lock_guard<std::mutex> lk(wait->mu);
                                wait->cancelRequested = true;
                                h = wait->handler;
                                hfd = wait->fd;
                            }
                            if (h != nullptr)
                            {
                                h->setCloseAfterResponse(true);
                                if (flush && hfd >= 0)
                                {
                                    flush(hfd);
                                }
                            }
                        });
                };
            }

            std::stop_callback stopCb(stopToken,
                                      [wait, state, &closeOnHost]()
                                      {
                                          {
                                              std::lock_guard<std::mutex> lk(wait->mu);
                                              wait->cancelRequested = true;
                                              state->cancelled = true;
                                              if (!state->completed)
                                              {
                                                  wait->asyncError = "request cancelled";
                                              }
                                              wait->finished = true;
                                          }
                                          wait->cv.notify_all();
                                          if (closeOnHost)
                                          {
                                              closeOnHost();
                                          }
                                      });

            {
                std::unique_lock<std::mutex> lk(wait->mu);
                if (timeout.count() > 0)
                {
                    if (!wait->cv.wait_for(lk, timeout, [&]() { return wait->finished || stopToken.stop_requested(); }))
                    {
                        if (!state->completed)
                        {
                            state->timedOut = true;
                            wait->asyncError = "request timed out";
                        }
                        wait->cancelRequested = true;
                        wait->finished = true;
                        lk.unlock();
                        if (closeOnHost)
                        {
                            closeOnHost();
                        }
                        lk.lock();
                    }
                }
                else
                {
                    wait->cv.wait(lk, [&]() { return wait->finished || stopToken.stop_requested(); });
                }
                if (errOut.empty() && !wait->asyncError.empty())
                {
                    errOut = wait->asyncError;
                }
            }
            if (useForwardSession && closeOnHost)
            {
                closeOnHost();
            }
            if (!state->completed && errOut.empty())
            {
                errOut = state->cancelled ? "request cancelled"
                                          : (state->timedOut ? "request timed out" : std::string(incompleteMsg));
            }
            return;
        }

        // 无宿主引擎钩子或调用本身已位于宿主循环线程上：退回单次局部 Reactor
        Reactor<> reactor;
        if (wait != nullptr)
        {
            std::lock_guard<std::mutex> lk(wait->mu);
            wait->onDoneNotify = [&reactor]() { reactor.stop(); };
        }
        [[maybe_unused]] auto detachTok = handler->addExternalDetachHook(
            [state, &errOut, &reactor]()
            {
                if (!state->completed)
                {
                    if (state->cancelled)
                    {
                        errOut = "request cancelled";
                    }
                    else if (state->timedOut)
                    {
                        errOut = "request timed out";
                    }
                    else if (errOut.empty())
                    {
                        errOut = "connection closed before response completed";
                    }
                }
                reactor.stop();
            });

        handler->handle();

        auto *conn = new Connection();
        conn->setFd(fd);
        conn->setPeerAddr(peerAddr);
        conn->setTransport(TransportType::TCP);
        conn->setHandler(std::move(handler));

        if (!reactor.adoptConnection(conn))
        {
            errOut = "failed to register connection in Reactor";
            return;
        }
        conn->handle();
        reactor.flushConnection(fd);

        uint64_t timeoutTimer = 0;
        if (timeout.count() > 0)
        {
            timeoutTimer = reactor.loop().runAfter(timeout,
                                                   [state, &errOut, &reactor]()
                                                   {
                                                       if (!state->completed)
                                                       {
                                                           state->timedOut = true;
                                                           errOut = "request timed out";
                                                       }
                                                       reactor.stop();
                                                   });
        }

        std::stop_callback stopCb(stopToken,
                                  [state, &errOut, &reactor]()
                                  {
                                      state->cancelled = true;
                                      if (!state->completed)
                                      {
                                          errOut = "request cancelled";
                                      }
                                      reactor.stop();
                                  });

        ServerConfig srvCfg = getServerConfig();
        srvCfg.idleTimeoutSecs = 0;
        if (auto sRes = reactor.serve(srvCfg, getReactorConfig()); !sRes && !state->completed && errOut.empty())
        {
            errOut = "reactor error: ";
            errOut += toString(sRes.error());
        }
        if (timeoutTimer != 0)
        {
            [[maybe_unused]] auto _ = reactor.loop().cancelTimer(timeoutTimer);
        }
        reactor.reset();

        if (!state->completed && errOut.empty())
        {
            errOut = state->cancelled ? "request cancelled"
                                      : (state->timedOut ? "request timed out" : std::string(incompleteMsg));
        }
    }

    template <typename StateT>
    inline void runClientHandlerOnReactor(int fd, const sockaddr_in &peerAddr, std::unique_ptr<Handler> handler,
                                          std::shared_ptr<StateT> state, std::string &errOut,
                                          const transport::TransportConfig *transportCfg, std::string_view sniFallback,
                                          Reactor<> &reactor, std::chrono::milliseconds timeout,
                                          std::stop_token stopToken, std::string_view incompleteMsg)
    {
        (void)reactor;
        runClientHandlerOnEngine(fd, peerAddr, std::move(handler), std::move(state), errOut, transportCfg, sniFallback,
                                 ClientLoopHooks{}, nullptr, timeout, stopToken, incompleteMsg);
    }

    /**
     * @brief 复用 Connector + TransportPipeline(TlsTransport) + HandlerHttp + 宿主 Reactor/Proactor 执行 HTTP(S) 请求
     */
    class HttpClient
    {
    public:
        [[nodiscard]] static HttpClientResponse request(const HttpClientOptions &opts,
                                                        HandlerHttpClient::ChunkCallback onChunk = nullptr,
                                                        std::stop_token stopToken = {})
        {
            HttpClientResponse errResp;
            if (stopToken.stop_requested())
            {
                errResp.error = "request cancelled";
                return errResp;
            }

            if (opts.checkSsrf)
            {
                if (auto ssrf = ssrfCheckUrl(opts.url); !ssrf)
                {
                    errResp.error = ssrf.error();
                    return errResp;
                }
            }

            auto parsed = parseHttpUrl(opts.url);
            if (!parsed)
            {
                errResp.error = parsed.error();
                return errResp;
            }

            int dialFd = -1;
            sockaddr_in peerAddr{};
            if (!opts.loopHooks.canLaunchForwardSession())
            {
                Connector connector(opts.dialerOptions);
                auto dialRes = connector.connectTcp(parsed->host, parsed->port);
                if (!dialRes)
                {
                    errResp.error = "cannot connect to " + parsed->host + ":" + std::to_string(parsed->port);
                    return errResp;
                }
                dialFd = dialRes->fd;
                peerAddr = dialRes->peerAddr;
            }

            const std::string rawReq = buildHttp1Request(opts.method, parsed->path, parsed->host, parsed->port,
                                                         parsed->https, opts.headers, opts.body);

            auto state = std::make_shared<HandlerHttpClient::SharedState>();
            auto wait = std::make_shared<ClientWaitBlock>();

            auto handler = std::make_unique<HandlerHttpClient>(
                rawReq, opts.maxResponseBytes, state, std::move(onChunk),
                [wait]()
                {
                    std::function<void()> notify;
                    {
                        std::lock_guard<std::mutex> lk(wait->mu);
                        notify = wait->onDoneNotify;
                    }
                    if (notify)
                    {
                        notify();
                    }
                });
            handler->setTarget(Address::fromHostPort(parsed->host, parsed->port));

            transport::TransportConfig tCfg = opts.transportConfig.value_or(transport::TransportConfig{});
            if (parsed->https)
            {
                tCfg.enableTls = true;
            }
            const bool useTransport =
                tCfg.enableTls || tCfg.type != transport::TransportType::TCP;

            runClientHandlerOnEngine(dialFd, peerAddr, std::move(handler), state,
                                     state->response.error, useTransport ? &tCfg : nullptr, parsed->host,
                                     opts.loopHooks, wait, opts.timeout, stopToken, "incomplete HTTP response");
            return std::move(state->response);
        }
    };

} // namespace mynet::http
