#pragma once

/**
 * @file http/outbound.hpp
 * @brief HTTP/1.x outbound proxy handler and shared outbound connection runtime.
 */

#include "../configHolder.hpp"
#include "../connection.hpp"
#include "../connector.hpp"
#include "../error.hpp"
#include "../handler.hpp"
#include "../proxyTunnelTransport.hpp"
#include "../reactor.hpp"
#include "../transportStack.hpp"
#include "parser.hpp"
#include "serializer.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::handler
{

    class HandlerOutboundHttp : public Handler
    {
    public:
        struct RequestContext
        {
            std::atomic<HandlerOutboundHttp *> owner{nullptr};
            std::atomic<bool> active{true};
            uint64_t detachToken{0};
            std::function<void(std::function<void()>)> postTask{};
            std::function<bool()> isInLoopThread{};
            http::MessageEvents<http::ResponseHead> responseEvents{};
            http::ResponseHead responseHead{};
            std::string pendingResponseBody{};
            bool responseHeadersReceived{false};
            bool responsePaused{false};
            bool responseCompleted{false};
        };

    private:
        enum class Step : uint8_t
        {
            SEND_CONNECT,
            RECV_CONNECT,
            DONE
        };
        Step step_{Step::SEND_CONNECT};
        bool proxyMode_{false};
        std::string username_{};
        std::string password_{};
        size_t parserBytes_{0};
        http::HttpParser<http::HTTP_MODE::RESPONSE> parser_{};
        std::shared_ptr<RequestContext> requestContext_{};
        bool interimResponse_{false};

        struct RequestSinkTraits
        {
            static void begin(HandlerOutboundHttp &, RequestContext &, http::RequestHead) {}
            static http::WriteStatus write(HandlerOutboundHttp &owner, RequestContext &context, std::string chunk)
            {
                return owner.writeRequestBody(context, std::move(chunk), false);
            }
            static bool finish(HandlerOutboundHttp &owner, RequestContext &context)
            {
                return owner.writeRequestBody(context, {}, true) == http::WriteStatus::OK;
            }
            static void fail(HandlerOutboundHttp &owner, RequestContext &context, std::string reason)
            {
                LOG_WARN("HandlerOutboundHttp: request failed: {}", reason);
                owner.cancelRequest(context);
            }
            static void cancel(HandlerOutboundHttp &owner, RequestContext &context) { owner.cancelRequest(context); }
        };

        struct ResponseReaderTraits
        {
            static void setEvents(HandlerOutboundHttp &owner, RequestContext &context,
                                  http::MessageEvents<http::ResponseHead> events)
            {
                owner.setResponseEvents(context, std::move(events));
            }
            static void pause(HandlerOutboundHttp &, RequestContext &context) { context.responsePaused = true; }
            static void resume(HandlerOutboundHttp &owner, RequestContext &context)
            {
                context.responsePaused = false;
                owner.flushResponseEvents(context);
            }
            static void cancel(HandlerOutboundHttp &owner, RequestContext &context) { owner.cancelRequest(context); }
        };

        void setResponseEvents(RequestContext &context, http::MessageEvents<http::ResponseHead> events)
        {
            context.responseEvents = std::move(events);
            flushResponseEvents(context);
        }

        void flushResponseEvents(RequestContext &context)
        {
            if (context.responsePaused || (!context.responseEvents.onHeaders && !context.responseEvents.onBodyChunk &&
                                           !context.responseEvents.onComplete && !context.responseEvents.onError))
            {
                return;
            }
            if (!context.responseHeadersReceived)
            {
                return;
            }
            if (context.responseEvents.onHeaders)
            {
                context.responseEvents.onHeaders(context.responseHead);
                context.responseEvents.onHeaders = {};
            }
            if (!context.pendingResponseBody.empty() && context.responseEvents.onBodyChunk)
            {
                auto body = std::move(context.pendingResponseBody);
                context.pendingResponseBody.clear();
                context.responseEvents.onBodyChunk(body);
            }
            if (context.responseCompleted)
            {
                if (context.responseEvents.onComplete)
                {
                    context.responseEvents.onComplete();
                }
                context.responseEvents = {};
            }
        }

        void completeRequest()
        {
            if (requestContext_ == nullptr)
            {
                return;
            }
            requestContext_->responseCompleted = true;
            flushResponseEvents(*requestContext_);
            detachRequestContext(*requestContext_);
            requestContext_.reset();
        }

        void detachRequestContext(RequestContext &context) noexcept
        {
            context.active.store(false, std::memory_order_release);
            context.owner.store(nullptr, std::memory_order_release);
            removeExternalDetachHook(context.detachToken);
            context.detachToken = 0;
        }

        [[nodiscard]] http::WriteStatus writeRequestBody(RequestContext &context, std::string chunk, bool endStream)
        {
            if (proxyMode_ || requestContext_.get() != &context || step_ != Step::DONE)
            {
                return http::WriteStatus::CLOSED;
            }
            if (!chunk.empty())
            {
                std::string encoded = http::HttpSerializer<http::HTTP_MODE::REQUEST>::serializeChunk(chunk);
                if (encoded.empty() || !pushResponse(std::move(encoded)))
                {
                    return http::WriteStatus::CLOSED;
                }
            }
            if (endStream)
            {
                if (!pushResponse(
                        std::string(http::HttpSerializer<http::HTTP_MODE::REQUEST>::serializeChunkTerminator())))
                {
                    return http::WriteStatus::CLOSED;
                }
            }
            return http::WriteStatus::OK;
        }

        void cancelRequest(RequestContext &context)
        {
            if (requestContext_.get() != &context)
            {
                return;
            }
            detachRequestContext(context);
            requestContext_.reset();
            setCloseAfterResponse(true);
        }

        void initParser() noexcept
        {
            parser_.setCallbacks({
                .ctx = this,
                .onHeadersComplete = [](void *ctx) noexcept
                { static_cast<HandlerOutboundHttp *>(ctx)->onParserHeadersComplete(); },
                .onBodyChunk = [](void *ctx, std::string_view chunk) noexcept
                { static_cast<HandlerOutboundHttp *>(ctx)->onParserBodyChunk(chunk); },
                .onMessageComplete = [](void *ctx) noexcept
                { static_cast<HandlerOutboundHttp *>(ctx)->onParserMessageComplete(); },
                .onParseError = [](void *ctx, const char *reason) noexcept
                { static_cast<HandlerOutboundHttp *>(ctx)->onParserError(reason); },
                .onUpgrade = [](void *ctx) noexcept { static_cast<HandlerOutboundHttp *>(ctx)->Handler::onUpgrade(); },
            });
            parser_.pauseAfterHeadersComplete(proxyMode_);
        }

        void onParserBodyChunk(std::string_view chunk) noexcept
        {
            if (proxyMode_ || requestContext_ == nullptr || chunk.empty())
            {
                return;
            }
            auto &context = *requestContext_;
            if (context.responseEvents.onBodyChunk && !context.responsePaused)
            {
                context.responseEvents.onBodyChunk(chunk);
            }
            else
            {
                context.pendingResponseBody.append(chunk);
            }
        }

        void onParserMessageComplete() noexcept
        {
            interimResponse_ =
                !proxyMode_ && parser_.statusCode() >= 100 && parser_.statusCode() < 200 && parser_.statusCode() != 101;
            if (!proxyMode_ && !interimResponse_ && requestContext_ != nullptr)
            {
                requestContext_->responseCompleted = true;
                flushResponseEvents(*requestContext_);
            }
            Handler::onMessageComplete();
        }

        void onParserHeadersComplete() noexcept
        {
            if (!proxyMode_)
            {
                if (parser_.statusCode() >= 100 && parser_.statusCode() < 200 && parser_.statusCode() != 101)
                {
                    return;
                }
                if (requestContext_ != nullptr)
                {
                    requestContext_->responseHeadersReceived = true;
                    requestContext_->responseHead.statusCode = parser_.statusCode();
                    requestContext_->responseHead.headers.clear();
                    for (const auto &[name, value] : parser_.headers())
                    {
                        requestContext_->responseHead.headers.push_back({name, value});
                    }
                    flushResponseEvents(*requestContext_);
                }
                return;
            }
            step_ = Step::DONE;
            if (parser_.statusCode() != 200)
            {
                Handler::onParseError("HandlerOutboundHttp: CONNECT rejected by upstream HTTP proxy");
                setCloseAfterResponse(true);
                return;
            }
            setStage(OutboundStage::STREAMING);
        }

        void onParserError(const char *reason) noexcept
        {
            step_ = Step::DONE;
            if (!proxyMode_ && requestContext_ != nullptr)
            {
                if (requestContext_->responseEvents.onError)
                {
                    requestContext_->responseEvents.onError(reason);
                }
                detachRequestContext(*requestContext_);
                requestContext_.reset();
            }
            Handler::onParseError(reason);
            setCloseAfterResponse(true);
        }

    public:
        HandlerOutboundHttp() noexcept
        {
            step_ = Step::DONE;
            parser_.enableStreamingBody();
            initParser();
        }
        HandlerOutboundHttp(std::string_view username, std::string_view password, const Address &target)
            : Handler(target),
              proxyMode_(true),
              username_(username),
              password_(password)
        {
            initParser();
        }
        explicit HandlerOutboundHttp(const Address &target)
            : Handler(target),
              proxyMode_(true)
        {
            initParser();
        }

        void reset() noexcept override
        {
            if (requestContext_ != nullptr)
            {
                detachRequestContext(*requestContext_);
                requestContext_.reset();
            }
            Handler::reset();
            parser_.resetParser();
            parser_.pauseAfterHeadersComplete(proxyMode_);
            parser_.enableStreamingBody(!proxyMode_);
            step_ = proxyMode_ ? Step::SEND_CONNECT : Step::DONE;
            parserBytes_ = 0;
            interimResponse_ = false;
        }

        void onEof() noexcept override { parser_.onEof(); }

        [[nodiscard]] Result<http::OutgoingRequest> openRequest(http::RequestHead head)
        {
            if (proxyMode_ || step_ != Step::DONE || requestContext_ != nullptr || parser_.parseFailed())
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            auto context = std::make_shared<RequestContext>();
            context->owner.store(this, std::memory_order_release);
            context->postTask = loopSchedulerPost();
            context->isInLoopThread = loopSchedulerInThread();
            const std::weak_ptr<RequestContext> weakContext = context;
            context->detachToken = addExternalDetachHook(
                [weakContext]
                {
                    if (auto active = weakContext.lock())
                    {
                        active->active.store(false, std::memory_order_release);
                        active->owner.store(nullptr, std::memory_order_release);
                    }
                });
            http::Request request = http::requestFromHead(std::move(head));
            std::string wireHead = http::HttpSerializer<http::HTTP_MODE::REQUEST>::serializeHead(request, true);
            if (!pushResponse(std::move(wireHead)))
            {
                detachRequestContext(*context);
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            requestContext_ = context;
            auto requestSink = http::MessageSinkAdapter<HandlerOutboundHttp, RequestContext, http::RequestHead,
                                                        RequestSinkTraits>::createStarted(context);
            auto responseReader = http::MessageReaderAdapter<HandlerOutboundHttp, RequestContext, http::ResponseHead,
                                                             ResponseReaderTraits>::create(context);
            return http::OutgoingRequest{.request = std::move(requestSink), .response = std::move(responseReader)};
        }

        void handle() override
        {
            if (!proxyMode_)
            {
                while (requestContext_ != nullptr && !requestContext_->responsePaused && requestBytes() > parserBytes_)
                {
                    const std::string_view pending(requestBegin() + parserBytes_, requestBytes() - parserBytes_);
                    const auto result = parser_.parse(pending);
                    parserBytes_ += result.consumed;
                    if (result.messageComplete)
                    {
                        requestConsume(parserBytes_);
                        parserBytes_ = 0;
                        parser_.resetParser();
                        parser_.enableStreamingBody();
                        if (interimResponse_)
                        {
                            interimResponse_ = false;
                            continue;
                        }
                        completeRequest();
                    }
                    if (parserBytes_ > 0)
                    {
                        requestConsume(parserBytes_);
                        parserBytes_ = 0;
                    }
                    return;
                }
                return;
            }
            switch (step_)
            {
            case Step::SEND_CONNECT:
            {
                const std::string endpoint = target().toString();
                http::Request connectReq;
                connectReq.method = "CONNECT";
                connectReq.target = endpoint;
                connectReq.authority = endpoint;
                connectReq.headers.push_back({"User-Agent", "mynet/1.0"});
                connectReq.headers.push_back({"Proxy-Connection", "Keep-Alive"});
                if (!username_.empty())
                {
                    std::string cred = username_ + ":" + password_;
                    std::span<const uint8_t> credSpan(reinterpret_cast<const uint8_t *>(cred.data()), cred.size());
                    connectReq.headers.push_back(
                        {"Proxy-Authorization", "Basic " + encoding::base64Encode(credSpan)});
                }
                [[maybe_unused]] auto _ =
                    pushResponse(http::HttpSerializer<http::HTTP_MODE::REQUEST>::serializeHead(connectReq));
                step_ = Step::RECV_CONNECT;
                setStage(OutboundStage::CONNECTING);
                break;
            }
            case Step::RECV_CONNECT:
            {
                if (requestBytes() <= parserBytes_)
                {
                    return;
                }
                const std::string_view pending(requestBegin() + parserBytes_, requestBytes() - parserBytes_);
                const auto result = parser_.parse(pending);
                parserBytes_ += result.consumed;
                if (result.headersComplete)
                {
                    requestConsume(parserBytes_);
                    parserBytes_ = 0;
                }
                break;
            }
            case Step::DONE:
                break;
            }
        }

    public:
        struct ParsedUrl
        {
            bool https{false};
            std::string host{};
            uint16_t port{80};
            std::string path{"/"};
        };

        [[nodiscard]] static inline std::expected<ParsedUrl, std::string> parseUrl(std::string_view urlStr)
        {
            ParsedUrl parsed;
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
            std::atomic<int64_t> lastActivityMs{0};

            static inline int64_t nowSteadyMs() noexcept
            {
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now().time_since_epoch())
                    .count();
            }

            inline void touchActivity() noexcept
            {
                lastActivityMs.store(nowSteadyMs(), std::memory_order_release);
            }
        };

        struct RoutedDialResult
        {
            int fd{-1};
            sockaddr_in peerAddr{};
            std::unique_ptr<Handler> proxyHandler{}; ///< 非空表示通过 ProxyTunnelTransport 叠层到客户端 Handler 之下
            std::string outboundTag{};
        };

        /**
         * @brief 宿主 Reactor / Proactor 客户端连接注入钩子（避免为单次 HTTP/OpenAI 出站新开独立事件循环）
         */
        struct ClientLoopHooks
        {
            using RoutedDialFn =
                std::function<bool(const Address &target, int &outFd, sockaddr_in &outPeer, std::string &errOut)>;
            using RoutedTunnelDialFn =
                std::function<bool(const Address &target, std::string_view outboundOverride,
                                   std::string_view inboundTag, RoutedDialResult &outRes, std::string &errOut)>;

            std::function<void(std::function<void()>)> postTask{};
            std::function<bool(Connection *)> adoptConn{};
            std::function<void(int)> flushConn{};
            std::function<bool()> isInLoopThread{};
            RoutedDialFn routeAndDial{};
            RoutedTunnelDialFn routeAndDialTunnel{};

            [[nodiscard]] inline bool active() const noexcept
            {
                return static_cast<bool>(postTask) && static_cast<bool>(adoptConn);
            }
        };

        template <typename EngineT>
        [[nodiscard]] static inline ClientLoopHooks makeClientLoopHooks(EngineT &engine)
        {
            ClientLoopHooks h;
            h.postTask = [&engine](std::function<void()> task) { engine.loop().queueInLoop(std::move(task)); };
            h.adoptConn = [&engine](Connection *conn) { return engine.adoptConnection(conn); };
            h.flushConn = [&engine](int fd) { engine.flushConnection(fd); };
            h.isInLoopThread = [&engine]() { return engine.loop().isInLoopThread(); };
            return h;
        }

        /**
         * @brief 非阻塞驱动一条已发起连接的客户端 Connection（优先复用宿主 Reactor/Proactor；无宿主循环时退回局部
         * Reactor）
         */
        template <typename StateT>
        static inline void runClientHandlerOnEngine(int fd, const sockaddr_in &peerAddr,
                                                    std::unique_ptr<Handler> handler, std::shared_ptr<StateT> state,
                                                    std::string &errOut, const transport::TransportConfig *transportCfg,
                                                    std::string_view sniFallback, const ClientLoopHooks &loopHooks,
                                                    std::shared_ptr<ClientWaitBlock> wait,
                                                    std::chrono::milliseconds timeout, std::stop_token stopToken,
                                                    std::string_view incompleteMsg,
                                                    std::unique_ptr<Handler> proxyHandler = nullptr)
        {
            if (handler == nullptr || fd < 0)
            {
                if (fd >= 0)
                {
                    ::close(fd);
                }
                errOut = "invalid client connection";
                return;
            }
            handler->onConnect(fd);

            const bool hasProxy = (proxyHandler != nullptr);
            if (hasProxy)
            {
                auto proxyLayers = proxyHandler->transportPipeline().takeLayers();
                for (auto &layer : proxyLayers)
                {
                    handler->addTransportLayer(std::move(layer));
                }
                handler->addTransportLayer(
                    std::make_unique<transport::ProxyTunnelTransport>(std::move(proxyHandler)));
            }

            const bool hasTargetTransport =
                (transportCfg != nullptr &&
                 (transportCfg->enableTls || transportCfg->type != transport::TransportType::TCP));
            if (hasTargetTransport)
            {
                transport::TransportConfig tCfg = *transportCfg;
                if (tCfg.sni.empty() && tCfg.host.empty() && !sniFallback.empty())
                {
                    tCfg.sni = std::string(sniFallback);
                }
                if (auto tr = transport::attachConfiguredTransport(*handler, tCfg, false); !tr)
                {
                    ::close(fd);
                    errOut = "TLS/transport setup failed: ";
                    errOut += toString(tr.error());
                    return;
                }
            }

            if (hasProxy || hasTargetTransport)
            {
                if (auto hs = handler->startTransportHandshake(); !hs)
                {
                    ::close(fd);
                    errOut = hasProxy ? "proxy/TLS handshake init failed: " : "TLS handshake init failed: ";
                    errOut += toString(hs.error());
                    return;
                }
                if (handler->transportPipeline().hasFailed())
                {
                    ::close(fd);
                    errOut = hasProxy ? "proxy handshake init failed" : "TLS handshake init failed";
                    return;
                }
            }

            const bool useHostEngine =
                wait != nullptr && loopHooks.active() && (!loopHooks.isInLoopThread || !loopHooks.isInLoopThread());

            if (useHostEngine)
            {
                {
                    std::lock_guard<std::mutex> lk(wait->mu);
                    wait->fd = fd;
                    wait->handler = handler.get();
                    const std::weak_ptr<ClientWaitBlock> weakWait = wait;
                    wait->onDoneNotify = [weakWait]()
                    {
                        const auto waitBlock = weakWait.lock();
                        if (waitBlock == nullptr)
                        {
                            return;
                        }
                        {
                            std::lock_guard<std::mutex> lk2(waitBlock->mu);
                            waitBlock->finished = true;
                        }
                        waitBlock->cv.notify_all();
                    };
                }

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

                auto closeOnHost = [&]()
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
                                              closeOnHost();
                                          });

                {
                    std::unique_lock<std::mutex> lk(wait->mu);
                    if (timeout.count() > 0)
                    {
                        if (wait->lastActivityMs.load(std::memory_order_acquire) == 0)
                        {
                            wait->touchActivity();
                        }
                        while (!wait->finished && !stopToken.stop_requested())
                        {
                            const int64_t lastMs = wait->lastActivityMs.load(std::memory_order_acquire);
                            const int64_t idleMs = ClientWaitBlock::nowSteadyMs() - lastMs;
                            const auto remaining = timeout - std::chrono::milliseconds(std::max<int64_t>(0, idleMs));
                            if (remaining.count() <= 0)
                            {
                                if (!state->completed)
                                {
                                    state->timedOut = true;
                                    wait->asyncError = "request idle timed out";
                                }
                                wait->cancelRequested = true;
                                wait->finished = true;
                                lk.unlock();
                                closeOnHost();
                                lk.lock();
                                break;
                            }
                            wait->cv.wait_for(lk, remaining,
                                              [&]() { return wait->finished || stopToken.stop_requested(); });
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
        static inline void
        runClientHandlerOnReactor(int fd, const sockaddr_in &peerAddr, std::unique_ptr<Handler> handler,
                                  std::shared_ptr<StateT> state, std::string &errOut,
                                  const transport::TransportConfig *transportCfg, std::string_view sniFallback,
                                  Reactor<> &reactor, std::chrono::milliseconds timeout, std::stop_token stopToken,
                                  std::string_view incompleteMsg)
        {
            (void)reactor;
            runClientHandlerOnEngine(fd, peerAddr, std::move(handler), std::move(state), errOut, transportCfg,
                                     sniFallback, ClientLoopHooks{}, nullptr, timeout, stopToken, incompleteMsg);
        }
    };

} // namespace mynet::handler
