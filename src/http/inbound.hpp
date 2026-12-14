#pragma once

#include "../handler.hpp"
#include "parser.hpp"
#include "serializer.hpp"
#include <atomic>
#include <memory>

namespace mynet::handler
{

    class HandlerInboundHttpProxy : public HandlerInbound, public http::HttpParser<http::HTTP_MODE::REQUEST>
    {
    public:
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

    private:
        enum class ProxyState : uint8_t
        {
            REQUEST,
            STREAMING,
            ERROR
        };
        ProxyState proxyState_{ProxyState::REQUEST};
        AuthCallback authCallback_{nullptr};
        size_t parserBytes_{0};
        bool headersProcessed_{false};
        bool isConnectMethod_{false};
        std::string uri_{};

    public:
        HandlerInboundHttpProxy() noexcept { pauseAfterHeadersComplete(); }
        ~HandlerInboundHttpProxy() noexcept override = default;

        HandlerInboundHttpProxy(const HandlerInboundHttpProxy &) = delete;
        HandlerInboundHttpProxy &operator=(const HandlerInboundHttpProxy &) = delete;
        HandlerInboundHttpProxy(HandlerInboundHttpProxy &&) = delete;
        HandlerInboundHttpProxy &operator=(HandlerInboundHttpProxy &&) = delete;

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        [[nodiscard]] bool isConnectMethod() const noexcept { return isConnectMethod_; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            resetParser();
            pauseAfterHeadersComplete();
            proxyState_ = ProxyState::REQUEST;
            parserBytes_ = 0;
            headersProcessed_ = false;
            isConnectMethod_ = false;
            uri_.clear();
        }

        void onHeadersComplete() noexcept override
        {
            if (headersProcessed_)
            {
                return;
            }
            headersProcessed_ = true;
            uri_ = url();

            if (authCallback_ && !checkAuth())
            {
                sendError(407, "Proxy-Authenticate: Basic realm=\"Proxy\"");
                return;
            }

            if (method() == HTTP_CONNECT)
            {
                isConnectMethod_ = true;
                command_ = http::proxy::kCmdConnect;
                targetAddress_ = parseTargetAddress(uri_, 443);
                if (!targetAddress_)
                {
                    sendError(400);
                    return;
                }

                static constexpr std::string_view established = "HTTP/1.1 200 Connection Established\r\n\r\n";
                [[maybe_unused]] auto result = pushResponse(established);
                proxyState_ = ProxyState::STREAMING;
                setStage(InboundStage::STREAMING);
                if (requestCallback_)
                {
                    requestCallback_(command_, *targetAddress_);
                }
                return;
            }

            command_ = http::proxy::kCmdPlain;
            targetAddress_ = parseUriAddress(uri_);
            if (!targetAddress_)
            {
                targetAddress_ = extractHostHeader();
            }
            if (!targetAddress_)
            {
                sendError(400);
                return;
            }

            proxyState_ = ProxyState::STREAMING;
            setStage(InboundStage::STREAMING);
            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
        }

        void onParseError([[maybe_unused]] const char *reason) noexcept override { sendError(400); }

        void onMessageComplete() noexcept override { HandlerInbound::onMessageComplete(); }
        void onUpgrade() noexcept override { HandlerInbound::onUpgrade(); }

        void handle() override
        {
            if (proxyState_ != ProxyState::REQUEST || requestBytes() <= parserBytes_)
            {
                return;
            }

            const std::string_view pending(requestBegin() + parserBytes_, requestBytes() - parserBytes_);
            const auto result = http::HttpParser<http::HTTP_MODE::REQUEST>::parse(pending);
            parserBytes_ += result.consumed;

            if (result.failed || proxyState_ == ProxyState::ERROR)
            {
                return;
            }
            if (isConnectMethod_ && headersProcessed_)
            {
                requestConsume(parserBytes_);
                parserBytes_ = 0;
            }
        }

        static std::optional<Address> parseUriAddress(std::string_view uri)
        {
            static constexpr std::string_view httpScheme = "http://";
            static constexpr std::string_view httpsScheme = "https://";
            uint16_t defaultPort = 80;
            if (uri.starts_with(httpScheme))
            {
                uri.remove_prefix(httpScheme.size());
            }
            else if (uri.starts_with(httpsScheme))
            {
                uri.remove_prefix(httpsScheme.size());
                defaultPort = 443;
            }
            else
            {
                return std::nullopt;
            }

            const size_t pathStart = uri.find('/');
            const std::string_view authority = pathStart == std::string_view::npos ? uri : uri.substr(0, pathStart);
            return parseTargetAddress(authority, defaultPort);
        }

        static std::optional<Address> parseTargetAddress(std::string_view authority, uint16_t defaultPort)
        {
            return Address::parseHostPort(authority, defaultPort);
        }

        static std::optional<Address> extractHostHeader(std::string_view headers)
        {
            size_t pos = 0;
            while (pos < headers.size())
            {
                const size_t lineEnd = headers.find("\r\n", pos);
                const std::string_view line =
                    headers.substr(pos, lineEnd == std::string_view::npos ? headers.size() - pos : lineEnd - pos);
                pos = lineEnd == std::string_view::npos ? headers.size() : lineEnd + 2;
                const size_t colon = line.find(':');
                if (colon != std::string_view::npos && http::iequals(line.substr(0, colon), "host"))
                {
                    auto value = line.substr(colon + 1);
                    while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                    {
                        value.remove_prefix(1);
                    }
                    return parseTargetAddress(value, 80);
                }
            }
            return std::nullopt;
        }

    private:
        [[nodiscard]] bool checkAuth() const
        {
            const std::string_view value = headerValue("proxy-authorization");
            if (!http::istartsWith(value, "Basic "))
            {
                return false;
            }
            std::string decoded;
            if (!encoding::base64Decode(value.substr(6), decoded))
            {
                return false;
            }
            const size_t colon = decoded.find(':');
            if (colon == std::string::npos)
            {
                return false;
            }
            return authCallback_(std::string_view(decoded).substr(0, colon),
                                 std::string_view(decoded).substr(colon + 1));
        }

        [[nodiscard]] std::optional<Address> extractHostHeader() const
        {
            for (const auto &[name, value] : headers())
            {
                if (http::iequals(name, "host"))
                {
                    return parseTargetAddress(value, 80);
                }
            }
            return std::nullopt;
        }

        void sendError(int statusCode, std::string_view extraHeader = {}) noexcept
        {
            if (proxyState_ == ProxyState::ERROR)
            {
                return;
            }
            http::Response responseMessage;
            responseMessage.statusCode = statusCode;
            responseMessage.keepAlive = false;
            if (!extraHeader.empty())
            {
                const size_t colon = extraHeader.find(':');
                if (colon != std::string_view::npos)
                {
                    auto value = extraHeader.substr(colon + 1);
                    while (!value.empty() && value.front() == ' ')
                    {
                        value.remove_prefix(1);
                    }
                    responseMessage.headers.push_back({std::string(extraHeader.substr(0, colon)), std::string(value)});
                }
            }
            const std::string response = http::v1::serializeResponse(responseMessage);
            [[maybe_unused]] auto result = pushResponse(response);
            proxyState_ = ProxyState::ERROR;
            setStage(InboundStage::ERROR);
            setCloseAfterResponse(true);
        }
    };

    class HandlerInboundHttp : public HandlerInbound, public http::HttpParser<http::HTTP_MODE::REQUEST>
    {
    public:
        using RequestHandler = std::function<void(http::Request, http::ResponseSink)>;

    private:
        struct ResponseContext
        {
            std::atomic<HandlerInboundHttp *> owner{nullptr};
            std::atomic<bool> active{true};
            uint64_t detachToken{0};
            std::function<void(std::function<void()>)> postTask{};
            bool requestKeepAlive{false};
            bool headRequest{false};
            bool suppressBody{false};
            bool chunked{false};
            bool started{false};
        };

        RequestHandler requestHandler_{};
        bool closeAfterCurrentResponse_{false};
        bool responsePending_{false};
        bool handling_{false};
        bool resumePending_{false};
        std::shared_ptr<ResponseContext> activeResponse_{};

    public:
        HandlerInboundHttp() noexcept = default;
        explicit HandlerInboundHttp(RequestHandler requestHandler) noexcept
            : requestHandler_(std::move(requestHandler))
        {
        }
        ~HandlerInboundHttp() noexcept override = default;

        HandlerInboundHttp(const HandlerInboundHttp &) = delete;
        HandlerInboundHttp &operator=(const HandlerInboundHttp &) = delete;
        HandlerInboundHttp(HandlerInboundHttp &&) = delete;
        HandlerInboundHttp &operator=(HandlerInboundHttp &&) = delete;

        void setRequestHandler(RequestHandler requestHandler) noexcept
        {
            requestHandler_ = std::move(requestHandler);
        }

        void reset() noexcept override
        {
            if (activeResponse_)
            {
                activeResponse_->active.store(false, std::memory_order_release);
                activeResponse_->owner.store(nullptr, std::memory_order_release);
                removeExternalDetachHook(activeResponse_->detachToken);
                activeResponse_.reset();
            }
            HandlerInbound::reset();
            resetParser();
            closeAfterCurrentResponse_ = false;
            responsePending_ = false;
            handling_ = false;
            resumePending_ = false;
        }

        void onMessageComplete() noexcept override
        {
            http::Request request;
            request.method = methodName() == nullptr ? std::string{} : std::string(methodName());
            request.target = url();
            request.majorVersion = static_cast<uint8_t>(httpMajor());
            request.minorVersion = static_cast<uint8_t>(httpMinor());
            const auto authority = headerValue("Host");
            request.authority = authority;
            request.body = body();
            request.keepAlive = keepAlive();
            request.headers.reserve(headers().size());
            for (const auto &[name, value] : headers())
            {
                request.headers.push_back({name, value});
            }

            responsePending_ = true;
            auto context = std::make_shared<ResponseContext>();
            context->owner.store(this, std::memory_order_release);
            context->requestKeepAlive = request.keepAlive;
            context->headRequest = http::iequals(request.method, http::method::kHead);
            context->postTask = loopSchedulerPost();
            activeResponse_ = context;
            const std::weak_ptr<ResponseContext> weakContext = context;
            context->detachToken = addExternalDetachHook([weakContext] {
                if (auto active = weakContext.lock())
                {
                    active->active.store(false, std::memory_order_release);
                    active->owner.store(nullptr, std::memory_order_release);
                }
            });

            http::ResponseSink sink(
                [weakContext](http::ResponseHead head) mutable {
                    return dispatchResponse(weakContext, [head = std::move(head)](HandlerInboundHttp &owner,
                                                                                   ResponseContext &active) mutable {
                        owner.beginResponse(active, std::move(head));
                    });
                },
                [weakContext](std::string chunk) mutable {
                    return dispatchResponse(weakContext, [chunk = std::move(chunk)](HandlerInboundHttp &owner,
                                                                                     ResponseContext &active) mutable {
                        owner.writeResponse(active, std::move(chunk));
                    });
                },
                [weakContext] {
                    return dispatchResponse(weakContext, [](HandlerInboundHttp &owner, ResponseContext &active) {
                        owner.finishResponse(active);
                    });
                },
                [weakContext](std::string reason) mutable {
                    (void)dispatchResponse(weakContext, [reason = std::move(reason)](HandlerInboundHttp &owner,
                                                                                     ResponseContext &active) mutable {
                        owner.failResponse(active, std::move(reason));
                    });
                },
                [weakContext] {
                    (void)dispatchResponse(weakContext, [](HandlerInboundHttp &owner, ResponseContext &active) {
                        owner.cancelResponse(active);
                    });
                });

            if (requestHandler_)
            {
                requestHandler_(std::move(request), sink);
            }
            else
            {
                http::ResponseHead head;
                head.statusCode = 501;
                head.statusText = "Not Implemented";
                head.keepAlive = false;
                (void)sink.begin(std::move(head));
                (void)sink.finish();
            }
            setStage(InboundStage::STREAMING);
        }

        void onParseError([[maybe_unused]] const char *reason) noexcept override
        {
            http::Response response;
            response.statusCode = 400;
            response.keepAlive = false;
            const std::string raw = http::v1::serializeResponse(response);
            [[maybe_unused]] auto result = pushResponse(raw);
            closeAfterCurrentResponse_ = true;
            setCloseAfterResponse(true);
            setStage(InboundStage::ERROR);
        }

        void onUpgrade() noexcept override { HandlerInbound::onUpgrade(); }

        void handle() override
        {
            if (handling_)
            {
                resumePending_ = true;
                return;
            }
            handling_ = true;
            do
            {
                resumePending_ = false;
                while (requestBytes() > 0 && !closeAfterCurrentResponse_ && !responsePending_)
                {
                    const auto result =
                        http::HttpParser<http::HTTP_MODE::REQUEST>::parse({requestBegin(), requestBytes()});
                    if (result.consumed > 0)
                    {
                        requestConsume(result.consumed);
                    }
                    if (result.failed || result.consumed == 0)
                    {
                        break;
                    }
                }
            } while (resumePending_ && !responsePending_ && !closeAfterCurrentResponse_);
            handling_ = false;
        }

    private:
        template <typename F>
        static bool dispatchResponse(const std::weak_ptr<ResponseContext> &weakContext, F &&fn)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return false;
            }
            HandlerInboundHttp *owner = context->owner.load(std::memory_order_acquire);
            if (owner == nullptr)
            {
                return false;
            }
            auto postTask = context->postTask;
            auto task = [context = std::move(context), fn = std::forward<F>(fn)]() mutable {
                if (!context->active.load(std::memory_order_acquire))
                {
                    return;
                }
                HandlerInboundHttp *owner = context->owner.load(std::memory_order_acquire);
                if (owner != nullptr)
                {
                    fn(*owner, *context);
                }
            };
            if (postTask)
            {
                postTask(std::move(task));
            }
            else
            {
                task();
            }
            return true;
        }

        void beginResponse(ResponseContext &context, http::ResponseHead head)
        {
            if (!isActive(context) || head.statusCode < 100 || head.statusCode > 599)
            {
                failResponse(context, "invalid response status");
                return;
            }
            context.started = true;
            context.requestKeepAlive = context.requestKeepAlive && head.keepAlive;
            context.suppressBody = context.headRequest ||
                                   (head.statusCode >= 100 && head.statusCode < 200) || head.statusCode == 204 ||
                                   head.statusCode == 304;
            context.chunked = !context.suppressBody && context.requestKeepAlive;
            const std::string raw = http::v1::serializeResponseHead(head, context.requestKeepAlive, context.chunked);
            if (!pushResponse(raw))
            {
                failResponse(context, "failed to queue response headers");
                return;
            }
            flushAsyncWrite();
            closeAfterCurrentResponse_ = !context.requestKeepAlive;
            setCloseAfterResponse(closeAfterCurrentResponse_);
        }

        void writeResponse(ResponseContext &context, std::string chunk)
        {
            if (!isActive(context) || !context.started)
            {
                return;
            }
            if (context.suppressBody || chunk.empty())
            {
                return;
            }
            const std::string encoded =
                context.chunked ? http::v1::serializeChunk(chunk) : std::move(chunk);
            if (encoded.empty() || !pushResponse(encoded))
            {
                failResponse(context, "failed to queue response body");
                return;
            }
            flushAsyncWrite();
        }

        void finishResponse(ResponseContext &context)
        {
            if (!isActive(context) || !context.started)
            {
                failResponse(context, "response finished before begin");
                return;
            }
            if (context.chunked && !pushResponse(http::v1::serializeChunkTerminator()))
            {
                failResponse(context, "failed to queue response terminator");
                return;
            }
            flushAsyncWrite();
            completeResponse(context);
        }

        void failResponse(ResponseContext &context, std::string reason)
        {
            if (!isActive(context))
            {
                return;
            }
            LOG_WARN("HandlerInboundHttp: response stream failed: {}", reason);
            if (!context.started)
            {
                http::Response response;
                response.statusCode = 500;
                response.keepAlive = false;
                const std::string raw = http::v1::serializeResponse(response);
                [[maybe_unused]] auto queued = pushResponse(raw);
            }
            closeAfterCurrentResponse_ = true;
            setCloseAfterResponse(true);
            completeResponse(context);
        }

        void cancelResponse(ResponseContext &context)
        {
            if (!isActive(context))
            {
                return;
            }
            closeAfterCurrentResponse_ = true;
            setCloseAfterResponse(true);
            completeResponse(context);
        }

        [[nodiscard]] bool isActive(const ResponseContext &context) const noexcept
        {
            return context.active.load(std::memory_order_acquire) && activeResponse_.get() == &context;
        }

        void completeResponse(ResponseContext &context)
        {
            if (!isActive(context))
            {
                return;
            }
            context.active.store(false, std::memory_order_release);
            context.owner.store(nullptr, std::memory_order_release);
            removeExternalDetachHook(context.detachToken);
            activeResponse_.reset();
            responsePending_ = false;
            if (closeAfterCurrentResponse_)
            {
                setCloseAfterResponse(true);
                return;
            }
            if (handling_)
            {
                resumePending_ = true;
            }
            else
            {
                handle();
            }
        }
    };

} // namespace mynet::handler
