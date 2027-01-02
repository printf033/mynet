#pragma once

#include "../handler.hpp"
#include "parser.hpp"
#include "common.hpp"
#include "serializer.hpp"
#include <atomic>
#include <memory>

namespace mynet::handler
{

    class HandlerInboundHttp : public Handler
    {
    public:
        using RequestHandler = std::function<void(http::IncomingRequest)>;
        using StreamHandlerFactory = http::StreamHandlerFactory;
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

    private:
        enum class StreamState : uint8_t
        {
            PARSING,
            STREAMING,
            ERROR
        };

        struct ResponseContext
        {
            std::atomic<HandlerInboundHttp *> owner{nullptr};
            std::atomic<bool> active{true};
            uint64_t detachToken{0};
            std::function<void(std::function<void()>)> postTask{};
            std::function<bool()> isInLoopThread{};
            http::MessageEvents<http::RequestHead> requestEvents{};
            std::string requestRxBuffer{};
            bool requestEventsRegistered{false};
            bool requestPaused{false};
            bool requestPendingEndStream{false};
            bool requestCompleted{false};
            bool requestKeepAlive{false};
            bool headRequest{false};
            bool suppressBody{false};
            bool chunked{false};
            bool started{false};
            std::shared_ptr<http::StreamHandler> streamHandler{};
        };

        struct RequestReaderTraits
        {
            static void setEvents(HandlerInboundHttp &owner, ResponseContext &context,
                                  http::MessageEvents<http::RequestHead> events)
            {
                owner.setRequestReaderEvents(context, std::move(events));
            }
            static void pause(HandlerInboundHttp &owner, ResponseContext &context) { owner.pauseRequest(context); }
            static void resume(HandlerInboundHttp &owner, ResponseContext &context) { owner.resumeRequest(context); }
            static void cancel(HandlerInboundHttp &owner, ResponseContext &context) { owner.cancelResponse(context); }
        };

        struct ResponseSinkTraits
        {
            static void begin(HandlerInboundHttp &owner, ResponseContext &context, http::ResponseHead head)
            {
                owner.beginResponse(context, std::move(head));
            }
            static http::WriteStatus write(HandlerInboundHttp &owner, ResponseContext &context, std::string chunk)
            {
                return owner.writeResponse(context, std::move(chunk));
            }
            static bool finish(HandlerInboundHttp &owner, ResponseContext &context)
            {
                owner.finishResponse(context);
                return true;
            }
            static void fail(HandlerInboundHttp &owner, ResponseContext &context, std::string reason)
            {
                owner.failResponse(context, std::move(reason));
            }
            static void cancel(HandlerInboundHttp &owner, ResponseContext &context) { owner.cancelResponse(context); }
        };

        RequestHandler requestHandler_{};
        StreamHandlerFactory streamHandlerFactory_{};
        AuthCallback authCallback_{nullptr};
        StreamState streamState_{StreamState::PARSING};
        size_t parserBytes_{0};
        bool headersProcessed_{false};
        bool isConnectMethod_{false};
        bool closeAfterCurrentResponse_{false};
        bool responsePending_{false};
        bool handling_{false};
        bool resumePending_{false};
        struct PendingForwardRequest
        {
            std::string raw{};
            Address target{};
        };
        std::optional<PendingForwardRequest> pendingForwardRequest_{};
        std::string uri_{};
        std::shared_ptr<ResponseContext> activeResponse_{};
        http::HttpParser<http::HTTP_MODE::REQUEST> parser_{};

        void initParser() noexcept
        {
            parser_.setCallbacks({
                .ctx = this,
                .onHeadersComplete = [](void *ctx) noexcept
                { static_cast<HandlerInboundHttp *>(ctx)->onParserHeadersComplete(); },
                .onBodyChunk = [](void *ctx, std::string_view chunk) noexcept
                { static_cast<HandlerInboundHttp *>(ctx)->onParserBodyChunk(chunk); },
                .onMessageComplete = [](void *ctx) noexcept
                { static_cast<HandlerInboundHttp *>(ctx)->onParserMessageComplete(); },
                .onParseError = [](void *ctx, const char *) noexcept
                { static_cast<HandlerInboundHttp *>(ctx)->sendError(400); },
                .onUpgrade = [](void *ctx) noexcept
                { static_cast<HandlerInboundHttp *>(ctx)->Handler::onUpgrade(); },
            });
        }

    public:
        HandlerInboundHttp() noexcept { initParser(); }
        explicit HandlerInboundHttp(RequestHandler requestHandler) noexcept
            : requestHandler_(std::move(requestHandler))
        {
            initParser();
            parser_.enableStreamingBody(static_cast<bool>(requestHandler_));
        }
        ~HandlerInboundHttp() noexcept override = default;

        HandlerInboundHttp(const HandlerInboundHttp &) = delete;
        HandlerInboundHttp &operator=(const HandlerInboundHttp &) = delete;
        HandlerInboundHttp(HandlerInboundHttp &&) = delete;
        HandlerInboundHttp &operator=(HandlerInboundHttp &&) = delete;

        void setRequestHandler(RequestHandler requestHandler) noexcept
        {
            requestHandler_ = std::move(requestHandler);
            parser_.enableStreamingBody(static_cast<bool>(requestHandler_));
        }

        void setStreamHandlerFactory(StreamHandlerFactory factory) noexcept
        {
            streamHandlerFactory_ = std::move(factory);
            requestHandler_ = [this](http::IncomingRequest incoming)
            {
                if (incoming.streamHandler)
                {
                    incoming.streamHandler->onRequest(std::move(incoming));
                }
            };
            parser_.enableStreamingBody(static_cast<bool>(requestHandler_) || static_cast<bool>(streamHandlerFactory_));
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        [[nodiscard]] bool forwardRequest(const http::RequestHead &head, std::string_view body,
                                          std::optional<Address> target = std::nullopt)
        {
            if (!requestCallback_ || pendingForwardRequest_.has_value())
            {
                return false;
            }
            if (!target.has_value())
            {
                if (!head.authority.empty())
                {
                    target = parseTargetAddress(head.authority, 80);
                }
                if (!target.has_value())
                {
                    for (const auto &[name, value] : head.headers)
                    {
                        if (http::iequals(name, "host"))
                        {
                            target = parseTargetAddress(value, 80);
                            break;
                        }
                    }
                }
            }
            if (!target.has_value())
            {
                return false;
            }

            http::Request request = http::requestFromHead(head);
            request.body = std::string(body);
            pendingForwardRequest_ = PendingForwardRequest{
                .raw = http::HttpSerializer<http::HTTP_MODE::REQUEST>::serialize(request),
                .target = std::move(*target),
            };
            return true;
        }

        void completeForwardRequest()
        {
            if (!pendingForwardRequest_.has_value())
            {
                return;
            }

            if (requestBytes() > 0)
            {
                std::string remaining(requestBegin(), requestBytes());
                requestBuffer_.reset();
                if (!appendRequest(pendingForwardRequest_->raw) || !appendRequest(remaining))
                {
                    if (activeResponse_ && isActive(*activeResponse_))
                    {
                        failResponse(*activeResponse_, "failed to queue forwarded request");
                    }
                    pendingForwardRequest_.reset();
                    return;
                }
            }
            else if (!appendRequest(pendingForwardRequest_->raw))
            {
                if (activeResponse_ && isActive(*activeResponse_))
                {
                    failResponse(*activeResponse_, "failed to queue forwarded request");
                }
                pendingForwardRequest_.reset();
                return;
            }

            const Address target = std::move(pendingForwardRequest_->target);
            pendingForwardRequest_.reset();
            if (activeResponse_)
            {
                activeResponse_->active.store(false, std::memory_order_release);
                activeResponse_->owner.store(nullptr, std::memory_order_release);
                activeResponse_->requestEvents = {};
                activeResponse_->requestRxBuffer.clear();
                removeExternalDetachHook(activeResponse_->detachToken);
                activeResponse_.reset();
            }
            responsePending_ = false;
            headersProcessed_ = false;
            isConnectMethod_ = false;
            uri_.clear();
            closeAfterCurrentResponse_ = false;
            streamState_ = StreamState::STREAMING;
            targetAddress_ = target;
            command_ = http::proxy::kCmdPlain;
            setStage(InboundStage::STREAMING);
            requestCallback_(command_, *targetAddress_);
        }

        [[nodiscard]] bool isConnectMethod() const noexcept { return isConnectMethod_; }
        [[nodiscard]] inline InboundStage stage() const noexcept { return inboundStage(); }

        void reset() noexcept override
        {
            if (activeResponse_)
            {
                activeResponse_->active.store(false, std::memory_order_release);
                activeResponse_->owner.store(nullptr, std::memory_order_release);
                removeExternalDetachHook(activeResponse_->detachToken);
                activeResponse_.reset();
            }
            Handler::reset();
            parser_.resetParser();
            streamState_ = StreamState::PARSING;
            parserBytes_ = 0;
            headersProcessed_ = false;
            isConnectMethod_ = false;
            closeAfterCurrentResponse_ = false;
            responsePending_ = false;
            handling_ = false;
            resumePending_ = false;
            pendingForwardRequest_.reset();
            uri_.clear();
        }

        void onParserHeadersComplete() noexcept
        {
            if (headersProcessed_)
            {
                return;
            }
            headersProcessed_ = true;
            uri_ = parser_.url();
            isConnectMethod_ = (parser_.method() == HTTP_CONNECT);

            if (authCallback_ && !checkAuth())
            {
                sendError(407, "Proxy-Authenticate: Basic realm=\"Proxy\"");
                return;
            }

            if (requestHandler_)
            {
                dispatchRequest();
                return;
            }

            if (!requestCallback_ && !authCallback_ && !isConnectMethod_)
            {
                return;
            }

            if (isConnectMethod_)
            {
                command_ = http::proxy::kCmdConnect;
                targetAddress_ = parseTargetAddress(uri_, 443);
                if (!targetAddress_)
                {
                    sendError(400);
                    return;
                }

                static constexpr std::string_view established = "HTTP/1.1 200 Connection Established\r\n\r\n";
                [[maybe_unused]] auto result = pushResponse(established);
                streamState_ = StreamState::STREAMING;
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

            streamState_ = StreamState::STREAMING;
            setStage(InboundStage::STREAMING);
            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
        }

        void onParserBodyChunk(std::string_view chunk) noexcept
        {
            auto context = activeResponse_;
            if (!context || !isActive(*context) || context->requestCompleted || chunk.empty())
            {
                return;
            }
            if (context->requestPaused || !context->requestEventsRegistered)
            {
                if (context->requestRxBuffer.size() + chunk.size() > maxRequestBytes_)
                {
                    failResponse(*context, "request body exceeds buffer limit");
                    return;
                }
                context->requestRxBuffer.append(chunk);
                return;
            }
            auto onBody = context->requestEvents.onBodyChunk;
            if (onBody)
            {
                onBody(chunk);
            }
        }

        void onParserMessageComplete() noexcept
        {
            auto context = activeResponse_;
            if (context && isActive(*context))
            {
                if (context->requestPaused || !context->requestEventsRegistered)
                {
                    context->requestPendingEndStream = true;
                }
                else
                {
                    completeRequestBody(*context);
                }
                return;
            }
            if (streamState_ != StreamState::PARSING)
            {
                Handler::onMessageComplete();
            }
        }

        void handle() override
        {
            const auto requestBodyActive = [this]
            {
                return requestHandler_ && activeResponse_ != nullptr && isActive(*activeResponse_) &&
                       !activeResponse_->requestCompleted;
            };
            if (streamState_ != StreamState::PARSING && !requestBodyActive())
            {
                return;
            }

            if (!requestHandler_ && (requestCallback_ || authCallback_ || isConnectMethod_))
            {
                if (requestBytes() <= parserBytes_)
                {
                    return;
                }
                const std::string_view pending(requestBegin() + parserBytes_, requestBytes() - parserBytes_);
                const auto result = parser_.parse(pending);
                parserBytes_ += result.consumed;

                if (result.failed || streamState_ == StreamState::ERROR)
                {
                    return;
                }
                if (isConnectMethod_ && headersProcessed_)
                {
                    requestConsume(parserBytes_);
                    parserBytes_ = 0;
                }
                return;
            }

            if (handling_)
            {
                resumePending_ = true;
                return;
            }
            handling_ = true;
            do
            {
                resumePending_ = false;
                while (requestBytes() > 0 && !closeAfterCurrentResponse_ &&
                       (!responsePending_ || requestBodyActive()) &&
                       (streamState_ == StreamState::PARSING || requestBodyActive()))
                {
                    const auto result = parser_.parse({requestBegin(), requestBytes()});
                    if (pendingForwardRequest_.has_value())
                    {
                        if (result.consumed > 0)
                        {
                            requestConsume(result.consumed);
                        }
                        completeForwardRequest();
                        break;
                    }
                    if (result.consumed > 0)
                    {
                        requestConsume(result.consumed);
                    }
                    if (result.failed || result.consumed == 0)
                    {
                        break;
                    }
                }
            } while (resumePending_ && !responsePending_ && !closeAfterCurrentResponse_ &&
                     streamState_ == StreamState::PARSING);
            handling_ = false;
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
            const std::string_view value = parser_.headerValue("proxy-authorization");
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
            for (const auto &[name, value] : parser_.headers())
            {
                if (http::iequals(name, "host"))
                {
                    return parseTargetAddress(value, 80);
                }
            }
            return std::nullopt;
        }

        void dispatchRequest() noexcept
        {
            http::RequestHead head;
            head.method = parser_.methodName() == nullptr ? std::string{} : std::string(parser_.methodName());
            head.target = parser_.url();
            head.authority = parser_.headerValue("Host");
            head.majorVersion = static_cast<uint8_t>(parser_.httpMajor());
            head.minorVersion = static_cast<uint8_t>(parser_.httpMinor());
            head.keepAlive = parser_.keepAlive();
            head.headers.reserve(parser_.headers().size());
            for (const auto &[name, value] : parser_.headers())
            {
                head.headers.push_back({name, value});
            }

            responsePending_ = true;
            auto context = std::make_shared<ResponseContext>();
            context->owner.store(this, std::memory_order_release);
            context->requestKeepAlive = head.keepAlive;
            context->headRequest = http::iequals(head.method, http::method::kHead);
            context->postTask = loopSchedulerPost();
            context->isInLoopThread = loopSchedulerInThread();
            if (streamHandlerFactory_)
            {
                context->streamHandler = streamHandlerFactory_();
                if (context->streamHandler == nullptr)
                {
                    return;
                }
            }
            activeResponse_ = context;
            const std::weak_ptr<ResponseContext> weakContext = context;
            context->detachToken = addExternalDetachHook([weakContext] {
                if (auto active = weakContext.lock())
                {
                    active->active.store(false, std::memory_order_release);
                    active->owner.store(nullptr, std::memory_order_release);
                }
            });

            http::RequestReader bodyReader =
                http::MessageReaderAdapter<HandlerInboundHttp, ResponseContext, http::RequestHead,
                                           RequestReaderTraits>::create(context);
            http::ResponseSink sink =
                http::MessageSinkAdapter<HandlerInboundHttp, ResponseContext, http::ResponseHead,
                                         ResponseSinkTraits>::create(context);
            const auto forward = [this](const http::RequestHead &request, std::string_view body)
            {
                return forwardRequest(request, body);
            };

            streamState_ = StreamState::STREAMING;
            setStage(InboundStage::STREAMING);
            if (requestHandler_)
            {
                requestHandler_(http::IncomingRequest{
                    .head = std::move(head),
                    .body = std::move(bodyReader),
                    .response = std::move(sink),
                    .transport = this,
                    .forward = forward,
                    .streamHandler = context->streamHandler,
                });
                if (isConnectMethod_ && isActive(*context) && !context->requestCompleted)
                {
                    completeRequestBody(*context);
                }
            }
            else if (context->streamHandler)
            {
                context->streamHandler->onRequest(http::IncomingRequest{
                    .head = std::move(head),
                    .body = std::move(bodyReader),
                    .response = std::move(sink),
                    .transport = this,
                    .forward = forward,
                    .streamHandler = context->streamHandler,
                });
                if (isConnectMethod_ && isActive(*context) && !context->requestCompleted)
                {
                    completeRequestBody(*context);
                }
            }
            else
            {
                http::ResponseHead respHead;
                respHead.statusCode = 501;
                respHead.statusText = "Not Implemented";
                respHead.keepAlive = false;
                (void)sink.begin(std::move(respHead));
                (void)sink.finish();
            }
        }

        void setRequestReaderEvents(ResponseContext &context, http::MessageEvents<http::RequestHead> events)
        {
            if (!isActive(context) || context.requestCompleted)
            {
                return;
            }
            context.requestEvents = std::move(events);
            context.requestEventsRegistered = true;
            if (!context.requestPaused)
            {
                flushPendingRequestEvents(context);
            }
        }

        void pauseRequest(ResponseContext &context)
        {
            if (isActive(context))
            {
                context.requestPaused = true;
            }
        }

        void resumeRequest(ResponseContext &context)
        {
            if (!isActive(context))
            {
                return;
            }
            context.requestPaused = false;
            flushPendingRequestEvents(context);
        }

        void flushPendingRequestEvents(ResponseContext &context)
        {
            if (!isActive(context) || context.requestPaused)
            {
                return;
            }
            if (!context.requestRxBuffer.empty())
            {
                std::string buffered = std::move(context.requestRxBuffer);
                context.requestRxBuffer.clear();
                auto onBody = context.requestEvents.onBodyChunk;
                if (onBody)
                {
                    onBody(buffered);
                    if (!isActive(context) || context.requestPaused)
                    {
                        return;
                    }
                }
            }
            if (context.requestPendingEndStream)
            {
                context.requestPendingEndStream = false;
                completeRequestBody(context);
            }
        }

        void completeRequestBody(ResponseContext &context)
        {
            if (!isActive(context) || context.requestCompleted)
            {
                return;
            }
            context.requestCompleted = true;
            auto onComplete = context.requestEvents.onComplete;
            context.requestEvents = {};
            if (onComplete)
            {
                onComplete();
            }
        }

        void sendError(int statusCode, std::string_view extraHeader = {}) noexcept
        {
            if (streamState_ == StreamState::ERROR)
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
            const std::string response = http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serialize(responseMessage);
            [[maybe_unused]] auto result = pushResponse(response);
            streamState_ = StreamState::ERROR;
            closeAfterCurrentResponse_ = true;
            setStage(InboundStage::ERROR);
            setCloseAfterResponse(true);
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
            const std::string raw =
                http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serializeHead(head, context.requestKeepAlive,
                                                                               context.chunked);
            if (!pushResponse(raw))
            {
                failResponse(context, "failed to queue response headers");
                return;
            }
            flushAsyncWrite();
            closeAfterCurrentResponse_ = !context.requestKeepAlive;
        }

        [[nodiscard]] http::WriteStatus writeResponse(ResponseContext &context, std::string chunk)
        {
            if (!isActive(context) || !context.started)
            {
                return http::WriteStatus::CLOSED;
            }
            if (context.suppressBody || chunk.empty())
            {
                return http::WriteStatus::OK;
            }
            const std::string encoded =
                context.chunked ? http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serializeChunk(chunk)
                                : std::move(chunk);
            if (encoded.empty())
            {
                return http::WriteStatus::OK;
            }
            if (auto pushed = pushResponse(encoded); !pushed)
            {
                if (pushed.error() == ERR::QUEUE_FULL)
                {
                    return http::WriteStatus::WOULD_BLOCK;
                }
                failResponse(context, "failed to queue response body");
                return http::WriteStatus::CLOSED;
            }
            flushAsyncWrite();
            return http::WriteStatus::OK;
        }

        void finishResponse(ResponseContext &context)
        {
            if (!isActive(context) || !context.started)
            {
                failResponse(context, "response finished before begin");
                return;
            }
            if (context.chunked &&
                !pushResponse(http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serializeChunkTerminator()))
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
                const std::string raw = http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serialize(response);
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
            context.requestEvents = {};
            context.requestRxBuffer.clear();
            removeExternalDetachHook(context.detachToken);
            activeResponse_.reset();
            responsePending_ = false;
            headersProcessed_ = false;
            isConnectMethod_ = false;
            uri_.clear();
            if (closeAfterCurrentResponse_)
            {
                setCloseAfterResponse(true);
                flushAsyncWrite();
                return;
            }
            streamState_ = StreamState::PARSING;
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
