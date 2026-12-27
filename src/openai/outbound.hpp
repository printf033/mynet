#pragma once

#include "../config/log.hpp"
#include "../http/parser.hpp"
#include "../http/serializer.hpp"
#include "../http2/outbound.hpp"
#include "../http3/outbound.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

    /**
     * @brief OpenAI 兼容协议出站客户端状态机处理器 (HandlerOutboundOpenAi)
     *
     * 使用 Handler 与 HTTP/1 llhttp parser 解析响应行、首部、chunked 分块，
     * 并实时喂入 SseDecoder 与 StreamAccumulator 产出流式 Delta 或完整响应。
     */
    class HandlerOutboundOpenAi final : public HandlerOutboundHttp2, public http::HttpParser<http::HTTP_MODE::RESPONSE>
    {
    public:
        using DeltaCallback = std::function<void(const openai::StreamDelta &)>;
        using CompleteCallback = std::function<void(openai::ChatCompletionOutcome)>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

        struct SharedState
        {
            openai::ChatCompletionOutcome outcome{};
            bool completed{false};
            bool isSse{false};
            bool cancelled{false};
            bool timedOut{false};
        };

    private:
        std::string host_{};
        uint16_t port_{443};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::string apiKey_{};
        openai::ChatCompletionRequest request_{};
        bool secureTransport_{false};
        bool clientMode_{false};
        bool requestSent_{false};

        std::shared_ptr<SharedState> state_{std::make_shared<SharedState>()};
        openai::SseDecoder sse_{};
        openai::StreamAccumulator acc_{};
        std::string jsonBodyBuf_{};
        http::OutgoingRequest http2Request_{};
        DeltaCallback onDelta_{nullptr};
        CompleteCallback onComplete_{nullptr};
        http::HTTP_VERSION httpVersion_{http::HTTP_VERSION::HTTP1};

    public:
        explicit HandlerOutboundOpenAi(const Address &target)
            : HandlerOutboundHttp2()
        {
            setTarget(target);
            enableStreamingBody(true);
        }

        HandlerOutboundOpenAi(std::string host, uint16_t port, std::string basePath, std::string apiKey,
                              openai::ChatCompletionRequest req, const Address &target,
                              std::shared_ptr<SharedState> state = nullptr, DeltaCallback onDelta = nullptr,
                              CompleteCallback onComplete = nullptr, bool secureTransport = false)
            : HandlerOutboundHttp2(),
              host_(std::move(host)),
              port_(port),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath)),
              apiKey_(std::move(apiKey)),
              request_(std::move(req)),
              secureTransport_(secureTransport),
              clientMode_(true),
              state_(state != nullptr ? std::move(state) : std::make_shared<SharedState>()),
              onDelta_(std::move(onDelta)),
              onComplete_(std::move(onComplete))
        {
            setTarget(target);
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
            enableStreamingBody(true);
        }

        [[nodiscard]] const std::shared_ptr<SharedState> &sharedState() const noexcept { return state_; }
        void setHttpVersion(http::HTTP_VERSION version) noexcept { httpVersion_ = version; }
        [[nodiscard]] http::HTTP_VERSION httpVersion() const noexcept { return httpVersion_; }

        void reset() noexcept override
        {
            HandlerOutboundHttp2::reset();
            http::HttpParser<http::HTTP_MODE::RESPONSE>::resetParser();
            requestSent_ = false;
            http2Request_ = {};
            sse_.reset();
            acc_.reset();
            jsonBodyBuf_.clear();
        }

        void handle() override
        {
            if (!clientMode_)
            {
                // 纯中继转发模式：直接就绪透传
                if (outboundStage() == handler::OutboundStage::INITIAL)
                {
                    setStage(handler::OutboundStage::STREAMING);
                }
                return;
            }

            if (!requestSent_ && outboundStage() == handler::OutboundStage::INITIAL)
            {
                if (secureTransport_ && !isTransportReady())
                {
                    return;
                }
                if (secureTransport_ && httpVersion_ == http::HTTP_VERSION::HTTP2)
                {
                    const auto protocol = transportPipeline().negotiatedApplicationProtocol();
                    if (protocol.has_value() && *protocol != "h2")
                    {
                        httpVersion_ = http::HTTP_VERSION::HTTP1;
                    }
                }
                requestSent_ = true;
                setStage(handler::OutboundStage::CONNECTING);
                sendChatHttpRequest();
            }
            if (requestBytes() == 0)
            {
                return;
            }
            if (httpVersion_ == http::HTTP_VERSION::HTTP2)
            {
                HandlerOutboundHttp2::handle();
                return;
            }
            const std::string input(requestBegin(), requestBytes());
            const auto result = http::HttpParser<http::HTTP_MODE::RESPONSE>::parse(input);
            if (result.consumed > 0)
            {
                requestConsume(result.consumed);
            }
        }

        void onEof() noexcept override
        {
            if (httpVersion_ == http::HTTP_VERSION::HTTP2)
            {
                HandlerOutboundHttp2::onEof();
            }
            else
            {
                http::HttpParser<http::HTTP_MODE::RESPONSE>::onEof();
            }
        }
        void onUpgrade() noexcept override { HandlerOutboundHttp2::onUpgrade(); }

        void onHeadersComplete() noexcept override
        {
            if (!clientMode_ || state_ == nullptr)
                return;
            const int status = httpVersion_ == http::HTTP_VERSION::HTTP2 && state_ != nullptr
                                   ? state_->outcome.httpStatus
                                   : statusCode();
            state_->outcome.httpStatus = status;
            const std::string_view ct = headerValue("content-type");
            state_->isSse = (status >= 200 && status < 300) && (http::istartsWith(ct, "text/event-stream") ||
                                                                ct.find("text/event-stream") != std::string_view::npos);
        }

        void onBodyChunk(std::string_view chunk) noexcept override
        {
            if (!clientMode_ || state_ == nullptr || chunk.empty())
                return;
            mynet::log::tracePayload("OpenAI upstream response body", chunk);
            if (state_->isSse)
            {
                std::string sseErr;
                const bool ok = sse_.feed(
                    chunk,
                    [this](std::string_view data)
                    {
                        auto d = openai::parseSseChunkJson(data);
                        acc_.push(d);
                        if (onDelta_)
                        {
                            onDelta_(d);
                        }
                    },
                    sseErr);
                if (!ok)
                {
                    onParseError(sseErr.c_str());
                }
                return;
            }
            constexpr size_t kMaxJsonBodyBytes = 4u << 20;
            if (jsonBodyBuf_.size() < kMaxJsonBodyBytes)
            {
                const size_t avail = kMaxJsonBodyBytes - jsonBodyBuf_.size();
                jsonBodyBuf_.append(chunk.substr(0, avail));
            }
        }

        void onMessageComplete() noexcept override
        {
            if (!clientMode_ || state_ == nullptr || state_->completed)
            {
                setStage(handler::OutboundStage::STREAMING);
                return;
            }
            const int status = httpVersion_ == http::HTTP_VERSION::HTTP2 && state_ != nullptr
                                   ? state_->outcome.httpStatus
                                   : statusCode();
            if (state_->isSse)
            {
                std::string sseErr;
                if (!sse_.finish(
                        [this](std::string_view data)
                        {
                            auto d = openai::parseSseChunkJson(data);
                            acc_.push(d);
                            if (onDelta_)
                            {
                                onDelta_(d);
                            }
                        },
                        sseErr))
                {
                    state_->outcome.httpStatus = status;
                    state_->outcome.error = sseErr;
                }
                else
                {
                    state_->outcome = acc_.finalize(status);
                }
            }
            else if (status < 200 || status >= 300)
            {
                state_->outcome = openai::parseChatResponseJson(jsonBodyBuf_, status);
                if (state_->outcome.error.empty())
                {
                    state_->outcome.error = "upstream HTTP " + std::to_string(status);
                    if (!jsonBodyBuf_.empty())
                    {
                        state_->outcome.error += ": " + jsonBodyBuf_.substr(0, 240);
                    }
                }
            }
            else
            {
                state_->outcome = openai::parseChatResponseJson(jsonBodyBuf_, status);
                if (state_->outcome.ok() && onDelta_)
                {
                    if (!state_->outcome.reasoning.empty())
                    {
                        openai::StreamDelta rd;
                        rd.reasoning = state_->outcome.reasoning;
                        onDelta_(rd);
                    }
                    if (!state_->outcome.text.empty())
                    {
                        openai::StreamDelta td;
                        td.text = state_->outcome.text;
                        onDelta_(td);
                    }
                }
            }

            state_->completed = true;
            setStage(state_->outcome.ok() ? handler::OutboundStage::STREAMING : handler::OutboundStage::ERROR);
            setCloseAfterResponse(true);
            if (onComplete_)
            {
                onComplete_(state_->outcome);
            }
        }

        void onParseError(const char *reason) noexcept override
        {
            if (clientMode_ && state_ != nullptr && !state_->completed)
            {
                state_->completed = true;
                state_->outcome.httpStatus =
                    httpVersion_ == http::HTTP_VERSION::HTTP2 && state_->outcome.httpStatus != 0
                        ? state_->outcome.httpStatus
                        : statusCode();
                state_->outcome.error = reason != nullptr ? reason : "OpenAI HTTP parse error";
            }
            HandlerOutboundHttp2::onParseError(reason);
            setStage(handler::OutboundStage::ERROR);
            setCloseAfterResponse(true);
            if (clientMode_ && onComplete_ && state_ != nullptr)
            {
                onComplete_(state_->outcome);
            }
        }

    private:
        void sendChatHttpRequest()
        {
            http::Request req;
            req.method = "POST";
            req.target = (basePath_ == "/" ? "" : basePath_) + "/chat/completions";
            req.authority = host_;
            const uint16_t defaultPort = secureTransport_ ? 443 : 80;
            if (port_ != defaultPort)
            {
                req.authority.push_back(':');
                req.authority.append(std::to_string(port_));
            }
            req.headers.push_back({"User-Agent", "codex_cli_rs/0.1.0"});
            req.headers.push_back({"Content-Type", "application/json"});
            req.headers.push_back({"Accept", request_.stream ? "text/event-stream" : "application/json"});
            if (!apiKey_.empty())
            {
                req.headers.push_back({"Authorization", "Bearer " + apiKey_});
            }
            for (const auto &[k, v] : request_.extraHeaders)
            {
                req.headers.push_back({k, v});
            }
            req.body = openai::buildChatRequestJson(request_);
            mynet::log::tracePayload("OpenAI upstream request body", req.body);

            if (httpVersion_ == http::HTTP_VERSION::HTTP2)
            {
                req.scheme = secureTransport_ ? "https" : "http";
                http::RequestHead head = http::requestHeadFromRequest(req);
                if (!req.body.empty())
                {
                    head.headers.push_back({"content-length", std::to_string(req.body.size())});
                }
                auto opened = openRequest(std::move(head));
                if (!opened)
                {
                    onParseError("HandlerOutboundOpenAi: failed to open HTTP/2 request stream");
                    return;
                }
                http2Request_ = std::move(*opened);
                http2Request_.response.setEvents({
                    .onHeaders =
                        [this](const http::ResponseHead &response)
                    {
                        if (state_ == nullptr)
                        {
                            return;
                        }
                        const int status = response.statusCode;
                        state_->outcome.httpStatus = status;
                        const std::string_view contentType =
                            http::findHeader(response.headers, "content-type").value_or("");
                        state_->isSse = (status >= 200 && status < 300) &&
                                        (http::istartsWith(contentType, "text/event-stream") ||
                                         contentType.find("text/event-stream") != std::string_view::npos);
                    },
                    .onBodyChunk = [this](std::string_view chunk) { onBodyChunk(chunk); },
                    .onComplete = [this] { onMessageComplete(); },
                    .onError = [this](const char *reason) { onParseError(reason); },
                });
                if (!req.body.empty())
                {
                    if (http2Request_.request.write(std::move(req.body)) != http::WriteStatus::OK)
                    {
                        onParseError("HandlerOutboundOpenAi: failed to write HTTP/2 request body");
                        return;
                    }
                }
                if (!http2Request_.request.finish())
                {
                    onParseError("HandlerOutboundOpenAi: failed to finish HTTP/2 request stream");
                }
                return;
            }
            req.headers.push_back({"Connection", "close"});
            [[maybe_unused]] auto _ = pushResponse(http::HttpSerializer<http::HTTP_MODE::REQUEST>::serialize(req));
        }
    };

    /**
     * @brief OpenAI 兼容协议 HTTP/3 (QUIC/UDP) 出站客户端处理器
     *
     * 复用 http3::ClientChannel（request mode）发送 Chat Completions 请求，
     * 并注册 external data plane 回调接管 Reactor 的 EPOLLIN/EPOLLOUT 事件，
     * 避免 UDP/QUIC 数据包被 Connection::handleRead() 当作字节流消费。
     */
    class HandlerOutboundOpenAiHttp3 final : public Handler
    {
    public:
        using SharedState = HandlerOutboundOpenAi::SharedState;
        using DeltaCallback = HandlerOutboundOpenAi::DeltaCallback;
        using CompleteCallback = HandlerOutboundOpenAi::CompleteCallback;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        std::string host_{};
        uint16_t port_{443};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::string apiKey_{};
        openai::ChatCompletionRequest request_{};
        std::string caFile_{};
        int fd_{-1};
        std::shared_ptr<SharedState> state_{std::make_shared<SharedState>()};
        openai::SseDecoder sse_{};
        openai::StreamAccumulator acc_{};
        std::string jsonBodyBuf_{};
        DeltaCallback onDelta_{nullptr};
        CompleteCallback onComplete_{nullptr};
        std::unique_ptr<http3::ClientChannel> client_{};
        bool started_{false};

        void registerExternalDataPlane()
        {
            setExternalDataPlane(
                [this]()
                {
                    if (client_ != nullptr)
                    {
                        (void)client_->driveOnce();
                    }
                },
                [this](uint32_t events) -> int
                {
                    if (client_ == nullptr)
                    {
                        if (!started_)
                        {
                            handle();
                        }
                        if (client_ == nullptr)
                        {
                            return (events & (EPOLLERR | EPOLLHUP)) ? 1 : 0;
                        }
                    }
                    if (!client_->driveOnce())
                    {
                        failIfIncomplete("HTTP/3 transport error");
                        return 1;
                    }
                    if (state_ != nullptr && state_->completed)
                    {
                        return 1;
                    }
                    return 0;
                },
                []() -> bool { return true; });
        }

        void failIfIncomplete(const char *reason) noexcept
        {
            if (state_ != nullptr && !state_->completed)
            {
                state_->completed = true;
                state_->outcome.error = reason != nullptr ? reason : "HTTP/3 transport error";
                setStage(OutboundStage::ERROR);
                setCloseAfterResponse(true);
                if (onComplete_)
                {
                    onComplete_(state_->outcome);
                }
            }
        }

        void handleResponseHeaders(const http::Response &response) noexcept
        {
            if (state_ == nullptr)
            {
                return;
            }
            const int status = response.statusCode;
            state_->outcome.httpStatus = status;
            const std::string_view ct = http::findHeader(response.headers, "content-type").value_or("");
            state_->isSse = (status >= 200 && status < 300) &&
                            (http::istartsWith(ct, "text/event-stream") ||
                             ct.find("text/event-stream") != std::string_view::npos);
        }

        void handleBodyChunk(std::string_view chunk) noexcept
        {
            if (state_ == nullptr || chunk.empty())
            {
                return;
            }
            mynet::log::tracePayload("OpenAI HTTP/3 upstream response body", chunk);
            if (state_->isSse)
            {
                std::string sseErr;
                const bool ok = sse_.feed(
                    chunk,
                    [this](std::string_view data)
                    {
                        auto d = openai::parseSseChunkJson(data);
                        acc_.push(d);
                        if (onDelta_)
                        {
                            onDelta_(d);
                        }
                    },
                    sseErr);
                if (!ok)
                {
                    failIfIncomplete(sseErr.c_str());
                }
                return;
            }
            constexpr size_t kMaxJsonBodyBytes = 4u << 20;
            if (jsonBodyBuf_.size() < kMaxJsonBodyBytes)
            {
                const size_t avail = kMaxJsonBodyBytes - jsonBodyBuf_.size();
                jsonBodyBuf_.append(chunk.substr(0, avail));
            }
        }

        void handleResponseComplete() noexcept
        {
            if (state_ == nullptr || state_->completed)
            {
                setStage(OutboundStage::STREAMING);
                return;
            }
            const int status = state_->outcome.httpStatus;
            if (state_->isSse)
            {
                std::string sseErr;
                if (!sse_.finish(
                        [this](std::string_view data)
                        {
                            auto d = openai::parseSseChunkJson(data);
                            acc_.push(d);
                            if (onDelta_)
                            {
                                onDelta_(d);
                            }
                        },
                        sseErr))
                {
                    state_->outcome.httpStatus = status;
                    state_->outcome.error = sseErr;
                }
                else
                {
                    state_->outcome = acc_.finalize(status);
                }
            }
            else if (status < 200 || status >= 300)
            {
                state_->outcome = openai::parseChatResponseJson(jsonBodyBuf_, status);
                if (state_->outcome.error.empty())
                {
                    state_->outcome.error = "upstream HTTP " + std::to_string(status);
                    if (!jsonBodyBuf_.empty())
                    {
                        state_->outcome.error += ": " + jsonBodyBuf_.substr(0, 240);
                    }
                }
            }
            else
            {
                state_->outcome = openai::parseChatResponseJson(jsonBodyBuf_, status);
                if (state_->outcome.ok() && onDelta_)
                {
                    if (!state_->outcome.reasoning.empty())
                    {
                        openai::StreamDelta rd;
                        rd.reasoning = state_->outcome.reasoning;
                        onDelta_(rd);
                    }
                    if (!state_->outcome.text.empty())
                    {
                        openai::StreamDelta td;
                        td.text = state_->outcome.text;
                        onDelta_(td);
                    }
                }
            }

            state_->completed = true;
            setStage(state_->outcome.ok() ? OutboundStage::STREAMING : OutboundStage::ERROR);
            setCloseAfterResponse(true);
            if (onComplete_)
            {
                onComplete_(state_->outcome);
            }
        }

    public:
        HandlerOutboundOpenAiHttp3(int fd, std::string host, uint16_t port, std::string basePath, std::string apiKey,
                                   openai::ChatCompletionRequest req, const Address &target,
                                   std::shared_ptr<SharedState> state = nullptr, DeltaCallback onDelta = nullptr,
                                   CompleteCallback onComplete = nullptr, std::string caFile = {})
            : Handler(target),
              host_(std::move(host)),
              port_(port),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath)),
              apiKey_(std::move(apiKey)),
              request_(std::move(req)),
              caFile_(std::move(caFile)),
              fd_(fd),
              state_(state != nullptr ? std::move(state) : std::make_shared<SharedState>()),
              onDelta_(std::move(onDelta)),
              onComplete_(std::move(onComplete))
        {
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
            registerExternalDataPlane();
        }

        void reset() noexcept override
        {
            Handler::reset();
            client_.reset();
            started_ = false;
            sse_.reset();
            acc_.reset();
            jsonBodyBuf_.clear();
        }

        void handle() override
        {
            if (!started_)
            {
                const int fd = fd_;
                if (fd < 0)
                {
                    return;
                }
                started_ = true;
                setStage(OutboundStage::CONNECTING);

                http::Request req;
                req.method = "POST";
                req.scheme = "https";
                req.target = (basePath_ == "/" ? "" : basePath_) + "/chat/completions";
                req.authority = host_;
                if (port_ != 443)
                {
                    req.authority.push_back(':');
                    req.authority.append(std::to_string(port_));
                }
                req.headers.push_back({"User-Agent", "codex_cli_rs/0.1.0"});
                req.headers.push_back({"Content-Type", "application/json"});
                req.headers.push_back({"Accept", request_.stream ? "text/event-stream" : "application/json"});
                if (!apiKey_.empty())
                {
                    req.headers.push_back({"Authorization", "Bearer " + apiKey_});
                }
                for (const auto &[k, v] : request_.extraHeaders)
                {
                    req.headers.push_back({k, v});
                }
                req.body = openai::buildChatRequestJson(request_);
                mynet::log::tracePayload("OpenAI HTTP/3 upstream request body", req.body);

                client_ = std::make_unique<http3::ClientChannel>(
                    fd, host_, std::move(req), caFile_,
                    [this](const http::Response &resp) { handleResponseHeaders(resp); },
                    [this](std::string_view chunk) { handleBodyChunk(chunk); },
                    [this]() { handleResponseComplete(); },
                    [this](const char *err) { failIfIncomplete(err); });
                if (client_ == nullptr || client_->isFailed())
                {
                    failIfIncomplete("HTTP/3 initialization failed");
                    return;
                }
            }
            if (client_ != nullptr)
            {
                if (!client_->driveOnce())
                {
                    failIfIncomplete("HTTP/3 transport error");
                }
            }
        }

        void onEof() noexcept override
        {
            failIfIncomplete("incomplete OpenAI HTTP/3 response");
            if (client_ != nullptr)
            {
                client_->closeChannel();
            }
        }
    };
} // namespace mynet::handler
