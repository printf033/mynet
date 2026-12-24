#pragma once

#include "../config/log.hpp"
#include "../handler.hpp"
#include "../http/parser.hpp"
#include "../http/serializer.hpp"
#include "../http2/frame.hpp"
#include "../http2/hpack.hpp"
#include "../http2/parser.hpp"
#include "../http2/serializer.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief OpenAI 兼容协议出站客户端状态机处理器 (HandlerOutboundOpenAi)
     *
     * 使用 HandlerOutbound 与 HTTP/1 llhttp parser 解析响应行、首部、chunked 分块，
     * 并实时喂入 SseDecoder 与 StreamAccumulator 产出流式 Delta 或完整响应。
     */
    class HandlerOutboundOpenAi final : public HandlerOutbound,
                                        public http::HttpParser<http::HTTP_MODE::RESPONSE>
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
        DeltaCallback onDelta_{nullptr};
        CompleteCallback onComplete_{nullptr};
        http::HTTP_VERSION httpVersion_{http::HTTP_VERSION::HTTP1};
        FrameDecoder h2FrameDecoder_{};
        http2::HpackDecoder h2HpackDecoder_{};
        int h2StatusCode_{0};
        bool h2IsSse_{false};

    public:
        explicit HandlerOutboundOpenAi(const Address &target)
            : HandlerOutbound(target)
        {
            enableStreamingBody(true);
        }

        HandlerOutboundOpenAi(std::string host, uint16_t port, std::string basePath, std::string apiKey,
                              openai::ChatCompletionRequest req, const Address &target,
                              std::shared_ptr<SharedState> state = nullptr, DeltaCallback onDelta = nullptr,
                              CompleteCallback onComplete = nullptr, bool secureTransport = false)
            : HandlerOutbound(target),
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
            HandlerOutbound::reset();
            http::HttpParser<http::HTTP_MODE::RESPONSE>::resetParser();
            requestSent_ = false;
            sse_.reset();
            acc_.reset();
            jsonBodyBuf_.clear();
            h2FrameDecoder_ = {};
            h2HpackDecoder_.reset();
            h2StatusCode_ = 0;
            h2IsSse_ = false;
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
                handleHttp2Response();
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
        void onUpgrade() noexcept override { HandlerOutbound::onUpgrade(); }

        void onHeadersComplete() noexcept override
        {
            if (!clientMode_ || state_ == nullptr)
                return;
            const int status = statusCode();
            state_->outcome.httpStatus = status;
            const std::string_view ct = headerValue("content-type");
            state_->isSse = (status >= 200 && status < 300) &&
                            (http::istartsWith(ct, "text/event-stream") ||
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
            const int status = statusCode();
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
                state_->outcome.httpStatus = statusCode();
                state_->outcome.error = reason != nullptr ? reason : "OpenAI HTTP parse error";
            }
            setStage(handler::OutboundStage::ERROR);
            setCloseAfterResponse(true);
            if (clientMode_ && onComplete_ && state_ != nullptr)
            {
                onComplete_(state_->outcome);
            }
        }

    private:
        void handleHttp2Response()
        {
            constexpr uint32_t kStreamId = 1;
            while (requestBytes() >= frame::kHeaderBytes)
            {
                auto frameRes = h2FrameDecoder_.nextView(requestBuffer_);
                if (!frameRes.has_value())
                {
                    const std::string error =
                        "OpenAI HTTP/2 invalid frame: " + std::string(toString(frameRes.error()));
                    onParseError(error.c_str());
                    return;
                }
                if (!frameRes->has_value())
                {
                    return;
                }
                const auto &f = **frameRes;
                if (f.type == FRAME_TYPE::SETTINGS)
                {
                    if (!f.hasFlag(FrameFlags::kAck))
                    {
                        std::string ack;
                        appendFrame(ack, FrameView{.streamId = 0,
                                                   .type = FRAME_TYPE::SETTINGS,
                                                   .flags = FrameFlags::kAck,
                                                   .payload = ""});
                        [[maybe_unused]] auto _ = pushResponse(std::move(ack));
                    }
                }
                else if (f.type == FRAME_TYPE::HEADERS && f.streamId == kStreamId)
                {
                    auto decRes = h2HpackDecoder_.decode(f.payload);
                    if (!decRes.has_value())
                    {
                        onParseError("OpenAI HTTP/2 HPACK decode error");
                        return;
                    }
                    auto resp = http::responseFromHeaderBlock(*decRes);
                    if (!resp)
                    {
                        onParseError("OpenAI HTTP/2 malformed response headers");
                        return;
                    }
                    h2StatusCode_ = resp->statusCode;
                    const std::string_view ct = http::findHeader(resp->headers, "content-type").value_or("");
                    h2IsSse_ = (h2StatusCode_ >= 200 && h2StatusCode_ < 300) &&
                               (http::istartsWith(ct, "text/event-stream") ||
                                ct.find("text/event-stream") != std::string_view::npos);
                    if (state_ != nullptr)
                    {
                        state_->outcome.httpStatus = h2StatusCode_;
                        state_->isSse = h2IsSse_;
                    }
                    if (f.hasFlag(FrameFlags::kEndStream))
                    {
                        onMessageComplete();
                        return;
                    }
                }
                else if (f.type == FRAME_TYPE::DATA && f.streamId == kStreamId)
                {
                    if (!f.payload.empty())
                    {
                        onBodyChunk(f.payload);
                    }
                    if (f.hasFlag(FrameFlags::kEndStream))
                    {
                        onMessageComplete();
                        return;
                    }
                }
            }
        }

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
                req.majorVersion = 2;
                req.scheme = secureTransport_ ? "https" : "http";
                std::string wire;
                wire.append("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = ""});
                const std::string encodedHeaders = http2::HpackEncoder::encode(http::requestToHeaderBlock(req));
                http2::Http2Serializer<http::HTTP_MODE::REQUEST>::appendHeaderBlock(
                    wire, 1, encodedHeaders, req.body.empty(), frame::kDefaultMaxFrameSize);
                if (!req.body.empty())
                {
                    http2::Http2Serializer<http::HTTP_MODE::REQUEST>::appendData(wire, 1, req.body, true);
                }
                [[maybe_unused]] auto _ = pushResponse(std::move(wire));
                return;
            }
            req.headers.push_back({"Connection", "close"});
            [[maybe_unused]] auto _ = pushResponse(http::HttpSerializer<http::HTTP_MODE::REQUEST>::serialize(req));
        }
    };
} // namespace mynet::handler
