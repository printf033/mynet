#pragma once

#include "../handler.hpp"
#include "../http/parser.hpp"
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
        bool clientMode_{false};
        bool requestSent_{false};

        std::shared_ptr<SharedState> state_{std::make_shared<SharedState>()};
        openai::SseDecoder sse_{};
        openai::StreamAccumulator acc_{};
        std::string jsonBodyBuf_{};
        DeltaCallback onDelta_{nullptr};
        CompleteCallback onComplete_{nullptr};

    public:
        explicit HandlerOutboundOpenAi(const Address &target)
            : HandlerOutbound(target)
        {
            enableStreamingBody(true);
        }

        HandlerOutboundOpenAi(std::string host, uint16_t port, std::string basePath, std::string apiKey,
                              openai::ChatCompletionRequest req, const Address &target,
                              std::shared_ptr<SharedState> state = nullptr, DeltaCallback onDelta = nullptr,
                              CompleteCallback onComplete = nullptr)
            : HandlerOutbound(target),
              host_(std::move(host)),
              port_(port),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath)),
              apiKey_(std::move(apiKey)),
              request_(std::move(req)),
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

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            http::HttpParser<http::HTTP_MODE::RESPONSE>::resetParser();
            requestSent_ = false;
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
                requestSent_ = true;
                setStage(handler::OutboundStage::CONNECTING);
                sendChatHttpRequest();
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
        void sendChatHttpRequest()
        {
            const std::string body = openai::buildChatRequestJson(request_);
            const std::string path = (basePath_ == "/" ? "" : basePath_) + "/chat/completions";

            std::string req;
            req.reserve(256 + path.size() + body.size());
            req.append("POST ").append(path).append(" HTTP/1.1\r\nHost: ").append(host_);
            if (port_ != 80 && port_ != 443)
            {
                req.push_back(':');
                req.append(std::to_string(port_));
            }
            req.append("\r\nUser-Agent: codex_cli_rs/0.1.0\r\nContent-Type: application/json\r\nAccept: ");
            req.append(request_.stream ? "text/event-stream" : "application/json");
            req.append("\r\nConnection: close\r\n");
            if (!apiKey_.empty())
            {
                req.append("Authorization: Bearer ").append(apiKey_).append("\r\n");
            }
            for (const auto &[k, v] : request_.extraHeaders)
            {
                req.append(k).append(": ").append(v).append("\r\n");
            }
            req.append("Content-Length: ").append(std::to_string(body.size())).append("\r\n\r\n");
            req.append(body);

            [[maybe_unused]] auto _ = pushResponse(std::move(req));
        }
    };
} // namespace mynet::handler
