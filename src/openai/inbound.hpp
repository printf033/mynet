#pragma once

#include "../config/log.hpp"
#include "../handler.hpp"
#include "../http/parser.hpp"
#include "../http/serializer.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief OpenAI 兼容协议入站状态机处理器 (HandlerInboundOpenAi)
     *
     * 使用 Handler 与 HTTP/1 llhttp parser，支持 Bearer 鉴权、/v1/models、/v1/chat/completions
     * 本地回调响应与上游透明转发。
     */
    class HandlerInboundOpenAi : public Handler
    {
    public:
        using AuthCallback = std::function<bool(std::string_view token)>;
        using ChatRequestCallback =
            std::function<void(const openai::ChatCompletionRequest &req, OpenAiResponseSink sink)>;
        using ModelsCallback = std::function<std::vector<std::string>()>;
        using ContextWindowCallback = std::function<size_t(std::string_view)>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        http::HttpParser<http::HTTP_MODE::REQUEST> parser_{};

        void initParser() noexcept
        {
            parser_.setCallbacks({
                .ctx = this,
                .onHeadersComplete = [](void *ctx) noexcept
                { static_cast<HandlerInboundOpenAi *>(ctx)->onParserHeadersComplete(); },
                .onBodyChunk = [](void *ctx, std::string_view chunk) noexcept
                { static_cast<HandlerInboundOpenAi *>(ctx)->onParserBodyChunk(chunk); },
                .onMessageComplete = [](void *ctx) noexcept
                { static_cast<HandlerInboundOpenAi *>(ctx)->onMessageComplete(); },
                .onParseError = [](void *ctx, const char *reason) noexcept
                { static_cast<HandlerInboundOpenAi *>(ctx)->onParseError(reason); },
                .onUpgrade = [](void *ctx) noexcept
                { static_cast<HandlerInboundOpenAi *>(ctx)->onUpgrade(); },
            });
        }

    private:
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::vector<std::string> validApiKeys_{};
        std::vector<std::string> modelIds_{"mynet-agent"};
        AuthCallback authCallback_{nullptr};
        ChatRequestCallback chatCallback_{nullptr};
        ModelsCallback modelsCallback_{nullptr};
        ContextWindowCallback contextWindowCallback_{nullptr};
        std::shared_ptr<OpenAiResponseSink::ControlBlock> sinkCtrl_{};
        uint64_t detachHookTok_{0};
        openai::ChatCompletionRequest pendingChatRequest_{};
        bool hasPendingChatRequest_{false};
        bool keepAliveRequest_{false};
        bool requestReplacedByFallback_{false};

        void invalidateSink() noexcept
        {
            if (sinkCtrl_ != nullptr)
            {
                sinkCtrl_->alive.store(false, std::memory_order_release);
                std::lock_guard<std::mutex> lk(sinkCtrl_->mu);
                sinkCtrl_->handler = nullptr;
            }
        }

    public:
        HandlerInboundOpenAi() noexcept
        {
            initParser();
            sinkCtrl_ = std::make_shared<OpenAiResponseSink::ControlBlock>();
            sinkCtrl_->handler = this;
        }
        explicit HandlerInboundOpenAi(std::string apiKey, std::string basePath = std::string(openai::kDefaultBasePath))
            : HandlerInboundOpenAi()
        {
            if (!apiKey.empty())
            {
                validApiKeys_.push_back(std::move(apiKey));
            }
            if (!basePath.empty())
            {
                basePath_ = std::move(basePath);
            }
        }
        ~HandlerInboundOpenAi() noexcept override { invalidateSink(); }

        void setApiKey(std::string apiKey)
        {
            validApiKeys_.clear();
            if (!apiKey.empty())
            {
                validApiKeys_.push_back(std::move(apiKey));
            }
        }
        void setBasePath(std::string basePath)
        {
            basePath_ = basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath);
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
        }
        void setModels(std::vector<std::string> models) { modelIds_ = std::move(models); }
        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }
        void setOnChatRequest(ChatRequestCallback cb) noexcept { chatCallback_ = std::move(cb); }
        void setModelsProvider(ModelsCallback cb) noexcept { modelsCallback_ = std::move(cb); }
        void setContextWindowProvider(ContextWindowCallback cb) noexcept
        {
            contextWindowCallback_ = std::move(cb);
        }

        [[nodiscard]] std::string_view protocolName() const noexcept { return "openai"; }
        [[nodiscard]] bool parseFailed() const noexcept { return parser_.parseFailed(); }
        [[nodiscard]] inline bool hasChatCallback() const noexcept { return static_cast<bool>(chatCallback_); }
        [[nodiscard]] inline bool hasRequestCallback() const noexcept { return static_cast<bool>(requestCallback_); }
        [[nodiscard]] inline bool hasPendingChatRequest() const noexcept { return hasPendingChatRequest_; }
        [[nodiscard]] inline const openai::ChatCompletionRequest &pendingChatRequest() const noexcept
        {
            return pendingChatRequest_;
        }
        [[nodiscard]] inline bool requestKeepAlive() const noexcept { return keepAliveRequest_; }
        inline void clearPendingChatRequest() noexcept { hasPendingChatRequest_ = false; }

        /**
         * @brief 当本地 Agent 未接管该 OpenAI 请求时，重建原始 HTTP/1.1 请求载荷并按 Host/forwardTarget 回落至 Router 转发
         */
        [[nodiscard]] bool prepareRouterFallback()
        {
            if (!targetAddress_.has_value())
            {
                const std::string_view hostHdr = parser_.headerValue("host");
                if (!hostHdr.empty())
                {
                    std::string_view hostPart = hostHdr;
                    uint16_t port = 80;
                    if (hostPart.front() == '[')
                    {
                        if (const size_t close = hostPart.find(']'); close != std::string_view::npos)
                        {
                            if (close + 1 < hostPart.size() && hostPart[close + 1] == ':')
                            {
                                const int p = std::atoi(std::string(hostPart.substr(close + 2)).c_str());
                                if (p > 0 && p <= 65535)
                                    port = static_cast<uint16_t>(p);
                            }
                            hostPart = hostPart.substr(1, close - 1);
                        }
                    }
                    else if (const size_t colon = hostPart.rfind(':'); colon != std::string_view::npos)
                    {
                        const int p = std::atoi(std::string(hostPart.substr(colon + 1)).c_str());
                        if (p > 0 && p <= 65535)
                            port = static_cast<uint16_t>(p);
                        hostPart = hostPart.substr(0, colon);
                    }
                    setTarget(Address::fromHostPort(hostPart, port));
                }
            }
            if (!targetAddress_.has_value())
            {
                return false;
            }
            http::Request req;
            req.method = parser_.methodName() != nullptr ? parser_.methodName() : "POST";
            req.target = parser_.url().empty() ? "/v1/chat/completions" : std::string(parser_.url());
            bool hasHost = false;
            for (const auto &[k, v] : parser_.headers())
            {
                if (http::iequals(k, "transfer-encoding"))
                {
                    continue;
                }
                if (http::iequals(k, "host"))
                {
                    hasHost = true;
                }
                req.headers.push_back({k, v});
            }
            if (!hasHost)
            {
                req.authority = targetAddress_->host;
                if (targetAddress_->port != 0 && targetAddress_->port != 80 && targetAddress_->port != 443)
                {
                    req.authority.push_back(':');
                    req.authority.append(std::to_string(targetAddress_->port));
                }
            }
            req.body = std::string(parser_.body());
            const std::string raw = http::HttpSerializer<http::HTTP_MODE::REQUEST>::serialize(req);

            requestBuffer_.reset();
            if (!requestBuffer_.append(raw.data(), raw.size()))
            {
                return false;
            }
            requestReplacedByFallback_ = true;
            return true;
        }

        inline void triggerRequestCallback()
        {
            if (requestCallback_ && targetAddress_.has_value())
            {
                requestCallback_(0x01, *targetAddress_);
            }
        }

        void reset() noexcept override
        {
            invalidateSink();
            Handler::reset();
            parser_.resetParser();
            hasPendingChatRequest_ = false;
            keepAliveRequest_ = false;
            requestReplacedByFallback_ = false;
            sinkCtrl_ = std::make_shared<OpenAiResponseSink::ControlBlock>();
            sinkCtrl_->handler = this;
        }

        void onConnect(int fd) noexcept override
        {
            Handler::onConnect(fd);
            if (detachHookTok_ == 0)
            {
                auto ctrl = sinkCtrl_;
                detachHookTok_ = addExternalDetachHook([ctrl]() {
                    if (ctrl != nullptr)
                        ctrl->alive.store(false, std::memory_order_release);
                });
            }
        }

        void onUpgrade() noexcept override { Handler::onUpgrade(); }

        void onParserHeadersComplete() noexcept
        {
            setStage(InboundStage::HANDSHAKE);
        }

        void onParserBodyChunk(std::string_view chunk) noexcept
        {
            if (chunk.empty()) [[unlikely]]
            {
                return;
            }
            if (!appendRequest(chunk.data(), static_cast<ssize_t>(chunk.size())))
            {
                setStage(InboundStage::ERROR);
            }
        }

        void onParseError(const char *reason) noexcept { sendJsonError(400, "Bad Request", reason != nullptr ? reason : "malformed HTTP request"); }

        void handle() override
        {
            if (requestBytes() == 0)
            {
                return;
            }
            const std::string input(requestBegin(), requestBytes());
            requestReplacedByFallback_ = false;
            const auto result = parser_.parse(input);
            if (result.consumed > 0 && !requestReplacedByFallback_)
            {
                requestConsume(result.consumed);
            }
        }

        void onMessageComplete() noexcept override
        {
            const char *method = parser_.methodName();
            LOG_TRACE("OpenAI inbound request method={} url={}", method != nullptr ? method : "", parser_.url());
            mynet::log::tracePayload("OpenAI inbound request body", parser_.body());

            if (sinkCtrl_ != nullptr)
            {
                sinkCtrl_->keepAlive = parser_.keepAlive();
            }

            if (!checkAuth())
            {
                sendJsonError(401, "Unauthorized", "invalid or missing Bearer API key", "authentication_error");
                setStage(InboundStage::ERROR);
                return;
            }

            const std::string_view rawUrl = parser_.url();
            const size_t q = rawUrl.find('?');
            const std::string_view path = (q == std::string_view::npos) ? rawUrl : rawUrl.substr(0, q);
            const char *m = parser_.methodName();
            const bool isGet = (m != nullptr && std::strcmp(m, "GET") == 0);
            const bool isPost = (m != nullptr && std::strcmp(m, "POST") == 0);

            const std::string modelsPath = basePath_ + "/models";
            const std::string chatPath = basePath_ + "/chat/completions";

            if (path == "/health" || path == "/healthz")
            {
                std::vector<http::Header> hdrs = {{"Content-Type", "application/json"}};
                [[maybe_unused]] auto _ = sendHttpResponse(200, "OK", hdrs, R"({"status":"ok"})");
                setStage(InboundStage::STREAMING);
                return;
            }

            if (path == modelsPath || path == "/v1/models")
            {
                if (!isGet)
                {
                    sendJsonError(405, "Method Not Allowed", "only GET is supported");
                    return;
                }
                sendModels();
                setStage(InboundStage::STREAMING);
                return;
            }

            if (path != chatPath && path != "/v1/chat/completions")
            {
                sendJsonError(404, "Not Found", "unknown endpoint: " + std::string(path));
                return;
            }
            if (!isPost)
            {
                sendJsonError(405, "Method Not Allowed", "only POST is supported");
                return;
            }

            auto parsed = mynet::json::Parser(parser_.body()).parse();
            if (!parsed)
            {
                sendJsonError(400, "Bad Request", "invalid JSON: " + parsed.error());
                return;
            }

            auto reqRes = openai::parseChatRequestJson(*parsed);
            if (!reqRes)
            {
                sendJsonError(400, "Bad Request", reqRes.error());
                return;
            }

            setStage(InboundStage::STREAMING);
            pendingChatRequest_ = std::move(*reqRes);
            hasPendingChatRequest_ = true;
            keepAliveRequest_ = parser_.keepAlive();

            if (chatCallback_)
            {
                chatCallback_(pendingChatRequest_, OpenAiResponseSink(sinkCtrl_));
                return;
            }

            if (requestCallback_ && prepareRouterFallback())
            {
                requestCallback_(0x01, *targetAddress_);
                return;
            }

            sendJsonError(501, "Not Implemented", "no OpenAI chat handler configured");
        }

    private:
        [[nodiscard]] bool checkAuth() const noexcept
        {
            if (!authCallback_ && validApiKeys_.empty())
            {
                return true;
            }
            std::string_view auth = parser_.headerValue("authorization");
            std::string_view token;
            if (auth.size() > 7 && http::istartsWith(auth, "Bearer "))
            {
                token = auth.substr(7);
            }
            if (token.empty())
            {
                return false;
            }
            if (authCallback_)
            {
                return authCallback_(token);
            }
            for (const auto &k : validApiKeys_)
            {
                if (encoding::constantTimeEqual(token, k))
                {
                    return true;
                }
            }
            return false;
        }

        void sendModels()
        {
            std::vector<std::string> models = modelIds_;
            if (modelsCallback_)
            {
                if (auto live = modelsCallback_(); !live.empty())
                {
                    models = std::move(live);
                }
            }
            std::string body = "{\"object\":\"list\",\"data\":[";
            for (size_t i = 0; i < models.size(); ++i)
            {
                if (i != 0)
                    body.push_back(',');
                body += "{\"id\":";
                body += mynet::json::quote(models[i]);
                body += ",\"object\":\"model\",\"created\":0,\"owned_by\":\"mynet\"";
                if (contextWindowCallback_)
                {
                    if (const size_t contextWindow = contextWindowCallback_(models[i]); contextWindow > 0)
                    {
                        body += ",\"context_window\":";
                        body += std::to_string(contextWindow);
                    }
                }
                body += "}";
            }
            body += "]}";
            std::vector<http::Header> hdrs = {{"Content-Type", "application/json"}};
            if (!sendHttpResponse(200, "OK", hdrs, body)) [[unlikely]]
            {
                LOG_WARN("HandlerInboundOpenAi: models response dropped");
            }
        }

        void sendJsonError(int code, std::string_view statusText, std::string_view msg,
                           std::string_view errType = "invalid_request_error")
        {
            std::vector<http::Header> hdrs = {{"Content-Type", "application/json"}};
            if (!sendHttpResponse(code, statusText, hdrs, openai::renderErrorJson(msg, errType), false)) [[unlikely]]
            {
                LOG_WARN("HandlerInboundOpenAi: error response dropped");
            }
            setCloseAfterResponse(true);
        }

        [[nodiscard]] Result<> sendHttpResponse(int code, std::string_view statusText,
                                                const std::vector<http::Header> &headers, std::string_view body,
                                                bool responseKeepAlive = true)
        {
            http::Response response;
            response.statusCode = code;
            response.statusText = statusText;
            response.headers = headers;
            response.body = body;
            response.keepAlive = responseKeepAlive && parser_.keepAlive();
            std::string wire = http::HttpSerializer<http::HTTP_MODE::RESPONSE>::serialize(response);
            mynet::log::tracePayload("OpenAI inbound response", wire);
            return pushResponse(std::move(wire));
        }
    };
} // namespace mynet::handler
