#pragma once

#include "../acceptor.hpp"
#include "../http/inbound.hpp"
#include "inbound.hpp"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet
{

    /**
     * @brief OpenAI 兼容协议接收器 (AcceptorOpenAi)
     *
     * 底层 HTTP 协议可替换：默认 HTTP/1（HandlerInboundOpenAi），
     * 可通过 useHttpInbound<HandlerInboundHttp2<>>() 或 useHttpInbound<HandlerInboundHttp3>() 运行时/编译期切换。
     */
    class AcceptorOpenAi : public Acceptor
    {
    public:
        using ChatRequestCallback = handler::HandlerInboundOpenAi::ChatRequestCallback;
        using AuthCallback = handler::HandlerInboundOpenAi::AuthCallback;
        using ModelsCallback = handler::HandlerInboundOpenAi::ModelsCallback;
        using ContextWindowCallback = handler::HandlerInboundOpenAi::ContextWindowCallback;
        using MatchCallback = std::function<bool(std::span<const uint8_t>)>;
        using InboundFactory = std::function<std::unique_ptr<Handler>()>;

    private:
        std::string apiKey_{};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::vector<std::string> modelIds_{"mynet-agent"};
        AuthCallback authCallback_{nullptr};
        ChatRequestCallback chatCallback_{nullptr};
        ModelsCallback modelsCallback_{nullptr};
        ContextWindowCallback contextWindowCallback_{nullptr};
        std::optional<Address> forwardTarget_{std::nullopt};
        MatchCallback matchCallback_{nullptr};
        InboundFactory inboundFactory_{nullptr};

    public:
        AcceptorOpenAi(std::string tag = "openai", std::string host = "0.0.0.0", uint16_t port = 8080,
                       std::string apiKey = "", std::string basePath = std::string(openai::kDefaultBasePath),
                       bool enableSniffing = false)
            : Acceptor(std::move(tag), "openai", std::move(host), port, enableSniffing),
              apiKey_(std::move(apiKey)),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath))
        {
        }

        template <http::HttpInboundHandler HttpInboundT>
        void useHttpInbound()
        {
            matchCallback_ = [](std::span<const uint8_t> initialBytes) -> bool
            {
                if (initialBytes.size() < 4)
                {
                    return false;
                }
                const std::string_view sv(reinterpret_cast<const char *>(initialBytes.data()), initialBytes.size());
                if constexpr (requires { HttpInboundT::kClientPreface; })
                {
                    const auto preface = HttpInboundT::kClientPreface;
                    return sv.size() >= preface.size() && sv.starts_with(preface);
                }
                else
                {
                    return sv.starts_with("POST ") || sv.starts_with("GET ");
                }
            };
            inboundFactory_ = [this]() -> std::unique_ptr<Handler>
            {
                auto h = std::make_unique<HttpInboundT>();
                Handler *raw = h.get();
                h->setRequestHandler(
                    [raw, apiKey = apiKey_, basePath = basePath_, models = modelIds_, authCb = authCallback_,
                     chatCb = chatCallback_, modelsCb = modelsCallback_,
                     cwCb = contextWindowCallback_](http::IncomingRequest incoming)
                    {
                        auto sendJson = [sink = incoming.response, keepAlive = incoming.head.keepAlive](
                                            int status, std::string body)
                        {
                            http::ResponseHead head;
                            head.statusCode = status;
                            head.keepAlive = keepAlive;
                            head.headers = {{"Content-Type", "application/json"}};
                            (void)sink.begin(std::move(head));
                            if (!body.empty())
                            {
                                (void)sink.write(std::move(body));
                            }
                            (void)sink.finish();
                        };

                        if (authCb || !apiKey.empty())
                        {
                            const std::string_view auth =
                                http::findHeader(incoming.head.headers, "authorization").value_or("");
                            std::string_view token{};
                            if (auth.size() > 7 && http::istartsWith(auth, "Bearer "))
                            {
                                token = auth.substr(7);
                            }
                            const bool ok = authCb ? authCb(token) : (token == apiKey);
                            if (!ok)
                            {
                                sendJson(401, R"({"error":{"message":"unauthorized","type":"authentication_error"}})");
                                return;
                            }
                        }

                        std::string_view path = incoming.head.target;
                        if (const size_t q = path.find('?'); q != std::string_view::npos)
                        {
                            path = path.substr(0, q);
                        }
                        const std::string prefix = basePath == "/" ? "" : basePath;
                        if (incoming.head.method == http::method::kGet && path == prefix + "/models")
                        {
                            const auto list = modelsCb ? modelsCb() : models;
                            std::string body = "{\"object\":\"list\",\"data\":[";
                            for (size_t i = 0; i < list.size(); ++i)
                            {
                                if (i != 0)
                                    body.push_back(',');
                                body += "{\"id\":" + mynet::json::quote(list[i]) +
                                        ",\"object\":\"model\",\"created\":0,\"owned_by\":\"mynet\"";
                                if (cwCb)
                                {
                                    if (const size_t cw = cwCb(list[i]); cw > 0)
                                    {
                                        body += ",\"context_window\":" + std::to_string(cw);
                                    }
                                }
                                body += "}";
                            }
                            body += "]}";
                            sendJson(200, std::move(body));
                            return;
                        }
                        if (incoming.head.method == http::method::kPost &&
                            (path == prefix + "/chat/completions" || path == "/v1/chat/completions"))
                        {
                            if (!chatCb)
                            {
                                sendJson(503, R"({"error":{"message":"chat handler unavailable","type":"server_error"}})");
                                return;
                            }
                            http::collectRequestBody(
                                incoming.body,
                                [raw, keepAlive = incoming.head.keepAlive, sink = std::move(incoming.response), chatCb,
                                 sendJson](std::string body) mutable
                                {
                                    auto parsed = openai::parseChatRequestJson(body);
                                    if (!parsed)
                                    {
                                        sendJson(400,
                                                 R"({"error":{"message":"invalid request json","type":"invalid_request_error"}})");
                                        return;
                                    }
                                    auto ctrl = std::make_shared<handler::OpenAiResponseSink::ControlBlock>();
                                    ctrl->handler = raw;
                                    ctrl->keepAlive = keepAlive;
                                    ctrl->responseSink = std::move(sink);
                                    chatCb(*parsed, handler::OpenAiResponseSink(std::move(ctrl)));
                                });
                            return;
                        }
                        sendJson(404, R"({"error":{"message":"not found","type":"invalid_request_error"}})");
                    });
                return h;
            };
        }

        [[nodiscard]] inline std::string_view apiKey() const noexcept { return apiKey_; }
        [[nodiscard]] inline std::string_view basePath() const noexcept { return basePath_; }
        [[nodiscard]] inline const std::vector<std::string> &models() const noexcept { return modelIds_; }

        inline void setApiKey(std::string apiKey) { apiKey_ = std::move(apiKey); }
        inline void setBasePath(std::string basePath)
        {
            basePath_ = basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath);
        }
        inline void setModels(std::vector<std::string> models) { modelIds_ = std::move(models); }
        inline void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }
        inline void setOnChatRequest(ChatRequestCallback cb) noexcept { chatCallback_ = std::move(cb); }
        [[nodiscard]] inline bool hasChatCallback() const noexcept { return static_cast<bool>(chatCallback_); }
        inline void setModelsProvider(ModelsCallback cb) noexcept { modelsCallback_ = std::move(cb); }
        inline void setContextWindowProvider(ContextWindowCallback cb) noexcept
        {
            contextWindowCallback_ = std::move(cb);
        }
        inline void setForwardTarget(Address target) noexcept { forwardTarget_ = std::move(target); }
        [[nodiscard]] inline const std::optional<Address> &forwardTarget() const noexcept { return forwardTarget_; }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (matchCallback_)
            {
                return matchCallback_(initialBytes);
            }
            if (initialBytes.size() < 4)
            {
                return false;
            }
            std::string_view sv(reinterpret_cast<const char *>(initialBytes.data()), initialBytes.size());
            return sv.starts_with("POST ") || sv.starts_with("GET ");
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            if (inboundFactory_)
            {
                return inboundFactory_();
            }
            auto h = std::make_unique<handler::HandlerInboundOpenAi>(apiKey_, basePath_);
            h->setModels(modelIds_);
            if (authCallback_)
            {
                h->setAuthenticator(authCallback_);
            }
            if (chatCallback_)
            {
                h->setOnChatRequest(chatCallback_);
            }
            if (modelsCallback_)
            {
                h->setModelsProvider(modelsCallback_);
            }
            if (contextWindowCallback_)
            {
                h->setContextWindowProvider(contextWindowCallback_);
            }
            if (forwardTarget_.has_value())
            {
                h->setTarget(*forwardTarget_);
            }
            return h;
        }
    };

} // namespace mynet
