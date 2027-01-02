#pragma once

#include "../acceptor.hpp"
#include "inbound.hpp"
#include "../http/inbound.hpp"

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
     * HTTP/1 与 HTTP/2 复用通用 HTTP inbound；OpenAI 仅提供语义请求处理。
     */
    class AcceptorOpenAi : public Acceptor
    {
    public:
        using ChatRequestCallback = handler::OpenAiChatRequestCallback;
        using ChatRequestFallbackCallback = handler::OpenAiChatRequestFallbackCallback;
        using AuthCallback = handler::OpenAiAuthCallback;
        using ModelsCallback = handler::OpenAiModelsCallback;
        using ContextWindowCallback = handler::OpenAiContextWindowCallback;
        using MatchCallback = std::function<bool(std::span<const uint8_t>)>;
        using InboundFactory = std::function<std::unique_ptr<Handler>()>;

    private:
        std::string apiKey_{};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::vector<std::string> modelIds_{"mynet-agent"};
        AuthCallback authCallback_{nullptr};
        ChatRequestCallback chatCallback_{nullptr};
        ChatRequestFallbackCallback chatFallbackCallback_{nullptr};
        ModelsCallback modelsCallback_{nullptr};
        ContextWindowCallback contextWindowCallback_{nullptr};
        std::optional<Address> forwardTarget_{std::nullopt};
        MatchCallback matchCallback_{nullptr};
        InboundFactory inboundFactory_{nullptr};

        template <typename HttpInboundT>
        std::unique_ptr<Handler> makeHttpInbound()
        {
            auto h = std::make_unique<HttpInboundT>();
            h->setStreamHandlerFactory([this]() -> std::shared_ptr<http::StreamHandler>
            {
                auto app = std::make_shared<handler::HandlerInboundOpenAi>();
                app->setApiKey(apiKey_);
                app->setBasePath(basePath_);
                app->setModels(modelIds_);
                app->setAuthenticator(authCallback_);
                if (chatFallbackCallback_)
                {
                    app->setOnChatRequestWithRouterFallback(chatFallbackCallback_);
                }
                else
                {
                    app->setOnChatRequest(chatCallback_);
                }
                app->setModelsProvider(modelsCallback_);
                app->setContextWindowProvider(contextWindowCallback_);
                if (forwardTarget_)
                {
                    app->setTarget(*forwardTarget_);
                }
                return app;
            });
            return h;
        }

    public:
        AcceptorOpenAi(std::string tag = "openai", std::string host = "0.0.0.0", uint16_t port = 8080,
                       std::string apiKey = "", std::string basePath = std::string(openai::kDefaultBasePath),
                       bool enableSniffing = false)
            : Acceptor(std::move(tag), "openai", std::move(host), port, enableSniffing),
              apiKey_(std::move(apiKey)),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath))
        {
        }

        template <typename HttpInboundT>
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
            inboundFactory_ = [this]() -> std::unique_ptr<Handler> { return makeHttpInbound<HttpInboundT>(); };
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
        inline void setOnChatRequest(ChatRequestCallback cb) noexcept
        {
            chatCallback_ = std::move(cb);
            chatFallbackCallback_ = nullptr;
        }
        inline void setOnChatRequestWithRouterFallback(ChatRequestFallbackCallback cb) noexcept
        {
            chatCallback_ = nullptr;
            chatFallbackCallback_ = std::move(cb);
        }
        [[nodiscard]] inline bool hasChatCallback() const noexcept
        {
            return static_cast<bool>(chatCallback_) || static_cast<bool>(chatFallbackCallback_);
        }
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
            return makeHttpInbound<handler::HandlerInboundHttp>();
        }
    };

} // namespace mynet
