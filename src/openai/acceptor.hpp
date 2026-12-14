#pragma once

#include "../acceptor.hpp"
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
     * 与 AcceptorVless / AcceptorHttp 对等：托管监听套接字与 TLS/TransportPipeline，
     * 产出装配好 Bearer 鉴权与 Chat 请求回调的 HandlerInboundOpenAi。
     */
    class AcceptorOpenAi : public Acceptor
    {
    public:
        using ChatRequestCallback = handler::HandlerInboundOpenAi::ChatRequestCallback;
        using AuthCallback = handler::HandlerInboundOpenAi::AuthCallback;
        using ModelsCallback = handler::HandlerInboundOpenAi::ModelsCallback;
        using ContextWindowCallback = handler::HandlerInboundOpenAi::ContextWindowCallback;

    private:
        std::string apiKey_{};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::vector<std::string> modelIds_{"mynet-agent"};
        AuthCallback authCallback_{nullptr};
        ChatRequestCallback chatCallback_{nullptr};
        ModelsCallback modelsCallback_{nullptr};
        ContextWindowCallback contextWindowCallback_{nullptr};
        std::optional<Address> forwardTarget_{std::nullopt};

    public:
        AcceptorOpenAi(std::string tag = "openai", std::string host = "0.0.0.0", uint16_t port = 8080,
                       std::string apiKey = "", std::string basePath = std::string(openai::kDefaultBasePath),
                       bool enableSniffing = false)
            : Acceptor(std::move(tag), "openai", std::move(host), port, enableSniffing),
              apiKey_(std::move(apiKey)),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath))
        {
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
        inline void setModelsProvider(ModelsCallback cb) noexcept { modelsCallback_ = std::move(cb); }
        inline void setContextWindowProvider(ContextWindowCallback cb) noexcept
        {
            contextWindowCallback_ = std::move(cb);
        }
        inline void setForwardTarget(Address target) noexcept { forwardTarget_ = std::move(target); }
        [[nodiscard]] inline const std::optional<Address> &forwardTarget() const noexcept { return forwardTarget_; }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (initialBytes.size() < 4)
            {
                return false;
            }
            std::string_view sv(reinterpret_cast<const char *>(initialBytes.data()), initialBytes.size());
            return sv.starts_with("POST ") || sv.starts_with("GET ");
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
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
