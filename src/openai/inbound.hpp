#pragma once

#include "../config/log.hpp"
#include "../handler.hpp"
#include "../http/inbound.hpp"
#include "protocol.hpp"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace mynet::handler
{

using OpenAiAuthCallback = std::function<bool(std::string_view token)>;
using OpenAiChatRequestCallback =
    std::function<void(const openai::ChatCompletionRequest &req, OpenAiResponseSink sink)>;
using OpenAiRouterFallbackCallback = std::function<bool()>;
using OpenAiChatRequestFallbackCallback =
    std::function<void(const openai::ChatCompletionRequest &req, OpenAiResponseSink sink,
                       OpenAiRouterFallbackCallback routerFallback)>;
using OpenAiModelsCallback = std::function<std::vector<std::string>()>;
using OpenAiContextWindowCallback = std::function<size_t(std::string_view)>;

class OpenAiRequestProcessor
{
public:
    static void handle(std::string_view basePath, const std::vector<std::string> &apiKeys,
                       const OpenAiAuthCallback &authCallback, const std::vector<std::string> &modelIds,
                       const OpenAiChatRequestCallback &chatCallback,
                       const OpenAiChatRequestFallbackCallback &chatFallbackCallback,
                       const OpenAiModelsCallback &modelsCallback,
                       const OpenAiContextWindowCallback &contextWindowCallback, const http::RequestHead &head,
                       std::string_view body, OpenAiResponseSink sink,
                       OpenAiRouterFallbackCallback routerFallback = {})
    {
        if (authCallback || !apiKeys.empty())
        {
            const std::string_view auth = http::findHeader(head.headers, "authorization").value_or("");
            std::string_view token;
            if (auth.size() > 7 && http::istartsWith(auth, "Bearer "))
            {
                token = auth.substr(7);
            }
            bool authenticated = !token.empty();
            if (authenticated && authCallback)
            {
                authenticated = authCallback(token);
            }
            else if (authenticated)
            {
                authenticated = false;
                for (const auto &key : apiKeys)
                {
                    if (encoding::constantTimeEqual(token, key))
                    {
                        authenticated = true;
                        break;
                    }
                }
            }
            if (!authenticated)
            {
                sendError(sink, 401, "Unauthorized", "invalid or missing Bearer API key", "authentication_error");
                return;
            }
        }

        std::string_view path = head.target;
        if (const size_t query = path.find('?'); query != std::string_view::npos)
        {
            path = path.substr(0, query);
        }
        const std::string prefix = basePath == "/" ? "" : std::string(basePath);
        const bool isGet = head.method == http::method::kGet;
        const bool isPost = head.method == http::method::kPost;

        if (path == "/health" || path == "/healthz")
        {
            sendJson(sink, 200, "OK", R"({"status":"ok"})", head.keepAlive);
            return;
        }

        const std::string modelsPath = prefix + "/models";
        const std::string chatPath = prefix + "/chat/completions";
        if (path == modelsPath || path == "/v1/models")
        {
            if (!isGet)
            {
                sendError(sink, 405, "Method Not Allowed", "only GET is supported");
                return;
            }
            sendModels(modelIds, modelsCallback, contextWindowCallback, sink, head.keepAlive);
            return;
        }
        if (path != chatPath && path != "/v1/chat/completions")
        {
            sendError(sink, 404, "Not Found", "unknown endpoint: " + std::string(path));
            return;
        }
        if (!isPost)
        {
            sendError(sink, 405, "Method Not Allowed", "only POST is supported");
            return;
        }

        auto json = mynet::json::Parser(body).parse();
        if (!json)
        {
            sendError(sink, 400, "Bad Request", "invalid JSON: " + json.error());
            return;
        }
        auto request = openai::parseChatRequestJson(*json);
        if (!request)
        {
            sendError(sink, 400, "Bad Request", request.error());
            return;
        }
        if (chatFallbackCallback)
        {
            chatFallbackCallback(*request, std::move(sink), std::move(routerFallback));
            return;
        }
        if (!chatCallback)
        {
            sendError(sink, 501, "Not Implemented", "no OpenAI chat handler configured", "server_error");
            return;
        }
        chatCallback(*request, std::move(sink));
    }

private:
    static void sendJson(OpenAiResponseSink &sink, int status, std::string_view statusText, std::string body,
                         bool keepAlive)
    {
        sink.sendJson(status, statusText, std::move(body), !keepAlive);
    }

    static void sendError(OpenAiResponseSink &sink, int status, std::string_view statusText, std::string message,
                          std::string_view type = "invalid_request_error")
    {
        sink.sendJson(status, statusText, openai::renderErrorJson(message, type), true);
    }

    static void sendModels(const std::vector<std::string> &modelIds, const OpenAiModelsCallback &modelsCallback,
                           const OpenAiContextWindowCallback &contextWindowCallback, OpenAiResponseSink &sink,
                           bool keepAlive)
    {
        std::vector<std::string> models = modelIds;
        if (modelsCallback)
        {
            if (auto live = modelsCallback(); !live.empty())
            {
                models = std::move(live);
            }
        }
        std::string body = "{\"object\":\"list\",\"data\":[";
        for (size_t i = 0; i < models.size(); ++i)
        {
            if (i != 0)
            {
                body.push_back(',');
            }
            body += "{\"id\":" + mynet::json::quote(models[i]) +
                    ",\"object\":\"model\",\"created\":0,\"owned_by\":\"mynet\"";
            if (contextWindowCallback)
            {
                if (const size_t contextWindow = contextWindowCallback(models[i]); contextWindow > 0)
                {
                    body += ",\"context_window\":" + std::to_string(contextWindow);
                }
            }
            body.push_back('}');
        }
        body += "]}";
        sendJson(sink, 200, "OK", std::move(body), keepAlive);
    }
};

template <http::HttpInboundHandler HttpInboundT>
void processOpenAiIncoming(HttpInboundT *raw, http::IncomingRequest incoming, std::string basePath,
                           std::vector<std::string> apiKeys, OpenAiAuthCallback authCallback,
                           std::vector<std::string> modelIds, OpenAiChatRequestCallback chatCallback,
                           OpenAiChatRequestFallbackCallback chatFallbackCallback,
                           OpenAiModelsCallback modelsCallback, OpenAiContextWindowCallback contextWindowCallback,
                           std::optional<Address> forwardTarget = std::nullopt)
{
    const auto head = std::move(incoming.head);
    auto control = std::make_shared<OpenAiResponseSink::ControlBlock>();
    control->handler = raw;
    control->keepAlive = head.keepAlive;
    control->responseSink = std::move(incoming.response);
    OpenAiResponseSink sink(control);

    http::collectRequestBody(
        incoming.body,
        [raw, basePath = std::move(basePath), apiKeys = std::move(apiKeys), authCallback = std::move(authCallback),
         modelIds = std::move(modelIds), chatCallback = std::move(chatCallback),
         chatFallbackCallback = std::move(chatFallbackCallback), modelsCallback = std::move(modelsCallback),
         contextWindowCallback = std::move(contextWindowCallback), forwardTarget = std::move(forwardTarget), head,
         sink](std::string body) mutable
        {
            mynet::log::tracePayload("OpenAI inbound request body", body);
            auto bodyBuffer = std::make_shared<std::string>(std::move(body));
            OpenAiRouterFallbackCallback routerFallback = [raw, forwardTarget, head, bodyBuffer]()
            {
                if constexpr (requires { raw->forwardRequest(head, std::string_view{}, forwardTarget); })
                {
                    return raw->forwardRequest(head, *bodyBuffer, forwardTarget);
                }
                return false;
            };
            OpenAiRequestProcessor::handle(basePath, apiKeys, authCallback, modelIds, chatCallback,
                                           chatFallbackCallback, modelsCallback, contextWindowCallback, head,
                                           *bodyBuffer, std::move(sink), std::move(routerFallback));
        },
        [sink](const char *reason) mutable
        {
            sink.sendJson(400, "Bad Request",
                          openai::renderErrorJson(reason != nullptr ? reason : "malformed HTTP request",
                                                  "invalid_request_error"),
                          true);
        });
}

template <http::HttpInboundHandler HttpInboundT>
void setOpenAiRequestHandler(HttpInboundT &inbound, std::string basePath, std::vector<std::string> apiKeys,
                             OpenAiAuthCallback authCallback, std::vector<std::string> modelIds,
                             OpenAiChatRequestCallback chatCallback,
                             OpenAiChatRequestFallbackCallback chatFallbackCallback,
                             OpenAiModelsCallback modelsCallback,
                             OpenAiContextWindowCallback contextWindowCallback,
                             std::optional<Address> forwardTarget = std::nullopt)
{
    HttpInboundT *raw = &inbound;
    inbound.setRequestHandler(
        [raw, basePath = std::move(basePath), apiKeys = std::move(apiKeys),
         authCallback = std::move(authCallback), modelIds = std::move(modelIds),
         chatCallback = std::move(chatCallback), chatFallbackCallback = std::move(chatFallbackCallback),
         modelsCallback = std::move(modelsCallback), contextWindowCallback = std::move(contextWindowCallback),
         forwardTarget = std::move(forwardTarget)](http::IncomingRequest incoming) mutable
        {
            processOpenAiIncoming(raw, std::move(incoming), basePath, apiKeys, authCallback, modelIds,
                                  chatCallback, chatFallbackCallback, modelsCallback, contextWindowCallback,
                                  forwardTarget);
        });
}

/**
 * @brief Compatibility adapter that adds OpenAI semantics to the generic HTTP/1 inbound handler.
 */
class HandlerInboundOpenAi : public HandlerInboundHttp
{
public:
    using AuthCallback = OpenAiAuthCallback;
    using ChatRequestCallback = OpenAiChatRequestCallback;
    using ChatRequestFallbackCallback = OpenAiChatRequestFallbackCallback;
    using ModelsCallback = OpenAiModelsCallback;
    using ContextWindowCallback = OpenAiContextWindowCallback;

private:
    std::string basePath_{std::string(openai::kDefaultBasePath)};
    std::vector<std::string> apiKeys_{};
    std::vector<std::string> modelIds_{"mynet-agent"};
    AuthCallback authCallback_{};
    ChatRequestCallback chatCallback_{};
    ChatRequestFallbackCallback chatFallbackCallback_{};
    ModelsCallback modelsCallback_{};
    ContextWindowCallback contextWindowCallback_{};
    std::optional<Address> forwardTarget_{};

    void configure()
    {
        setOpenAiRequestHandler(*this, basePath_, apiKeys_, authCallback_, modelIds_, chatCallback_,
                                chatFallbackCallback_, modelsCallback_, contextWindowCallback_, forwardTarget_);
    }

public:
    [[nodiscard]] bool canSplice() const noexcept override { return false; }

    HandlerInboundOpenAi() { configure(); }
    explicit HandlerInboundOpenAi(std::string apiKey, std::string basePath = std::string(openai::kDefaultBasePath))
        : basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath))
    {
        if (!apiKey.empty())
        {
            apiKeys_.push_back(std::move(apiKey));
        }
        configure();
    }

    void setApiKey(std::string apiKey)
    {
        apiKeys_.clear();
        if (!apiKey.empty())
        {
            apiKeys_.push_back(std::move(apiKey));
        }
        configure();
    }
    void setBasePath(std::string basePath)
    {
        basePath_ = basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath);
        while (basePath_.size() > 1 && basePath_.back() == '/')
        {
            basePath_.pop_back();
        }
        configure();
    }
    void setModels(std::vector<std::string> models)
    {
        modelIds_ = std::move(models);
        configure();
    }
    void setAuthenticator(AuthCallback callback)
    {
        authCallback_ = std::move(callback);
        configure();
    }
    void setOnChatRequest(ChatRequestCallback callback)
    {
        chatCallback_ = std::move(callback);
        chatFallbackCallback_ = nullptr;
        configure();
    }
    void setOnChatRequestWithRouterFallback(ChatRequestFallbackCallback callback)
    {
        chatCallback_ = nullptr;
        chatFallbackCallback_ = std::move(callback);
        configure();
    }
    void setModelsProvider(ModelsCallback callback)
    {
        modelsCallback_ = std::move(callback);
        configure();
    }
    void setContextWindowProvider(ContextWindowCallback callback)
    {
        contextWindowCallback_ = std::move(callback);
        configure();
    }
    void setTarget(const Address &target) noexcept
    {
        forwardTarget_ = target;
        HandlerInboundHttp::setTarget(target);
        configure();
    }

    [[nodiscard]] std::string_view protocolName() const noexcept { return "openai"; }
    [[nodiscard]] bool parseFailed() const noexcept { return inboundStage() == InboundStage::ERROR; }
    [[nodiscard]] bool hasChatCallback() const noexcept
    {
        return static_cast<bool>(chatCallback_) || static_cast<bool>(chatFallbackCallback_);
    }
};

} // namespace mynet::handler
