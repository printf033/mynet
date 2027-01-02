#pragma once

#include "../config/log.hpp"
#include "../handler.hpp"
#include "../http/common.hpp"
#include "common.hpp"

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

/**
 * @brief OpenAI HTTP 消息级业务流处理器。
 *
 * HTTP/1、HTTP/2 和 HTTP/3 transport 都把统一的 IncomingRequest 交给它，
 * OpenAI 逻辑不依赖具体的解析器、帧格式或 QUIC 实现。
 */
class HandlerInboundOpenAi final : public http::StreamHandler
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


    void handleRequest(const http::RequestHead &head, std::string_view body, OpenAiResponseSink sink,
                       OpenAiRouterFallbackCallback routerFallback = {})
    {
        if (authCallback_ || !apiKeys_.empty())
        {
            const std::string_view auth = http::findHeader(head.headers, "authorization").value_or("");
            std::string_view token;
            if (auth.size() > 7 && http::istartsWith(auth, "Bearer "))
            {
                token = auth.substr(7);
            }
            bool authenticated = !token.empty();
            if (authenticated && authCallback_)
            {
                authenticated = authCallback_(token);
            }
            else if (authenticated)
            {
                authenticated = false;
                for (const auto &key : apiKeys_)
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
        const std::string prefix = basePath_ == "/" ? "" : basePath_;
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
            sendModels(modelIds_, modelsCallback_, contextWindowCallback_, sink, head.keepAlive);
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
        if (chatFallbackCallback_)
        {
            chatFallbackCallback_(*request, std::move(sink), std::move(routerFallback));
            return;
        }
        if (!chatCallback_)
        {
            sendError(sink, 501, "Not Implemented", "no OpenAI chat handler configured", "server_error");
            return;
        }
        chatCallback_(*request, std::move(sink));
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

    void handleIncoming(http::IncomingRequest incoming)
    {
        const auto head = std::move(incoming.head);
        auto control = std::make_shared<OpenAiResponseSink::ControlBlock>();
        control->handler = incoming.transport;
        control->keepAlive = head.keepAlive;
        control->responseSink = std::move(incoming.response);
        OpenAiResponseSink sink(control);

        auto forward = incoming.forward;
        http::collectRequestBody(
            incoming.body,
            [this, head, sink, forward](std::string body) mutable
            {
                mynet::log::tracePayload("OpenAI inbound request body", body);
                auto bodyBuffer = std::make_shared<std::string>(std::move(body));
                OpenAiRouterFallbackCallback routerFallback = [head, bodyBuffer, forward]()
                {
                    if (forward)
                    {
                        return forward(head, *bodyBuffer);
                    }
                    return false;
                };
                handleRequest(head, *bodyBuffer, std::move(sink), std::move(routerFallback));
            },
            [sink](const char *reason) mutable
            {
                sink.sendJson(400, "Bad Request",
                              openai::renderErrorJson(reason != nullptr ? reason : "malformed HTTP request",
                                                      "invalid_request_error"),
                              true);
            });
    }

public:
    void onRequest(http::IncomingRequest incoming) override { handleIncoming(std::move(incoming)); }

    [[nodiscard]] bool canSplice() const noexcept { return false; }

    HandlerInboundOpenAi() = default;

    explicit HandlerInboundOpenAi(std::string apiKey,
                                  std::string basePath = std::string(openai::kDefaultBasePath))
        : basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath))
    {
        if (!apiKey.empty())
        {
            apiKeys_.push_back(std::move(apiKey));
        }
    }

    void setApiKey(std::string apiKey)
    {
        apiKeys_.clear();
        if (!apiKey.empty())
        {
            apiKeys_.push_back(std::move(apiKey));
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
    void setAuthenticator(AuthCallback callback) { authCallback_ = std::move(callback); }

    void setOnChatRequest(ChatRequestCallback callback)
    {
        chatCallback_ = std::move(callback);
        chatFallbackCallback_ = nullptr;
    }

    void setOnChatRequestWithRouterFallback(ChatRequestFallbackCallback callback)
    {
        chatCallback_ = nullptr;
        chatFallbackCallback_ = std::move(callback);
    }

    void setModelsProvider(ModelsCallback callback) { modelsCallback_ = std::move(callback); }
    void setContextWindowProvider(ContextWindowCallback callback) { contextWindowCallback_ = std::move(callback); }

    void setTarget(const Address &target) noexcept { forwardTarget_ = target; }

    [[nodiscard]] std::string_view protocolName() const noexcept { return "openai"; }
    [[nodiscard]] bool parseFailed() const noexcept { return false; }
    [[nodiscard]] bool hasChatCallback() const noexcept
    {
        return static_cast<bool>(chatCallback_) || static_cast<bool>(chatFallbackCallback_);
    }
};

} // namespace mynet::handler
