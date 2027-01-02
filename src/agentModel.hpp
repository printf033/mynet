#pragma once

/**
 * @file agentModel.hpp
 * @brief Agent 模型抽象接口与基于 DialerOpenAi 的 OpenAI 兼容模型适配器。
 */

#include "agent/common.hpp"
#include "openai/common.hpp"
#include "openai/inbound.hpp"
#include "openai/dialer.hpp"
#include "openai/outbound.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace mynet::agent
{

    struct ChatOptions
    {
        Effort effort{Effort::Auto};
        std::optional<bool> enableThinking{std::nullopt};
        uint32_t maxTokens{0};
        bool stream{true};
        bool includeUsage{true};
    };

    class Model
    {
    public:
        using DeltaFn = std::function<void(const openai::StreamDelta &)>;

        virtual ~Model() = default;
        [[nodiscard]] virtual std::string_view name() const noexcept { return "model"; }

        [[nodiscard]] virtual ChatOutcome chat(const std::vector<Message> &messages,
                                               const std::string &toolsSchemaJson) = 0;

        /**
         * @brief 流式/选项化模型调用；默认退化为调用 chat() 并把完整文本透传给 onDelta，
         *        使仅覆写 chat() 的测试桩模型也能无缝接入 Agent 调度循环。
         */
        [[nodiscard]] virtual ChatOutcome chatStream(const std::vector<Message> &messages,
                                                     const std::string &toolsSchemaJson,
                                                     const ChatOptions &opts,
                                                     const DeltaFn &onDelta,
                                                     std::stop_token stopToken = {})
        {
            (void)opts;
            if (stopToken.stop_requested())
            {
                ChatOutcome out;
                out.error = "request cancelled";
                return out;
            }
            ChatOutcome out = chat(messages, toolsSchemaJson);
            if (onDelta && out.ok())
            {
                openai::StreamDelta d;
                d.reasoning = out.reasoning;
                d.text = out.text;
                d.finishReason = out.finishReason;
                d.usage = out.usage;
                onDelta(d);
            }
            return out;
        }
    };

    class OpenAiModel final : public Model
    {
    public:
        explicit OpenAiModel(std::shared_ptr<DialerOpenAi> dialer,
                             std::chrono::milliseconds timeout = std::chrono::seconds(120),
                             size_t maxRetries = 2)
            : dialer_(std::move(dialer)), timeout_(timeout), maxRetries_(maxRetries)
        {
            if (dialer_ == nullptr)
            {
                initError_ = "DialerOpenAi is null";
            }
        }

        OpenAiModel(std::string baseUrl, std::string apiKey, std::string model = "",
                    DialerOptions dialerOpts = {},
                    std::chrono::milliseconds timeout = std::chrono::seconds(120),
                    size_t maxRetries = 2)
            : timeout_(timeout), maxRetries_(maxRetries)
        {
            auto res = DialerOpenAi::fromUrl("openai", baseUrl, std::move(apiKey), std::move(model),
                                             std::move(dialerOpts));
            if (res)
            {
                dialer_ = std::move(*res);
            }
            else
            {
                initError_ = "invalid OpenAI baseUrl: " + baseUrl;
            }
        }

        [[nodiscard]] static inline OpenAiModel fromEnv(DialerOptions dialerOpts = {})
        {
            const char *envBase = std::getenv("OPENAI_BASE_URL");
            const char *envKey = std::getenv("OPENAI_API_KEY");
            const char *envModel = std::getenv("OPENAI_MODEL");
            const std::string baseUrl = (envBase && *envBase) ? envBase : "https://api.openai.com/v1";
            const std::string apiKey = (envKey && *envKey) ? envKey : "";
            const std::string model = (envModel && *envModel) ? envModel : std::string(openai::kDefaultModel);
            return OpenAiModel(baseUrl, apiKey, model, std::move(dialerOpts));
        }

        [[nodiscard]] std::string_view name() const noexcept override
        {
            return dialer_ != nullptr ? dialer_->defaultModel() : std::string_view("openai-unconfigured");
        }

        [[nodiscard]] const std::shared_ptr<DialerOpenAi> &dialer() const noexcept { return dialer_; }

        inline void setLoopHooks(handler::HandlerOutboundHttp::ClientLoopHooks hooks)
        {
            hooksOverride_ = std::move(hooks);
        }

        inline void setOutboundPolicy(std::string outboundTag, std::string inboundTag = "agent")
        {
            outboundOverride_ = std::move(outboundTag);
            inboundTag_ = inboundTag.empty() ? std::string("agent") : std::move(inboundTag);
        }

        [[nodiscard]] static inline std::string buildRequestBody(const std::vector<Message> &messages,
                                                                 const std::string &toolsSchemaJson,
                                                                 std::string_view modelName,
                                                                 const ChatOptions &opts)
        {
            openai::ChatCompletionRequest req;
            req.model = modelName.empty() ? std::string(openai::kDefaultModel) : std::string(modelName);
            req.messages.reserve(messages.size());
            for (const auto &m : messages)
            {
                req.messages.push_back(m.toOpenAiMessage());
            }
            if (!toolsSchemaJson.empty() && toolsSchemaJson != "[]")
            {
                req.toolsJson = toolsSchemaJson;
            }
            req.stream = opts.stream;
            req.includeUsage = opts.includeUsage;
            if (opts.effort != Effort::Auto)
            {
                req.reasoningEffort = std::string(effortApiValue(opts.effort));
            }
            req.enableThinking = opts.enableThinking;
            req.maxTokens = opts.maxTokens;
            return openai::buildChatRequestJson(req);
        }

        [[nodiscard]] static inline std::string buildRequestBody(const std::vector<Message> &messages,
                                                                 const std::string &toolsSchemaJson,
                                                                 const std::string &modelName)
        {
            ChatOptions nonStreamOpts;
            nonStreamOpts.stream = false;
            return buildRequestBody(messages, toolsSchemaJson, std::string_view(modelName), nonStreamOpts);
        }

        [[nodiscard]] static inline ChatOutcome parseResponse(std::string_view jsonBody, int httpStatus = 200)
        {
            return openai::parseChatResponseJson(jsonBody, httpStatus);
        }

        [[nodiscard]] ChatOutcome chat(const std::vector<Message> &messages,
                                       const std::string &toolsSchemaJson) override
        {
            ChatOptions opts;
            opts.stream = false;
            return chatStream(messages, toolsSchemaJson, opts, nullptr, {});
        }

        [[nodiscard]] ChatOutcome chatStream(const std::vector<Message> &messages,
                                             const std::string &toolsSchemaJson,
                                             const ChatOptions &opts,
                                             const DeltaFn &onDelta,
                                             std::stop_token stopToken = {}) override
        {
            if (dialer_ == nullptr)
            {
                ChatOutcome out;
                out.error = initError_.empty() ? std::string("OpenAiModel has no dialer") : initError_;
                return out;
            }

            openai::ChatCompletionRequest req;
            req.model = std::string(dialer_->defaultModel());
            req.messages.reserve(messages.size());
            for (const auto &m : messages)
            {
                req.messages.push_back(m.toOpenAiMessage());
            }
            if (!toolsSchemaJson.empty() && toolsSchemaJson != "[]")
            {
                req.toolsJson = toolsSchemaJson;
            }
            req.stream = opts.stream;
            req.includeUsage = opts.includeUsage;
            if (opts.effort != Effort::Auto)
            {
                req.reasoningEffort = std::string(effortApiValue(opts.effort));
            }
            req.enableThinking = opts.enableThinking;
            req.maxTokens = opts.maxTokens;

            bool droppedStreamOptions = false;
            ChatOutcome lastOut;

            for (size_t attempt = 0; attempt <= maxRetries_; ++attempt)
            {
                if (stopToken.stop_requested())
                {
                    ChatOutcome cancel;
                    cancel.error = "request cancelled";
                    return cancel;
                }

                bool emittedAnyDelta = false;
                auto deltaWrap = [&](const openai::StreamDelta &d)
                {
                    if (!d.text.empty() || !d.reasoning.empty() || !d.toolCallDeltas.empty())
                    {
                        emittedAnyDelta = true;
                    }
                    if (onDelta)
                    {
                        onDelta(d);
                    }
                };

                lastOut = dialer_->dialChat(req, onDelta ? deltaWrap : handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>::DeltaCallback{},
                                            stopToken, timeout_, hooksOverride_ ? &(*hooksOverride_) : nullptr,
                                            outboundOverride_, inboundTag_);

                if (lastOut.ok())
                {
                    return lastOut;
                }

                // 自动降级兼容不支持 stream_options.include_usage 的上游服务
                if (req.stream && req.includeUsage && !droppedStreamOptions && lastOut.httpStatus == 400 &&
                    (lastOut.error.find("stream_options") != std::string::npos ||
                     lastOut.error.find("include_usage") != std::string::npos))
                {
                    req.includeUsage = false;
                    droppedStreamOptions = true;
                    continue;
                }

                if (emittedAnyDelta || !lastOut.isRetryable() || attempt == maxRetries_)
                {
                    return lastOut;
                }

                const auto backoffMs = std::chrono::milliseconds(250 * (attempt + 1));
                const auto deadline = std::chrono::steady_clock::now() + backoffMs;
                while (!stopToken.stop_requested() && std::chrono::steady_clock::now() < deadline)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                }
            }
            return lastOut;
        }

    private:
        std::shared_ptr<DialerOpenAi> dialer_{};
        std::string initError_{};
        std::chrono::milliseconds timeout_{std::chrono::seconds(120)};
        size_t maxRetries_{2};
        std::optional<handler::HandlerOutboundHttp::ClientLoopHooks> hooksOverride_{std::nullopt};
        std::string outboundOverride_{};
        std::string inboundTag_{"agent"};
    };

} // namespace mynet::agent
