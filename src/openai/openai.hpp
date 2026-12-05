#pragma once

/**
 * @file openai/openai.hpp
 * @brief OpenAI 兼容协议核心编解码与入站/出站状态机处理器
 *        (HandlerInboundOpenAi / HandlerOutboundOpenAi)。
 *
 * 与 vless/trojan/http 等协议对齐并深度复用 mynet 基础设施：
 *  - HTTP/1.x 解析与响应队列：复用 http::v1::HandlerHttp (llhttp)；
 *  - TLS / WebSocket / Reality 传输层：复用 Handler::TransportPipeline；
 *  - JSON 解析与序列化：复用 config/json.hpp (mynet::json::Parser / quote / dump)；
 *  - 恒定时间鉴权比对：复用 encoding::constantTimeEqual。
 *
 * 同时内建：
 *  - UTF-8 安全的增量 SSE 解析器 (SseDecoder) 与流式累积器 (StreamAccumulator)；
 *  - 文本工具调用兜底解析器 (parseFallbackToolCalls，兼容 [TOOL_CALL] / <invoke> / DSML)；
 *  - 多维度 Token Usage 解析（含 cached_tokens / cache_write / reasoning_tokens）。
 */

#include "../address.hpp"
#include "../config/json.hpp"
#include "../config/log.hpp"
#include "../encoding.hpp"
#include "../http/v1/handler.hpp"

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::openai
{

    inline constexpr size_t kMaxSseLineBytes = 8u << 20;  ///< 单行 SSE 上限 (8 MiB)
    inline constexpr size_t kMaxSseEventBytes = 8u << 20; ///< 单个 SSE 事件累积上限 (8 MiB)
    inline constexpr std::string_view kDefaultBasePath = "/v1";
    inline constexpr std::string_view kDefaultModel = "gpt-4o-mini";

    enum class Role : uint8_t
    {
        System,
        Developer,
        User,
        Assistant,
        Tool,
    };

    struct ToolCall
    {
        std::string id{};
        std::string name{};
        std::string arguments{};
    };

    struct ChatMessage
    {
        Role role{Role::User};
        std::string content{};
        std::string reasoning{};
        std::vector<ToolCall> toolCalls{};
        std::string toolCallId{};
        std::string name{};

        [[nodiscard]] static ChatMessage system(std::string text)
        {
            ChatMessage m;
            m.role = Role::System;
            m.content = std::move(text);
            return m;
        }
        [[nodiscard]] static ChatMessage developer(std::string text)
        {
            ChatMessage m;
            m.role = Role::Developer;
            m.content = std::move(text);
            return m;
        }
        [[nodiscard]] static ChatMessage user(std::string text)
        {
            ChatMessage m;
            m.role = Role::User;
            m.content = std::move(text);
            return m;
        }
        [[nodiscard]] static ChatMessage assistant(std::string text, std::vector<ToolCall> calls = {},
                                                   std::string reason = {})
        {
            ChatMessage m;
            m.role = Role::Assistant;
            m.content = std::move(text);
            m.toolCalls = std::move(calls);
            m.reasoning = std::move(reason);
            return m;
        }
        [[nodiscard]] static ChatMessage toolResult(std::string callId, std::string toolName, std::string text)
        {
            ChatMessage m;
            m.role = Role::Tool;
            m.toolCallId = std::move(callId);
            m.name = std::move(toolName);
            m.content = std::move(text);
            return m;
        }
    };

    struct Usage
    {
        uint64_t input{0};
        uint64_t output{0};
        uint64_t cachedInput{0};
        uint64_t cacheWrite{0};
        uint64_t reasoning{0};

        void add(const Usage &o) noexcept
        {
            input += o.input;
            output += o.output;
            cachedInput += o.cachedInput;
            cacheWrite += o.cacheWrite;
            reasoning += o.reasoning;
        }
    };

    struct ChatCompletionRequest
    {
        std::string model{std::string(kDefaultModel)};
        std::vector<ChatMessage> messages{};
        std::string toolsJson{};      ///< OpenAI tools JSON 数组文本（空表示不带工具）
        std::string toolChoice{};     ///< 如 "auto"
        bool stream{false};
        bool includeUsage{true};      ///< stream=true 时请求 stream_options.include_usage
        std::string reasoningEffort{}; ///< 如 "low" / "medium" / "high" / "xhigh"
        std::optional<bool> enableThinking{std::nullopt};
        uint32_t maxTokens{0};
        std::vector<std::pair<std::string, std::string>> extraHeaders{};
    };

    struct ToolCallDelta
    {
        size_t index{0};
        std::string id{};
        std::string name{};
        std::string argumentsDelta{};
    };

    struct StreamDelta
    {
        std::string text{};
        std::string reasoning{};
        std::vector<ToolCallDelta> toolCallDeltas{};
        std::string finishReason{};
        std::optional<Usage> usage{};
        std::string error{};
    };

    struct ChatCompletionOutcome
    {
        int httpStatus{0};
        std::string text{};
        std::string reasoning{};
        std::vector<ToolCall> toolCalls{};
        std::string finishReason{};
        Usage usage{};
        std::string error{};

        [[nodiscard]] inline bool ok() const noexcept { return error.empty(); }
        [[nodiscard]] inline bool isAuthError() const noexcept { return httpStatus == 401 || httpStatus == 403; }
        [[nodiscard]] inline bool isRateLimit() const noexcept { return httpStatus == 429; }
        [[nodiscard]] inline bool isRetryable() const noexcept
        {
            if (httpStatus == 429 || httpStatus == 500 || httpStatus == 502 || httpStatus == 503 || httpStatus == 504)
            {
                return true;
            }
            return httpStatus == 0 && !error.empty() && error.find("cancelled") == std::string::npos;
        }
        [[nodiscard]] inline bool isContextOverflow() const noexcept
        {
            if (error.empty())
            {
                return false;
            }
            auto containsLower = [this](std::string_view needle)
            {
                if (error.size() < needle.size())
                    return false;
                for (size_t i = 0; i + needle.size() <= error.size(); ++i)
                {
                    bool eq = true;
                    for (size_t j = 0; j < needle.size(); ++j)
                    {
                        if (std::tolower(static_cast<unsigned char>(error[i + j])) != needle[j])
                        {
                            eq = false;
                            break;
                        }
                    }
                    if (eq)
                        return true;
                }
                return false;
            };
            return containsLower("context_length_exceeded") || containsLower("maximum context length") ||
                   containsLower("too many tokens") || containsLower("prompt is too long");
        }
    };

    // =========================================================================
    // UTF-8 校验与增量 SSE 解码器 (参考 Codewhale wire.rs / termagent sse.rs)
    // =========================================================================

    [[nodiscard]] inline bool isValidUtf8(std::string_view s) noexcept
    {
        size_t i = 0;
        const size_t n = s.size();
        while (i < n)
        {
            const uint8_t b0 = static_cast<uint8_t>(s[i]);
            if (b0 < 0x80)
            {
                ++i;
            }
            else if ((b0 & 0xE0) == 0xC0)
            {
                if (i + 1 >= n || (static_cast<uint8_t>(s[i + 1]) & 0xC0) != 0x80 || b0 < 0xC2)
                    return false;
                i += 2;
            }
            else if ((b0 & 0xF0) == 0xE0)
            {
                if (i + 2 >= n)
                    return false;
                const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
                if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80)
                    return false;
                if (b0 == 0xE0 && b1 < 0xA0)
                    return false;
                if (b0 == 0xED && b1 >= 0xA0)
                    return false;
                i += 3;
            }
            else if ((b0 & 0xF8) == 0xF0)
            {
                if (i + 3 >= n)
                    return false;
                const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
                const uint8_t b3 = static_cast<uint8_t>(s[i + 3]);
                if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80)
                    return false;
                if (b0 == 0xF0 && b1 < 0x90)
                    return false;
                if (b0 == 0xF4 && b1 > 0x8F)
                    return false;
                if (b0 > 0xF4)
                    return false;
                i += 4;
            }
            else
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 增量 SSE (Server-Sent Events) 行与事件流解析器
     */
    class SseDecoder
    {
    public:
        using EventCallback = std::function<void(std::string_view data)>;

        [[nodiscard]] inline bool feed(std::string_view chunk, const EventCallback &onEvent, std::string &errOut)
        {
            if (done_)
            {
                return true;
            }
            if (lineBuf_.size() + chunk.size() > kMaxSseLineBytes)
            {
                errOut = "SSE line exceeded 8 MiB limit";
                return false;
            }
            lineBuf_.append(chunk);

            size_t start = 0;
            while (start < lineBuf_.size())
            {
                const size_t nl = lineBuf_.find('\n', start);
                if (nl == std::string::npos)
                {
                    break;
                }
                std::string_view line(lineBuf_.data() + start, nl - start);
                if (!line.empty() && line.back() == '\r')
                {
                    line.remove_suffix(1);
                }
                start = nl + 1;

                if (!processLine(line, onEvent, errOut))
                {
                    lineBuf_.erase(0, start);
                    return false;
                }
                if (done_)
                {
                    break;
                }
            }
            if (start > 0)
            {
                lineBuf_.erase(0, start);
            }
            return true;
        }

        [[nodiscard]] inline bool finish(const EventCallback &onEvent, std::string &errOut)
        {
            if (!done_ && !lineBuf_.empty())
            {
                std::string_view tail(lineBuf_);
                if (!tail.empty() && tail.back() == '\r')
                {
                    tail.remove_suffix(1);
                }
                if (!processLine(tail, onEvent, errOut))
                {
                    lineBuf_.clear();
                    return false;
                }
            }
            lineBuf_.clear();
            if (!done_ && !eventData_.empty())
            {
                flushEvent(onEvent);
            }
            return true;
        }

        [[nodiscard]] inline bool isDone() const noexcept { return done_; }

        inline void reset() noexcept
        {
            lineBuf_.clear();
            eventData_.clear();
            done_ = false;
        }

    private:
        std::string lineBuf_{};
        std::string eventData_{};
        bool done_{false};

        [[nodiscard]] inline bool processLine(std::string_view line, const EventCallback &onEvent, std::string &errOut)
        {
            if (!isValidUtf8(line))
            {
                errOut = "invalid UTF-8 sequence in SSE stream";
                return false;
            }
            if (line.empty())
            {
                flushEvent(onEvent);
                return true;
            }
            if (line.front() == ':')
            {
                return true; // SSE 注释/心跳
            }
            if (line.starts_with("data:"))
            {
                std::string_view val = line.substr(5);
                if (!val.empty() && val.front() == ' ')
                {
                    val.remove_prefix(1);
                }
                if (val == "[DONE]")
                {
                    flushEvent(onEvent);
                    done_ = true;
                    return true;
                }
                if (eventData_.size() + val.size() + 1 > kMaxSseEventBytes)
                {
                    errOut = "SSE event exceeded 8 MiB limit";
                    return false;
                }
                if (!eventData_.empty())
                {
                    eventData_.push_back('\n');
                }
                eventData_.append(val);
            }
            return true;
        }

        inline void flushEvent(const EventCallback &onEvent)
        {
            if (eventData_.empty())
            {
                return;
            }
            if (onEvent)
            {
                onEvent(eventData_);
            }
            eventData_.clear();
        }
    };

    // =========================================================================
    // 文本级 Tool-Call 兜底解析（参考 Codewhale tool_parser.rs）
    // =========================================================================

    struct FallbackToolParseResult
    {
        std::string cleanText{};
        std::vector<ToolCall> toolCalls{};
    };

    namespace detail
    {
        [[nodiscard]] inline std::string trimView(std::string_view s)
        {
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
                s.remove_prefix(1);
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
                s.remove_suffix(1);
            return std::string(s);
        }

        [[nodiscard]] inline std::string extractBalancedJsonObject(std::string_view s)
        {
            const size_t open = s.find('{');
            if (open == std::string_view::npos)
                return {};
            int depth = 0;
            bool inStr = false;
            bool esc = false;
            for (size_t i = open; i < s.size(); ++i)
            {
                const char c = s[i];
                if (inStr)
                {
                    if (esc)
                        esc = false;
                    else if (c == '\\')
                        esc = true;
                    else if (c == '"')
                        inStr = false;
                    continue;
                }
                if (c == '"')
                    inStr = true;
                else if (c == '{')
                    ++depth;
                else if (c == '}')
                {
                    if (--depth == 0)
                        return std::string(s.substr(open, i - open + 1));
                }
            }
            return {};
        }

        [[nodiscard]] inline std::string parseXmlParametersToJson(std::string_view inner)
        {
            mynet::json::Object obj;
            size_t pos = 0;
            while (pos < inner.size())
            {
                const size_t tagStart = inner.find("<parameter", pos);
                if (tagStart == std::string_view::npos)
                    break;
                const size_t tagEnd = inner.find('>', tagStart);
                if (tagEnd == std::string_view::npos)
                    break;
                const std::string_view attrs = inner.substr(tagStart, tagEnd - tagStart);
                const size_t nKey = attrs.find("name");
                std::string paramName;
                if (nKey != std::string_view::npos)
                {
                    const size_t q1 = attrs.find('"', nKey);
                    const size_t q2 = (q1 != std::string_view::npos) ? attrs.find('"', q1 + 1) : std::string_view::npos;
                    if (q1 != std::string_view::npos && q2 != std::string_view::npos)
                    {
                        paramName = std::string(attrs.substr(q1 + 1, q2 - q1 - 1));
                    }
                }
                const size_t closeTag = inner.find("</parameter>", tagEnd + 1);
                if (closeTag == std::string_view::npos)
                    break;
                const std::string valText = trimView(inner.substr(tagEnd + 1, closeTag - (tagEnd + 1)));
                if (!paramName.empty())
                {
                    if (auto parsedVal = mynet::json::parse(valText); parsedVal.has_value())
                    {
                        obj[paramName] = std::move(*parsedVal);
                    }
                    else
                    {
                        obj[paramName] = mynet::json::Value(valText);
                    }
                }
                pos = closeTag + 12;
            }
            return mynet::json::dump(mynet::json::Value(std::move(obj)));
        }

        inline void stripPairedTag(std::string &text, std::string_view openTag, std::string_view closeTag,
                                   const std::function<void(std::string_view)> &onInner)
        {
            size_t pos = 0;
            while ((pos = text.find(openTag, pos)) != std::string::npos)
            {
                const size_t innerStart = pos + openTag.size();
                const size_t closePos = text.find(closeTag, innerStart);
                if (closePos == std::string::npos)
                    break;
                if (onInner)
                {
                    onInner(std::string_view(text.data() + innerStart, closePos - innerStart));
                }
                text.erase(pos, closePos + closeTag.size() - pos);
            }
        }
    } // namespace detail

    /**
     * @brief 解析模型在纯文本中回退输出的 [TOOL_CALL] / <invoke> / DSML 工具调用
     */
    [[nodiscard]] inline FallbackToolParseResult parseFallbackToolCalls(std::string_view text)
    {
        FallbackToolParseResult res;
        res.cleanText = std::string(text);
        uint32_t counter = 0;

        auto parseXmlInvokes = [&](std::string &src, bool eraseMatched)
        {
            size_t ipos = 0;
            while ((ipos = src.find("<invoke", ipos)) != std::string::npos)
            {
                const size_t gt = src.find('>', ipos);
                if (gt == std::string::npos)
                    break;
                const std::string_view attrs(src.data() + ipos, gt - ipos);
                const size_t q1 = attrs.find('"');
                const size_t q2 = (q1 != std::string_view::npos) ? attrs.find('"', q1 + 1) : std::string_view::npos;
                const size_t endInv = src.find("</invoke>", gt + 1);
                if (endInv == std::string::npos)
                    break;
                if (q1 != std::string_view::npos && q2 != std::string_view::npos)
                {
                    ToolCall tc;
                    tc.id = "xml_call_" + std::to_string(++counter);
                    tc.name = std::string(attrs.substr(q1 + 1, q2 - q1 - 1));
                    tc.arguments = detail::parseXmlParametersToJson(
                        std::string_view(src.data() + gt + 1, endInv - (gt + 1)));
                    res.toolCalls.push_back(std::move(tc));
                }
                const size_t blockEnd = endInv + 9;
                if (eraseMatched)
                {
                    src.erase(ipos, blockEnd - ipos);
                }
                else
                {
                    ipos = blockEnd;
                }
            }
        };

        auto parseInnerToolBlock = [&](std::string_view inner)
        {
            std::string trimmed = detail::trimView(inner);
            if (trimmed.empty())
                return;
            // JSON 形式：{"name":"...","arguments":{...}} 或 {"tool":"...","args":{...}}
            std::string jsonCandidate = detail::extractBalancedJsonObject(trimmed);
            if (!jsonCandidate.empty())
            {
                if (auto parsed = mynet::json::parse(jsonCandidate); parsed.has_value() && parsed->isObject())
                {
                    std::string_view name = (*parsed)["name"].asString("");
                    if (name.empty())
                        name = (*parsed)["tool"].asString("");
                    if (!name.empty())
                    {
                        ToolCall tc;
                        tc.id = "fallback_call_" + std::to_string(++counter);
                        tc.name = std::string(name);
                        if (const auto *a = parsed->get("arguments"))
                        {
                            tc.arguments = a->isString() ? std::string(a->asString()) : mynet::json::dump(*a);
                        }
                        else if (const auto *a2 = parsed->get("args"))
                        {
                            tc.arguments = a2->isString() ? std::string(a2->asString()) : mynet::json::dump(*a2);
                        }
                        else
                        {
                            tc.arguments = "{}";
                        }
                        res.toolCalls.push_back(std::move(tc));
                        return;
                    }
                }
            }
            parseXmlInvokes(trimmed, false);
        };

        detail::stripPairedTag(res.cleanText, "[TOOL_CALL]", "[/TOOL_CALL]", parseInnerToolBlock);
        detail::stripPairedTag(res.cleanText, "<tool_call>", "</tool_call>", parseInnerToolBlock);
        detail::stripPairedTag(res.cleanText, "<｜tool▁call▁begin｜>", "<｜tool▁call▁end｜>", parseInnerToolBlock);
        detail::stripPairedTag(res.cleanText, "<|tool_call_begin|>", "<|tool_call_end|>", parseInnerToolBlock);
        detail::stripPairedTag(res.cleanText, "<｜DSML｜tool_calls>", "</｜DSML｜tool_calls>", parseInnerToolBlock);
        detail::stripPairedTag(res.cleanText, "<|DSML|tool_calls>", "</|DSML|tool_calls>", parseInnerToolBlock);
        parseXmlInvokes(res.cleanText, true);

        // 移除残留的 wrapper marker（若有）
        for (const std::string_view marker : {"<｜tool▁calls▁begin｜>", "<｜tool▁calls▁end｜>", "<|tool_calls_begin|>",
                                              "<|tool_calls_end|>"})
        {
            size_t p = 0;
            while ((p = res.cleanText.find(marker, p)) != std::string::npos)
            {
                res.cleanText.erase(p, marker.size());
            }
        }
        res.cleanText = detail::trimView(res.cleanText);
        return res;
    }

    // =========================================================================
    // OpenAI Chat Completions JSON 编解码
    // =========================================================================

    [[nodiscard]] inline Usage parseUsageJson(const mynet::json::Value *u) noexcept
    {
        Usage out;
        if (u == nullptr || !u->isObject())
        {
            return out;
        }
        auto readU64 = [](const mynet::json::Value *obj, std::string_view k1, std::string_view k2 = "") -> uint64_t
        {
            const mynet::json::Value *v = obj->get(k1);
            if (v == nullptr && !k2.empty())
            {
                v = obj->get(k2);
            }
            if (v == nullptr)
                return 0;
            const int64_t n = v->asInt(0);
            return n > 0 ? static_cast<uint64_t>(n) : 0;
        };

        out.input = readU64(u, "prompt_tokens", "input_tokens");
        out.output = readU64(u, "completion_tokens", "output_tokens");
        out.cachedInput = readU64(u, "prompt_cache_hit_tokens");
        out.cacheWrite = readU64(u, "prompt_cache_write_tokens");

        if (const auto *pd = u->get("prompt_tokens_details"); pd != nullptr && pd->isObject())
        {
            if (out.cachedInput == 0)
            {
                out.cachedInput = readU64(pd, "cached_tokens");
            }
            if (out.cacheWrite == 0)
            {
                out.cacheWrite = readU64(pd, "cache_write_tokens");
            }
        }
        if (const auto *cd = u->get("completion_tokens_details"); cd != nullptr && cd->isObject())
        {
            out.reasoning = readU64(cd, "reasoning_tokens");
        }
        return out;
    }

    inline void appendChatMessageJson(std::string &out, const ChatMessage &m)
    {
        out += "{\"role\":";
        switch (m.role)
        {
        case Role::System:
            out += "\"system\"";
            break;
        case Role::Developer:
            out += "\"system\""; // OpenAI Chat Completions 兼容路径映射为 system/developer
            break;
        case Role::User:
            out += "\"user\"";
            break;
        case Role::Assistant:
            out += "\"assistant\"";
            break;
        case Role::Tool:
            out += "\"tool\"";
            break;
        }
        out += ",\"content\":";
        out += mynet::json::quote(m.content);

        if (m.role == Role::Assistant && !m.toolCalls.empty())
        {
            out += ",\"tool_calls\":[";
            for (size_t i = 0; i < m.toolCalls.size(); ++i)
            {
                if (i != 0)
                    out += ',';
                const ToolCall &tc = m.toolCalls[i];
                out += "{\"id\":";
                out += mynet::json::quote(tc.id);
                out += ",\"type\":\"function\",\"function\":{\"name\":";
                out += mynet::json::quote(tc.name);
                out += ",\"arguments\":";
                out += mynet::json::quote(tc.arguments);
                out += "}}";
            }
            out += ']';
        }
        if (m.role == Role::Tool)
        {
            out += ",\"tool_call_id\":";
            out += mynet::json::quote(m.toolCallId);
            if (!m.name.empty())
            {
                out += ",\"name\":";
                out += mynet::json::quote(m.name);
            }
        }
        out += '}';
    }

    [[nodiscard]] inline std::string buildChatRequestJson(const ChatCompletionRequest &req)
    {
        std::string out;
        out.reserve(256 + req.messages.size() * 128 + req.toolsJson.size());
        out += "{\"model\":";
        out += mynet::json::quote(req.model.empty() ? std::string(kDefaultModel) : req.model);
        out += ",\"messages\":[";
        for (size_t i = 0; i < req.messages.size(); ++i)
        {
            if (i != 0)
                out += ',';
            appendChatMessageJson(out, req.messages[i]);
        }
        out += ']';
        if (!req.toolsJson.empty())
        {
            out += ",\"tools\":";
            out += req.toolsJson;
            out += ",\"tool_choice\":";
            out += mynet::json::quote(req.toolChoice.empty() ? std::string_view("auto") : req.toolChoice);
        }
        if (req.stream)
        {
            out += ",\"stream\":true";
            if (req.includeUsage)
            {
                out += ",\"stream_options\":{\"include_usage\":true}";
            }
        }
        if (!req.reasoningEffort.empty() && req.reasoningEffort != "auto")
        {
            out += ",\"reasoning_effort\":";
            out += mynet::json::quote(req.reasoningEffort);
        }
        else if (req.enableThinking.has_value())
        {
            out += ",\"reasoning\":{\"enabled\":";
            out += (*req.enableThinking ? "true}" : "false}");
        }
        if (req.maxTokens > 0)
        {
            out += ",\"max_tokens\":";
            out += std::to_string(req.maxTokens);
        }
        out += '}';
        return out;
    }

    [[nodiscard]] inline std::expected<ChatCompletionRequest, std::string>
    parseChatRequestJson(const mynet::json::Value &body)
    {
        const mynet::json::Value *msgs = body.get("messages");
        if (msgs == nullptr || !msgs->isArray())
        {
            return std::unexpected("`messages` must be an array");
        }

        ChatCompletionRequest req;
        if (const mynet::json::Value *mv = body.get("model"); mv != nullptr)
        {
            const std::string_view ms = mv->asString("");
            if (!ms.empty())
            {
                req.model = std::string(ms);
            }
        }
        if (const mynet::json::Value *s = body.get("stream"); s != nullptr)
        {
            req.stream = s->asBool(false);
        }
        if (const mynet::json::Value *re = body.get("reasoning_effort"); re != nullptr)
        {
            req.reasoningEffort = std::string(re->asString(""));
        }
        if (const mynet::json::Value *mt = body.get("max_tokens"); mt != nullptr)
        {
            const int64_t n = mt->asInt(0);
            if (n > 0)
                req.maxTokens = static_cast<uint32_t>(n);
        }
        if (const mynet::json::Value *tools = body.get("tools"); tools != nullptr && tools->isArray())
        {
            req.toolsJson = mynet::json::dump(*tools);
        }

        const auto &arr = msgs->asArray();
        req.messages.reserve(arr.size());
        for (const auto &mv : arr)
        {
            if (!mv.isObject())
                continue;
            const std::string_view role = mv["role"].asString("");

            std::string content;
            const mynet::json::Value *c = mv.get("content");
            if (c != nullptr && c->isString())
            {
                content = std::string(c->asString());
            }
            else if (c != nullptr && c->isArray())
            {
                for (const auto &part : c->asArray())
                {
                    if (part["type"].asString("") == "text")
                    {
                        content += std::string(part["text"].asString(""));
                    }
                }
            }

            if (role == "system")
            {
                req.messages.push_back(ChatMessage::system(std::move(content)));
            }
            else if (role == "developer")
            {
                req.messages.push_back(ChatMessage::developer(std::move(content)));
            }
            else if (role == "user")
            {
                req.messages.push_back(ChatMessage::user(std::move(content)));
            }
            else if (role == "assistant")
            {
                std::vector<ToolCall> calls;
                const mynet::json::Value *tcs = mv.get("tool_calls");
                if (tcs != nullptr && tcs->isArray())
                {
                    for (const auto &tc : tcs->asArray())
                    {
                        ToolCall call;
                        call.id = std::string(tc["id"].asString(""));
                        const mynet::json::Value *fn = tc.get("function");
                        if (fn != nullptr && fn->isObject())
                        {
                            call.name = std::string((*fn)["name"].asString(""));
                            call.arguments = std::string((*fn)["arguments"].asString(""));
                        }
                        if (!call.name.empty())
                        {
                            calls.push_back(std::move(call));
                        }
                    }
                }
                req.messages.push_back(ChatMessage::assistant(std::move(content), std::move(calls)));
            }
            else if (role == "tool")
            {
                req.messages.push_back(ChatMessage::toolResult(
                    std::string(mv["tool_call_id"].asString("")), std::string(mv["name"].asString("")),
                    std::move(content)));
            }
        }
        return req;
    }

    [[nodiscard]] inline ChatCompletionOutcome parseChatResponseJson(std::string_view jsonText, int httpStatus = 200)
    {
        ChatCompletionOutcome out;
        out.httpStatus = httpStatus;
        auto parsed = mynet::json::Parser(jsonText).parse();
        if (!parsed)
        {
            out.error = "cannot parse upstream JSON: " + parsed.error();
            return out;
        }
        const mynet::json::Value &root = *parsed;

        if (const mynet::json::Value *err = root.get("error"))
        {
            const std::string_view msg = err->get("message") ? err->get("message")->asString("") : "";
            out.error = msg.empty() ? std::string("upstream returned an error") : std::string(msg);
            return out;
        }

        const mynet::json::Value *choices = root.get("choices");
        if (choices == nullptr || !choices->isArray() || choices->asArray().empty())
        {
            out.error = "upstream response has no `choices`";
            return out;
        }

        const mynet::json::Value &first = choices->asArray().front();
        if (const mynet::json::Value *fr = first.get("finish_reason"); fr != nullptr && fr->isString())
        {
            out.finishReason = std::string(fr->asString(""));
        }
        const mynet::json::Value &message = first["message"];

        if (const mynet::json::Value *c = message.get("content"))
        {
            out.text = std::string(c->asString(""));
        }
        if (const mynet::json::Value *r = message.get("reasoning_content"))
        {
            out.reasoning = std::string(r->asString(""));
        }
        else if (const mynet::json::Value *r = message.get("reasoning"))
        {
            out.reasoning = std::string(r->asString(""));
        }

        if (const mynet::json::Value *tc = message.get("tool_calls"))
        {
            if (tc->isArray())
            {
                for (const auto &item : tc->asArray())
                {
                    ToolCall call;
                    call.id = std::string(item["id"].asString(""));
                    const mynet::json::Value &fn = item["function"];
                    call.name = std::string(fn["name"].asString(""));
                    call.arguments = std::string(fn["arguments"].asString(""));
                    if (!call.name.empty())
                    {
                        out.toolCalls.push_back(std::move(call));
                    }
                }
            }
        }

        // 若无结构化 tool_calls，尝试文本兜底解析（Codewhale tool_parser）
        if (out.toolCalls.empty() && !out.text.empty())
        {
            auto fb = parseFallbackToolCalls(out.text);
            if (!fb.toolCalls.empty())
            {
                out.text = std::move(fb.cleanText);
                out.toolCalls = std::move(fb.toolCalls);
            }
        }

        out.usage = parseUsageJson(root.get("usage"));
        return out;
    }

    [[nodiscard]] inline StreamDelta parseSseChunkJson(std::string_view jsonText)
    {
        StreamDelta d;
        auto parsed = mynet::json::Parser(jsonText).parse();
        if (!parsed)
        {
            return d;
        }
        const mynet::json::Value &root = *parsed;

        if (const mynet::json::Value *err = root.get("error"))
        {
            const std::string_view msg = err->get("message") ? err->get("message")->asString("") : "";
            d.error = msg.empty() ? std::string("provider stream error") : std::string(msg);
            return d;
        }
        if (const mynet::json::Value *u = root.get("usage"); u != nullptr && !u->isNull())
        {
            d.usage = parseUsageJson(u);
        }

        const mynet::json::Value *choices = root.get("choices");
        if (choices == nullptr || !choices->isArray() || choices->asArray().empty())
        {
            return d;
        }
        const mynet::json::Value &first = choices->asArray().front();
        if (const mynet::json::Value *fr = first.get("finish_reason"); fr != nullptr && fr->isString())
        {
            d.finishReason = std::string(fr->asString(""));
        }
        const mynet::json::Value *delta = first.get("delta");
        if (delta == nullptr || !delta->isObject())
        {
            return d;
        }

        if (const mynet::json::Value *c = delta->get("content"); c != nullptr && c->isString())
        {
            d.text = std::string(c->asString(""));
        }
        if (const mynet::json::Value *r = delta->get("reasoning_content"); r != nullptr && r->isString())
        {
            d.reasoning = std::string(r->asString(""));
        }
        else if (const mynet::json::Value *r2 = delta->get("reasoning"); r2 != nullptr && r2->isString())
        {
            d.reasoning = std::string(r2->asString(""));
        }

        if (const mynet::json::Value *tcs = delta->get("tool_calls"); tcs != nullptr && tcs->isArray())
        {
            for (const auto &item : tcs->asArray())
            {
                ToolCallDelta tcd;
                const int64_t idx = item["index"].asInt(0);
                tcd.index = idx > 0 ? static_cast<size_t>(idx) : 0;
                tcd.id = std::string(item["id"].asString(""));
                if (const mynet::json::Value *fn = item.get("function"); fn != nullptr && fn->isObject())
                {
                    tcd.name = std::string((*fn)["name"].asString(""));
                    tcd.argumentsDelta = std::string((*fn)["arguments"].asString(""));
                }
                d.toolCallDeltas.push_back(std::move(tcd));
            }
        }
        return d;
    }

    /**
     * @brief 流式 SSE 帧累积器（参考 deepseek-harness AssistantStreamAttempt）
     */
    class StreamAccumulator
    {
    public:
        inline void push(const StreamDelta &d)
        {
            if (!d.error.empty() && error_.empty())
            {
                error_ = d.error;
            }
            if (!d.text.empty())
            {
                text_.append(d.text);
            }
            if (!d.reasoning.empty())
            {
                reasoning_.append(d.reasoning);
            }
            if (!d.finishReason.empty())
            {
                finishReason_ = d.finishReason;
            }
            if (d.usage.has_value())
            {
                usage_ = *d.usage;
            }
            for (const auto &tcd : d.toolCallDeltas)
            {
                auto &slot = calls_[tcd.index];
                if (!tcd.id.empty())
                {
                    slot.id = tcd.id;
                }
                if (!tcd.name.empty())
                {
                    slot.name = tcd.name;
                }
                if (!tcd.argumentsDelta.empty())
                {
                    slot.arguments.append(tcd.argumentsDelta);
                }
            }
        }

        [[nodiscard]] inline ChatCompletionOutcome finalize(int httpStatus = 200)
        {
            ChatCompletionOutcome out;
            out.httpStatus = httpStatus;
            out.text = std::move(text_);
            out.reasoning = std::move(reasoning_);
            out.finishReason = std::move(finishReason_);
            out.usage = usage_;
            out.error = std::move(error_);

            uint32_t syntheticId = 0;
            for (auto &[idx, tc] : calls_)
            {
                (void)idx;
                if (tc.name.empty())
                    continue;
                if (tc.id.empty())
                {
                    tc.id = "call_stream_" + std::to_string(++syntheticId);
                }
                if (tc.arguments.empty())
                {
                    tc.arguments = "{}";
                }
                out.toolCalls.push_back(std::move(tc));
            }

            if (out.toolCalls.empty() && !out.text.empty())
            {
                auto fb = parseFallbackToolCalls(out.text);
                if (!fb.toolCalls.empty())
                {
                    out.text = std::move(fb.cleanText);
                    out.toolCalls = std::move(fb.toolCalls);
                }
            }
            return out;
        }

        inline void reset() noexcept
        {
            text_.clear();
            reasoning_.clear();
            finishReason_.clear();
            error_.clear();
            usage_ = {};
            calls_.clear();
        }

    private:
        std::string text_{};
        std::string reasoning_{};
        std::string finishReason_{};
        std::string error_{};
        Usage usage_{};
        std::map<size_t, ToolCall> calls_{};
    };

    // ---- 服务端渲染辅助 ----

    [[nodiscard]] inline std::string renderCompletionJson(std::string_view id, std::string_view model,
                                                          std::string_view created, std::string_view content,
                                                          const Usage &usage,
                                                          std::string_view finishReason = "stop")
    {
        const uint64_t total = usage.input + usage.output;
        std::string out;
        out.reserve(content.size() + 256);
        out += "{\"id\":";
        out += mynet::json::quote(id);
        out += ",\"object\":\"chat.completion\",\"created\":";
        out += created;
        out += ",\"model\":";
        out += mynet::json::quote(model);
        out += ",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":";
        out += mynet::json::quote(content);
        out += "},\"finish_reason\":";
        out += mynet::json::quote(finishReason);
        out += "}],\"usage\":{\"prompt_tokens\":";
        out += std::to_string(usage.input);
        out += ",\"completion_tokens\":";
        out += std::to_string(usage.output);
        out += ",\"total_tokens\":";
        out += std::to_string(total);
        out += "}}";
        return out;
    }

    [[nodiscard]] inline std::string renderChunkJson(std::string_view id, std::string_view model,
                                                     std::string_view created, std::string_view deltaJson,
                                                     std::string_view finishReason,
                                                     const std::optional<Usage> &usage = std::nullopt)
    {
        std::string out;
        out.reserve(deltaJson.size() + 256);
        out += "{\"id\":";
        out += mynet::json::quote(id);
        out += ",\"object\":\"chat.completion.chunk\",\"created\":";
        out += created;
        out += ",\"model\":";
        out += mynet::json::quote(model);
        out += ",\"choices\":[{\"index\":0,\"delta\":";
        out += deltaJson;
        out += ",\"finish_reason\":";
        if (finishReason.empty())
        {
            out += "null";
        }
        else
        {
            out += mynet::json::quote(finishReason);
        }
        out += "}]";
        if (usage.has_value())
        {
            out += ",\"usage\":{\"prompt_tokens\":";
            out += std::to_string(usage->input);
            out += ",\"completion_tokens\":";
            out += std::to_string(usage->output);
            out += ",\"total_tokens\":";
            out += std::to_string(usage->input + usage->output);
            out += "}";
        }
        out += '}';
        return out;
    }

    [[nodiscard]] inline std::string renderErrorJson(std::string_view message,
                                                     std::string_view type = "invalid_request_error",
                                                     std::string_view code = "")
    {
        std::string body = "{\"error\":{\"message\":";
        body += mynet::json::quote(message);
        body += ",\"type\":";
        body += mynet::json::quote(type);
        body += ",\"param\":null,\"code\":";
        body += code.empty() ? std::string("null") : mynet::json::quote(code);
        body += "}}";
        return body;
    }

    [[nodiscard]] inline std::string encodeChunkedFrame(std::string_view data)
    {
        char hex[24]{};
        std::snprintf(hex, sizeof hex, "%zx", data.size());
        std::string out;
        out.reserve(data.size() + 32);
        out.append(hex);
        out.append("\r\n");
        out.append(data);
        out.append("\r\n");
        return out;
    }

} // namespace mynet::openai

namespace mynet::handler
{

    /**
     * @brief OpenAI 兼容入站连接响应器（线程安全，可从异步工作线程向 EventLoop 实时推送 SSE 块）
     */
    class OpenAiResponseSink
    {
    public:
        struct ControlBlock
        {
            std::mutex mu{};
            std::atomic<bool> alive{true};
            Handler *handler{nullptr};
            bool keepAlive{false};
        };

    private:
        std::shared_ptr<ControlBlock> ctrl_{};

        template <typename Fn>
        inline void dispatchToHandler(Fn &&taskFactory)
        {
            if (!isAlive())
                return;
            std::function<void(std::function<void()>)> poster;
            {
                std::lock_guard<std::mutex> lk(ctrl_->mu);
                if (!ctrl_->alive.load(std::memory_order_acquire) || ctrl_->handler == nullptr)
                    return;
                poster = ctrl_->handler->loopSchedulerPost();
            }
            auto fn = taskFactory(ctrl_);
            if (poster)
            {
                poster(std::move(fn));
            }
            else
            {
                fn();
            }
        }

    public:
        explicit OpenAiResponseSink(std::shared_ptr<ControlBlock> ctrl) noexcept
            : ctrl_(std::move(ctrl))
        {
        }

        [[nodiscard]] inline bool isAlive() const noexcept
        {
            return ctrl_ != nullptr && ctrl_->alive.load(std::memory_order_acquire);
        }

        [[nodiscard]] inline bool hasLoopScheduler() const noexcept
        {
            if (ctrl_ == nullptr)
                return false;
            std::lock_guard<std::mutex> lk(ctrl_->mu);
            return ctrl_->alive.load(std::memory_order_acquire) && ctrl_->handler != nullptr &&
                   ctrl_->handler->hasLoopScheduler();
        }

        inline void sendJson(int statusCode, std::string_view statusText, std::string jsonBody, bool closeAfter = false)
        {
            dispatchToHandler(
                [statusCode, statusText = std::string(statusText), body = std::move(jsonBody), closeAfter](
                    const std::shared_ptr<ControlBlock> &ctrl) mutable
                {
                    return [ctrl, statusCode, statusText = std::move(statusText), body = std::move(body),
                            closeAfter]()
                    {
                        if (!ctrl->alive.load(std::memory_order_acquire) || ctrl->handler == nullptr)
                            return;
                        auto *httpH = static_cast<http::v1::HandlerHttp<http::v1::HTTP_MODE::REQUEST> *>(ctrl->handler);
                        std::vector<std::pair<std::string, std::string>> hdrs = {{"Content-Type", "application/json"}};
                        [[maybe_unused]] auto _ = httpH->sendResponse(statusCode, statusText, hdrs, body);
                        if (closeAfter)
                        {
                            httpH->setCloseAfterResponse(true);
                        }
                        httpH->flushAsyncWrite();
                    };
                });
        }

        inline void sendRawFrame(std::string frame, bool closeAfter = false)
        {
            dispatchToHandler(
                [frame = std::move(frame), closeAfter](const std::shared_ptr<ControlBlock> &ctrl) mutable
                {
                    return [ctrl, frame = std::move(frame), closeAfter]()
                    {
                        if (!ctrl->alive.load(std::memory_order_acquire) || ctrl->handler == nullptr)
                            return;
                        [[maybe_unused]] auto _ = ctrl->handler->pushResponse(frame);
                        if (closeAfter)
                        {
                            ctrl->handler->setCloseAfterResponse(true);
                        }
                        ctrl->handler->flushAsyncWrite();
                    };
                });
        }

        inline void beginSseStream()
        {
            if (!isAlive())
                return;
            std::string head = "HTTP/1.1 200 OK\r\n"
                               "Content-Type: text/event-stream\r\n"
                               "Cache-Control: no-cache\r\n"
                               "Connection: ";
            head += ctrl_->keepAlive ? "keep-alive" : "close";
            head += "\r\nTransfer-Encoding: chunked\r\n\r\n";
            sendRawFrame(std::move(head), false);
        }

        inline void sendSseData(std::string_view json)
        {
            std::string payload;
            payload.reserve(json.size() + 10);
            payload.append("data: ");
            payload.append(json);
            payload.append("\n\n");
            sendRawFrame(openai::encodeChunkedFrame(payload), false);
        }

        inline void endSseStream()
        {
            if (!isAlive())
                return;
            std::string tail = openai::encodeChunkedFrame("data: [DONE]\n\n");
            tail += openai::encodeChunkedFrame("");
            sendRawFrame(std::move(tail), !ctrl_->keepAlive);
        }
    };

    /**
     * @brief OpenAI 兼容协议入站状态机处理器 (HandlerInboundOpenAi)
     *
     * 继承 HandlerHttp<REQUEST>，支持 Bearer 鉴权、/v1/models、/v1/chat/completions
     * 本地回调响应与上游透明转发。
     */
    class HandlerInboundOpenAi : public http::v1::HandlerHttp<http::v1::HTTP_MODE::REQUEST>
    {
    public:
        using AuthCallback = std::function<bool(std::string_view token)>;
        using ChatRequestCallback =
            std::function<void(const openai::ChatCompletionRequest &req, OpenAiResponseSink sink)>;
        using ModelsCallback = std::function<std::vector<std::string>()>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::vector<std::string> validApiKeys_{};
        std::vector<std::string> modelIds_{"mynet-agent"};
        AuthCallback authCallback_{nullptr};
        ChatRequestCallback chatCallback_{nullptr};
        ModelsCallback modelsCallback_{nullptr};
        std::shared_ptr<OpenAiResponseSink::ControlBlock> sinkCtrl_{};
        uint64_t detachHookTok_{0};
        openai::ChatCompletionRequest pendingChatRequest_{};
        bool hasPendingChatRequest_{false};
        bool keepAliveRequest_{false};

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

        [[nodiscard]] std::string_view protocolName() const noexcept { return "openai"; }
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
                const std::string_view hostHdr = headerValue("host");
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
            std::string raw;
            const std::string_view path = url().empty() ? std::string_view("/v1/chat/completions") : url();
            const std::string_view reqBody = body();
            raw.reserve(256 + path.size() + reqBody.size());
            raw.append(methodName() != nullptr ? methodName() : "POST");
            raw.push_back(' ');
            raw.append(path);
            raw.append(" HTTP/1.1\r\n");
            bool hasHost = false;
            bool hasContentLength = false;
            for (const auto &[k, v] : headers())
            {
                if (http::iequals(k, "transfer-encoding"))
                {
                    continue;
                }
                if (http::iequals(k, "host"))
                {
                    hasHost = true;
                }
                if (http::iequals(k, "content-length"))
                {
                    hasContentLength = true;
                    raw.append("Content-Length: ").append(std::to_string(reqBody.size())).append("\r\n");
                    continue;
                }
                raw.append(k).append(": ").append(v).append("\r\n");
            }
            if (!hasHost)
            {
                raw.append("Host: ").append(targetAddress_->host);
                if (targetAddress_->port != 0 && targetAddress_->port != 80 && targetAddress_->port != 443)
                {
                    raw.push_back(':');
                    raw.append(std::to_string(targetAddress_->port));
                }
                raw.append("\r\n");
            }
            if (!hasContentLength && !reqBody.empty())
            {
                raw.append("Content-Length: ").append(std::to_string(reqBody.size())).append("\r\n");
            }
            raw.append("\r\n");
            raw.append(reqBody);

            requestBuffer_.reset();
            if (!requestBuffer_.append(raw.data(), raw.size()))
            {
                return false;
            }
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
            http::v1::HandlerHttp<http::v1::HTTP_MODE::REQUEST>::reset();
            hasPendingChatRequest_ = false;
            keepAliveRequest_ = false;
            sinkCtrl_ = std::make_shared<OpenAiResponseSink::ControlBlock>();
            sinkCtrl_->handler = this;
        }

        void onConnect(int fd) noexcept override
        {
            http::v1::HandlerHttp<http::v1::HTTP_MODE::REQUEST>::onConnect(fd);
            if (detachHookTok_ == 0)
            {
                auto ctrl = sinkCtrl_;
                detachHookTok_ = addExternalDetachHook([ctrl]() {
                    if (ctrl != nullptr)
                        ctrl->alive.store(false, std::memory_order_release);
                });
            }
        }

        void onMessageComplete() noexcept override
        {
            if (sinkCtrl_ != nullptr)
            {
                sinkCtrl_->keepAlive = keepAlive();
            }

            if (!checkAuth())
            {
                sendJsonError(401, "Unauthorized", "invalid or missing Bearer API key", "authentication_error");
                setStage(InboundStage::ERROR);
                return;
            }

            const std::string_view rawUrl = url();
            const size_t q = rawUrl.find('?');
            const std::string_view path = (q == std::string_view::npos) ? rawUrl : rawUrl.substr(0, q);
            const char *m = methodName();
            const bool isGet = (m != nullptr && std::strcmp(m, "GET") == 0);
            const bool isPost = (m != nullptr && std::strcmp(m, "POST") == 0);

            const std::string modelsPath = basePath_ + "/models";
            const std::string chatPath = basePath_ + "/chat/completions";

            if (path == "/health" || path == "/healthz")
            {
                std::vector<std::pair<std::string, std::string>> hdrs = {{"Content-Type", "application/json"}};
                [[maybe_unused]] auto _ = sendResponse(200, "OK", hdrs, R"({"status":"ok"})");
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

            auto parsed = mynet::json::Parser(body()).parse();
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
            keepAliveRequest_ = keepAlive();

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
            std::string_view auth = headerValue("authorization");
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
                body += ",\"object\":\"model\",\"created\":0,\"owned_by\":\"mynet\"}";
            }
            body += "]}";
            std::vector<std::pair<std::string, std::string>> hdrs = {{"Content-Type", "application/json"}};
            if (!sendResponse(200, "OK", hdrs, body)) [[unlikely]]
            {
                LOG_WARN("HandlerInboundOpenAi: models response dropped");
            }
        }

        void sendJsonError(int code, std::string_view statusText, std::string_view msg,
                           std::string_view errType = "invalid_request_error")
        {
            std::vector<std::pair<std::string, std::string>> hdrs = {{"Content-Type", "application/json"}};
            if (!sendResponse(code, statusText, hdrs, openai::renderErrorJson(msg, errType))) [[unlikely]]
            {
                LOG_WARN("HandlerInboundOpenAi: error response dropped");
            }
            setCloseAfterResponse(true);
        }
    };

    /**
     * @brief OpenAI 兼容协议出站客户端状态机处理器 (HandlerOutboundOpenAi)
     *
     * 继承 HandlerHttp<RESPONSE>，复用 llhttp 解析响应行、首部、chunked 分块，
     * 并实时喂入 SseDecoder 与 StreamAccumulator 产出流式 Delta 或完整响应。
     */
    class HandlerOutboundOpenAi final : public http::v1::HandlerHttp<http::v1::HTTP_MODE::RESPONSE>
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
            : HandlerHttp<http::v1::HTTP_MODE::RESPONSE>()
        {
            setTarget(target);
            enableStreamingBody(true);
        }

        HandlerOutboundOpenAi(std::string host, uint16_t port, std::string basePath, std::string apiKey,
                              openai::ChatCompletionRequest req, const Address &target,
                              std::shared_ptr<SharedState> state = nullptr, DeltaCallback onDelta = nullptr,
                              CompleteCallback onComplete = nullptr)
            : HandlerHttp<http::v1::HTTP_MODE::RESPONSE>(),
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
            setTarget(target);
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
            enableStreamingBody(true);
        }

        [[nodiscard]] const std::shared_ptr<SharedState> &sharedState() const noexcept { return state_; }

        void reset() noexcept override
        {
            http::v1::HandlerHttp<http::v1::HTTP_MODE::RESPONSE>::reset();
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
            http::v1::HandlerHttp<http::v1::HTTP_MODE::RESPONSE>::handle();
        }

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
            req.append("\r\nUser-Agent: mynet-openai/1.0\r\nContent-Type: application/json\r\nAccept: ");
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
