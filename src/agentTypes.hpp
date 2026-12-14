#pragma once

/**
 * @file agentTypes.hpp
 * @brief Mynet 核内 Agent 基础数据结构与 JSON 辅助（复用 configHolder.hpp 与 openai/openai.hpp）。
 */

#include "config/json.hpp"
#include "configHolder.hpp"
#include "openai/protocol.hpp"
#include "openai/inbound.hpp"
#include "openai/outbound.hpp"

#include <cctype>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::agent
{

    namespace jsonutil
    {
        using mynet::json::appendMember;
        using mynet::json::dump;
        using mynet::json::escape;
        using mynet::json::quote;

        /**
         * @brief 将 JSON 文本规范化为按键字典序排列的紧凑 JSON（供 RepeatToolGuard 等判重使用）
         */
        [[nodiscard]] inline std::string canonicalize(std::string_view rawJson)
        {
            if (rawJson.empty())
            {
                return "{}";
            }
            auto parsed = mynet::json::Parser(rawJson).parse();
            if (!parsed)
            {
                return std::string(rawJson);
            }
            return mynet::json::dump(*parsed);
        }
    } // namespace jsonutil

    using Role = openai::Role;
    using ToolCall = openai::ToolCall;
    using Usage = openai::Usage;

    struct ChatOutcome
    {
        int httpStatus{0};
        std::string text{};
        std::string reasoning{};
        std::vector<ToolCall> tool_calls{};
        std::string finishReason{};
        Usage usage{};
        std::string error{};

        ChatOutcome() = default;
        ChatOutcome(openai::ChatCompletionOutcome o)
            : httpStatus(o.httpStatus),
              text(std::move(o.text)),
              reasoning(std::move(o.reasoning)),
              tool_calls(std::move(o.toolCalls)),
              finishReason(std::move(o.finishReason)),
              usage(o.usage),
              error(std::move(o.error))
        {
        }

        [[nodiscard]] inline openai::ChatCompletionOutcome toOpenAiOutcome() const
        {
            openai::ChatCompletionOutcome o;
            o.httpStatus = httpStatus;
            o.text = text;
            o.reasoning = reasoning;
            o.toolCalls = tool_calls;
            o.finishReason = finishReason;
            o.usage = usage;
            o.error = error;
            return o;
        }

        [[nodiscard]] inline bool ok() const noexcept { return error.empty(); }
        [[nodiscard]] inline bool isAuthError() const noexcept { return httpStatus == 401 || httpStatus == 403; }
        [[nodiscard]] inline bool isRateLimit() const noexcept { return httpStatus == 429; }
        [[nodiscard]] inline bool isRetryable() const noexcept { return toOpenAiOutcome().isRetryable(); }
        [[nodiscard]] inline bool isContextOverflow() const noexcept { return toOpenAiOutcome().isContextOverflow(); }
    };

    /// @brief 推理努力等级（对齐 termagent Effort）
    enum class Effort : uint8_t
    {
        Auto = 0,
        Low,
        Medium,
        High,
        XHigh,
    };

    [[nodiscard]] constexpr std::string_view effortApiValue(Effort e) noexcept
    {
        switch (e)
        {
        case Effort::Low:
            return "low";
        case Effort::Medium:
            return "medium";
        case Effort::High:
            return "high";
        case Effort::XHigh:
            return "xhigh";
        case Effort::Auto:
        default:
            return "auto";
        }
    }

    [[nodiscard]] inline Effort parseEffort(std::string_view s) noexcept
    {
        if (s == "low")
            return Effort::Low;
        if (s == "medium")
            return Effort::Medium;
        if (s == "high")
            return Effort::High;
        if (s == "xhigh" || s == "max")
            return Effort::XHigh;
        return Effort::Auto;
    }

    /// @brief 根据输入复杂度与轮次自动推断推理等级（对齐 termagent effort.rs）
    [[nodiscard]] inline Effort classifyEffort(std::string_view prompt, size_t turn) noexcept
    {
        if (turn > 2 || prompt.size() > 600)
        {
            return Effort::High;
        }
        if (prompt.size() > 160)
        {
            return Effort::Medium;
        }
        auto hasWord = [prompt](std::string_view kw)
        {
            if (prompt.size() < kw.size())
                return false;
            for (size_t i = 0; i + kw.size() <= prompt.size(); ++i)
            {
                bool eq = true;
                for (size_t j = 0; j < kw.size(); ++j)
                {
                    if (std::tolower(static_cast<unsigned char>(prompt[i + j])) != kw[j])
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
        if (hasWord("refactor") || hasWord("architect") || hasWord("debug") ||
            prompt.find("重构") != std::string_view::npos || prompt.find("架构") != std::string_view::npos ||
            prompt.find("排查") != std::string_view::npos)
        {
            return Effort::High;
        }
        return Effort::Medium;
    }

    /// @brief 工具风险分级
    enum class Risk : uint8_t
    {
        Low,    ///< 只读或低风险操作，直接执行
        Medium, ///< 写文件 / 普通 shell / 网络抓取
        High,   ///< 提权或破坏性操作，需显式审批或拒绝
    };

    /// @brief 审批决策（对齐 termagent / Codewhale authority）
    enum class ApprovalDecision : uint8_t
    {
        AllowOnce,
        AllowSession,
        Deny,
    };

    /// @brief 消息来源标记（用于区分固定前缀、对话历史与尾注提醒）
    enum class MessageSource : uint8_t
    {
        System,
        User,
        Assistant,
        Tool,
        CompactCheckpoint,
        GuardReminder,
        RuntimeContext,
    };

    struct Message
    {
        Role role{Role::User};
        std::string content{};
        std::vector<ToolCall> tool_calls{};
        std::string tool_call_id{};
        std::string name{};
        std::string reasoning{};
        MessageSource source{MessageSource::User};

        [[nodiscard]] static Message system(std::string content)
        {
            Message m;
            m.role = Role::System;
            m.content = std::move(content);
            m.source = MessageSource::System;
            return m;
        }
        [[nodiscard]] static Message developer(std::string content,
                                               MessageSource src = MessageSource::RuntimeContext)
        {
            Message m;
            m.role = Role::Developer;
            m.content = std::move(content);
            m.source = src;
            return m;
        }
        [[nodiscard]] static Message user(std::string content, MessageSource src = MessageSource::User)
        {
            Message m;
            m.role = Role::User;
            m.content = std::move(content);
            m.source = src;
            return m;
        }
        [[nodiscard]] static Message assistant(std::string content, std::vector<ToolCall> calls = {},
                                               std::string reasoning = {})
        {
            Message m;
            m.role = Role::Assistant;
            m.content = std::move(content);
            m.tool_calls = std::move(calls);
            m.reasoning = std::move(reasoning);
            m.source = MessageSource::Assistant;
            return m;
        }
        [[nodiscard]] static Message toolResult(std::string callId, std::string toolName, std::string content)
        {
            Message m;
            m.role = Role::Tool;
            m.tool_call_id = std::move(callId);
            m.name = std::move(toolName);
            m.content = std::move(content);
            m.source = MessageSource::Tool;
            return m;
        }

        [[nodiscard]] inline openai::ChatMessage toOpenAiMessage() const
        {
            openai::ChatMessage m;
            m.role = role;
            m.content = content;
            m.reasoning = reasoning;
            m.toolCalls = tool_calls;
            m.toolCallId = tool_call_id;
            m.name = name;
            return m;
        }

        [[nodiscard]] static inline Message fromOpenAiMessage(const openai::ChatMessage &m)
        {
            Message out;
            out.role = m.role;
            out.content = m.content;
            out.reasoning = m.reasoning;
            out.tool_calls = m.toolCalls;
            out.tool_call_id = m.toolCallId;
            out.name = m.name;
            switch (m.role)
            {
            case Role::System:
                out.source = MessageSource::System;
                break;
            case Role::Developer:
                out.source = MessageSource::RuntimeContext;
                break;
            case Role::Assistant:
                out.source = MessageSource::Assistant;
                break;
            case Role::Tool:
                out.source = MessageSource::Tool;
                break;
            case Role::User:
            default:
                out.source = MessageSource::User;
                break;
            }
            return out;
        }
    };

    enum class EventKind : uint8_t
    {
        Text,
        Reasoning,
        Effort,
        ToolStart,
        ToolResult,
        Usage,
        Approval,
        Compaction,
        GuardReminder,
        PrefixDrift,
        Error,
        Done,
    };

    struct ApprovalRequest
    {
        std::string id{};
        std::string tool{};
        std::string summary{};
        std::string args{};
        Risk risk{Risk::Low};
    };

    using ApproveFn = std::function<ApprovalDecision(const ApprovalRequest &)>;

    struct AgentEvent
    {
        EventKind kind{EventKind::Text};
        std::string id{};
        std::string name{};
        std::string output{};
        std::string args{};
        bool ok{true};
        uint64_t duration_ms{0};
        Risk risk{Risk::Low};
        Effort effort{Effort::Auto};
        Usage usage{};
    };

    using AgentConfig = mynet::AgentConfig;

} // namespace mynet::agent
