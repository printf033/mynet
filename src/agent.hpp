#pragma once

/**
 * @file agent.hpp
 * @brief Mynet 核内 AI Agent 主循环（与 Router 同级的一等内核基础组件）。
 *
 * 核心特性：
 *  1. KV 前缀缓存保护 (PrefixStabilityManager)：固定 System Prompt 与 Tools Schema SHA-256 指纹，
 *     动态状态（Todo 清单等）仅以临时尾部消息附加，避免破坏上游 Prompt 缓存前缀；
 *  2. 上下文管理 (Compactor)：超过预算或遇到上下文溢出错误时，执行 tool_call/tool_result
 *     配对平衡的裁剪剪枝与检查点折叠，绝不撕裂工具调用对；
 *  3. 分层推理等级 (Effort)：支持 Auto / Low / Medium / High / XHigh 自适应分级；
 *  4. 批调度器与审批 (executeToolBatch)：只读工具批并发、写/命令工具独占屏障、Risk + ApproveFn 门禁；
 *  5. 保护与恢复：RepeatToolGuard 连续重复调用警示、max_tokens 续写恢复、空输出重试、
 *     steer（步间插话）与 followup（轮后追问）队列，全程支持 std::stop_token 取消。
 */

#include "agentModel.hpp"
#include "agentSession.hpp"
#include "agent/tools.hpp"
#include "agent/common.hpp"
#include <algorithm>
#include <functional>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::agent
{

    /// @brief 按最大字节数切分 UTF-8 字符串，保证不在多字节字符中间断开
    [[nodiscard]] inline std::vector<std::string> splitUtf8(std::string_view text, size_t maxBytes)
    {
        std::vector<std::string> chunks;
        if (text.empty())
        {
            return chunks;
        }
        if (maxBytes == 0)
        {
            maxBytes = 1;
        }

        size_t pos = 0;
        while (pos < text.size())
        {
            const size_t remaining = text.size() - pos;
            if (remaining <= maxBytes)
            {
                chunks.emplace_back(text.substr(pos));
                break;
            }
            size_t end = pos + maxBytes;
            while (end > pos && (static_cast<unsigned char>(text[end]) & 0xC0u) == 0x80u)
            {
                --end;
            }
            if (end == pos)
            {
                // 兜底：maxBytes 小于当前单字符字节数时至少前进 1 个完整字符
                end = pos + 1;
                while (end < text.size() && (static_cast<unsigned char>(text[end]) & 0xC0u) == 0x80u)
                {
                    ++end;
                }
            }
            chunks.emplace_back(text.substr(pos, end - pos));
            pos = end;
        }
        return chunks;
    }

    class Agent
    {
    public:
        using EventFn = std::function<void(const AgentEvent &)>;

        Agent(std::string root, Model &model, std::vector<std::unique_ptr<Tool>> tools, AgentConfig cfg,
              ApproveFn approveFn = nullptr)
            : root_(std::move(root)),
              model_(model),
              tools_(std::move(tools)),
              cfg_(std::move(cfg)),
              approveFn_(std::move(approveFn)),
              session_(root_, std::string(model_.name()))
        {
            ctx_.root = root_;
            ctx_.toolSpilloverLimit = cfg_.toolSpilloverLimit;
        }

        [[nodiscard]] inline const std::string &finalText() const noexcept { return finalText_; }
        [[nodiscard]] inline Session &session() noexcept { return session_; }
        [[nodiscard]] inline const Session &session() const noexcept { return session_; }
        [[nodiscard]] inline const AgentConfig &config() const noexcept { return cfg_; }
        [[nodiscard]] inline const ToolCtx &toolCtx() const noexcept { return ctx_; }

        inline void setApproveFn(ApproveFn fn) { approveFn_ = std::move(fn); }
        inline void setLoopHooks(handler::HandlerOutboundHttp::ClientLoopHooks hooks)
        {
            ctx_.loopHooks = std::move(hooks);
        }
        inline void setToolOutbound(std::string outbound) { ctx_.toolOutbound = std::move(outbound); }
        inline void steer(Message msg) { session_.steer(std::move(msg)); }
        inline void followup(Message msg) { session_.followup(std::move(msg)); }

        /**
         * @brief 对给定初始对话历史运行完整 Agent 循环（向后兼容无状态调用形式，同时记录入 Session）
         */
        inline bool run(std::vector<Message> history, const EventFn &emit, std::stop_token stopToken = {})
        {
            session_.messages = std::move(history);
            repeatGuard_.onUserMessage();
            return runLoop(emit, stopToken);
        }

        /**
         * @brief 在既有 Session 上追加新一轮用户输入并继续对话循环（保留工具权限缓存与前缀指纹）
         */
        inline bool runTurn(std::string userInput, const EventFn &emit, std::stop_token stopToken = {})
        {
            session_.messages.push_back(Message::user(std::move(userInput)));
            repeatGuard_.onUserMessage();
            return runLoop(emit, stopToken);
        }

        [[nodiscard]] static inline std::string defaultSystemPrompt(std::string_view root)
        {
            std::string s = "You are Mynet Agent, a concise and rigorous software engineering assistant "
                            "working with files from the configured working directory: ";
            s.append(root);
            s += ". Inspect files before editing, use read-only tools in parallel when gathering "
                 "context, avoid repeating identical failing tool calls, and keep final answers grounded "
                 "in observed tool outputs.";
            return s;
        }

    private:
        [[nodiscard]] inline std::string_view lastUserPrompt() const noexcept
        {
            for (auto it = session_.messages.rbegin(); it != session_.messages.rend(); ++it)
            {
                if (it->role == Role::User && it->source == MessageSource::User)
                {
                    return it->content;
                }
            }
            return {};
        }

        [[nodiscard]] inline std::vector<Message> buildRequestMessages() const
        {
            if (ctx_.todos.empty())
            {
                return session_.messages;
            }
            // 将动态运行期状态附加在末尾而非系统前缀中，确保上游 KV Cache 前缀稳定命中
            std::vector<Message> msgs = session_.messages;
            std::string note = "[Runtime Context] Active todo list:\n";
            for (const auto &t : ctx_.todos)
            {
                const char *st = (t.status == TodoStatus::Completed)
                                     ? "completed"
                                     : ((t.status == TodoStatus::InProgress) ? "in_progress" : "pending");
                note += "- (" + std::string(st) + ") " + t.id + ": " + t.content + "\n";
            }
            msgs.push_back(Message::developer(std::move(note), MessageSource::RuntimeContext));
            return msgs;
        }

        inline void emitError(const EventFn &emit, std::string msg)
        {
            finalText_ = msg;
            if (emit)
            {
                AgentEvent ev;
                ev.kind = EventKind::Error;
                ev.ok = false;
                ev.output = std::move(msg);
                emit(ev);
            }
        }

        [[nodiscard]] inline bool runLoop(const EventFn &emit, std::stop_token stopToken)
        {
            finalText_.clear();
            ctx_.root = root_;
            ctx_.toolSpilloverLimit = cfg_.toolSpilloverLimit;
            ctx_.stopToken = stopToken;

            const std::string sysText = !cfg_.systemPrompt.empty() ? cfg_.systemPrompt : defaultSystemPrompt(root_);

            if (session_.messages.empty() || session_.messages.front().role != Role::System)
            {
                session_.messages.insert(session_.messages.begin(), Message::system(sysText));
            }
            const std::string pinnedSystem = session_.messages.front().content;
            const std::string schemaJson = toolsSchema(tools_);

            if (cfg_.enablePrefixStability)
            {
                const auto pCheck = session_.prefixStability.check(pinnedSystem, schemaJson);
                if (pCheck.status == PrefixStatus::Drift)
                {
                    if (emit)
                    {
                        AgentEvent pev;
                        pev.kind = EventKind::PrefixDrift;
                        pev.output = pCheck.reason;
                        pev.ok = false;
                        emit(pev);
                    }
                    session_.prefixStability.repin(pinnedSystem, schemaJson, "auto-repin");
                }
            }

            size_t continuations = 0;
            size_t emptyRetries = 0;
            std::string carriedText;

            // 无轮次上限：循环持续运行直到任务完成（模型给出最终答复）或被取消/出错
            for (size_t turn = 0;; ++turn)
            {
                if (stopToken.stop_requested())
                {
                    emitError(emit, "cancelled");
                    return false;
                }

                // 1. 工具配对平衡压缩检查（结合上次服务端真实 usage 与 UTF-8 估算）
                if (cfg_.enableCompaction)
                {
                    size_t observedTokens = 0;
                    if (session_.lastReportedContextTokens > 0)
                    {
                        const size_t curEst = Compactor::estimateTokens(session_.messages, "", schemaJson);
                        observedTokens = (curEst >= session_.lastEstimateAtUsage)
                                             ? (session_.lastReportedContextTokens +
                                                (curEst - session_.lastEstimateAtUsage))
                                             : curEst;
                    }
                    auto comp = Compactor::compactIfNeeded(session_.messages, cfg_.maxContextTokens,
                                                           cfg_.compactThresholdRatio, cfg_.keepRecentMessages, "",
                                                           schemaJson, nullptr, false, observedTokens);
                    if (comp.compacted)
                    {
                        session_.resetContextEstimate();
                        if (emit)
                        {
                            AgentEvent cev;
                            cev.kind = EventKind::Compaction;
                            cev.output = "compacted messages " + std::to_string(comp.messagesBefore) + " -> " +
                                         std::to_string(comp.messagesAfter) +
                                         " (pruned_tools=" + std::to_string(comp.prunedToolResults) +
                                         ", truncated=" + std::to_string(comp.truncatedMessages) +
                                         ", freed_bytes=" + std::to_string(comp.prunedBytes) +
                                         ", est_tokens=" + std::to_string(comp.estimatedTokensBefore) + "->" +
                                         std::to_string(comp.estimatedTokensAfter) + ")";
                            emit(cev);
                        }
                    }
                }

                // 2. 排空本步前插入的 steer 指令（deepseek-harness inbox）
                if (auto steers = session_.drainSteers(); !steers.empty())
                {
                    for (auto &sm : steers)
                    {
                        session_.messages.push_back(std::move(sm));
                    }
                }

                // 3. 计算推理等级
                const Effort cfgEffort = parseEffort(cfg_.effort);
                const Effort turnEffort =
                    (cfgEffort != Effort::Auto) ? cfgEffort : classifyEffort(lastUserPrompt(), turn);
                if (emit)
                {
                    AgentEvent eev;
                    eev.kind = EventKind::Effort;
                    eev.effort = turnEffort;
                    emit(eev);
                }

                // 4. 调用模型（支持流式 Delta 与上下文溢出自动压缩一次恢复）
                ChatOptions chatOpts;
                chatOpts.effort = turnEffort;
                chatOpts.maxTokens = cfg_.maxTokens;
                chatOpts.stream = cfg_.enableStreaming;
                chatOpts.includeUsage = true;

                bool overflowRecovered = false;
                ChatOutcome outcome;
                size_t lastReqEstimate = 0;
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    const auto reqMsgs = buildRequestMessages();
                    lastReqEstimate = Compactor::estimateTokens(reqMsgs, "", schemaJson);
                    auto deltaCb = [&](const openai::StreamDelta &d)
                    {
                        if (!emit)
                        {
                            return;
                        }
                        if (!d.reasoning.empty())
                        {
                            AgentEvent rev;
                            rev.kind = EventKind::Reasoning;
                            rev.output = d.reasoning;
                            emit(rev);
                        }
                        if (!d.text.empty())
                        {
                            AgentEvent tev;
                            tev.kind = EventKind::Text;
                            tev.output = d.text;
                            emit(tev);
                        }
                    };

                    outcome =
                        model_.chatStream(reqMsgs, schemaJson, chatOpts, emit ? deltaCb : Model::DeltaFn{}, stopToken);

                    if (!outcome.ok() && cfg_.enableCompaction && !overflowRecovered && outcome.isContextOverflow())
                    {
                        overflowRecovered = true;
                        const size_t tightKeep = std::max<size_t>(2, cfg_.keepRecentMessages / 2);
                        auto comp = Compactor::compactIfNeeded(session_.messages, cfg_.maxContextTokens, 0.5, tightKeep,
                                                               "", schemaJson, nullptr, true, 0);
                        if (comp.compacted)
                        {
                            session_.resetContextEstimate();
                            if (emit)
                            {
                                AgentEvent cev;
                                cev.kind = EventKind::Compaction;
                                cev.output = "emergency overflow compaction: " + std::to_string(comp.messagesBefore) +
                                             " -> " + std::to_string(comp.messagesAfter) +
                                             " (pruned_tools=" + std::to_string(comp.prunedToolResults) +
                                             ", truncated=" + std::to_string(comp.truncatedMessages) +
                                             ", freed_bytes=" + std::to_string(comp.prunedBytes) +
                                             ", est_tokens=" + std::to_string(comp.estimatedTokensBefore) + "->" +
                                             std::to_string(comp.estimatedTokensAfter) + ")";
                                emit(cev);
                            }
                            continue;
                        }
                    }
                    break;
                }

                if (stopToken.stop_requested())
                {
                    emitError(emit, "cancelled");
                    return false;
                }

                if (!outcome.ok())
                {
                    emitError(emit, outcome.error);
                    return false;
                }

                session_.totals.add(outcome.usage);
                if (outcome.usage.input > 0)
                {
                    size_t replyEst = Compactor::estimateTextTokens(outcome.text) +
                                      Compactor::estimateTextTokens(outcome.reasoning);
                    for (const auto &tc : outcome.tool_calls)
                    {
                        replyEst += Compactor::estimateTextTokens(tc.name) +
                                    Compactor::estimateTextTokens(tc.arguments) + 4;
                    }
                    session_.lastReportedContextTokens =
                        static_cast<size_t>(outcome.usage.input + outcome.usage.output);
                    session_.lastEstimateAtUsage = lastReqEstimate + replyEst;
                }
                if (emit && (outcome.usage.input > 0 || outcome.usage.output > 0 || outcome.usage.cachedInput > 0 ||
                             outcome.usage.reasoning > 0))
                {
                    AgentEvent uev;
                    uev.kind = EventKind::Usage;
                    uev.usage = outcome.usage;
                    emit(uev);
                }

                // 5. 工具调用路径
                if (!outcome.tool_calls.empty())
                {
                    carriedText.clear();
                    continuations = 0;
                    emptyRetries = 0;

                    session_.messages.push_back(
                        Message::assistant(outcome.text, outcome.tool_calls, outcome.reasoning));

                    auto batch =
                        executeToolBatch(tools_, ctx_, outcome.tool_calls, session_, cfg_, approveFn_, emit, stopToken);
                    for (auto &tm : batch.toolMessages)
                    {
                        session_.messages.push_back(std::move(tm));
                    }

                    if (stopToken.stop_requested() || batch.cancelled)
                    {
                        emitError(emit, "cancelled");
                        return false;
                    }

                    if (cfg_.enableRepeatGuard)
                    {
                        for (const auto &tc : outcome.tool_calls)
                        {
                            if (auto rem = repeatGuard_.observe(tc.name, tc.arguments))
                            {
                                if (emit)
                                {
                                    AgentEvent gev;
                                    gev.kind = EventKind::GuardReminder;
                                    gev.name = tc.name;
                                    gev.output = *rem;
                                    emit(gev);
                                }
                                session_.messages.push_back(
                                    Message::user("[Guard Reminder] " + *rem, MessageSource::GuardReminder));
                                break;
                            }
                        }
                    }
                    continue;
                }

                // 6. 无工具调用时：检查 max_tokens 续写与空响应恢复（Codewhale）
                if ((outcome.finishReason == "length" || outcome.finishReason == "max_tokens") &&
                    !outcome.text.empty() && continuations < cfg_.maxContinuations)
                {
                    carriedText += outcome.text;
                    session_.messages.push_back(Message::assistant(outcome.text, {}, outcome.reasoning));
                    session_.messages.push_back(
                        Message::user("Continue directly from where you stopped without repeating prior text.",
                                      MessageSource::RuntimeContext));
                    ++continuations;
                    continue;
                }

                if (outcome.text.empty() && carriedText.empty() && emptyRetries < cfg_.maxEmptyRetries)
                {
                    ++emptyRetries;
                    session_.messages.push_back(
                        Message::user("Your last response was empty. Please provide a clear answer or invoke a tool.",
                                      MessageSource::RuntimeContext));
                    continue;
                }

                carriedText += outcome.text;
                session_.messages.push_back(Message::assistant(outcome.text, {}, outcome.reasoning));

                // 7. 检查是否有排队 followup 追问（deepseek-harness inbox）
                if (auto nextTurn = session_.popFollowup())
                {
                    session_.messages.push_back(std::move(*nextTurn));
                    repeatGuard_.onUserMessage();
                    carriedText.clear();
                    continuations = 0;
                    emptyRetries = 0;
                    continue;
                }

                finalText_ = std::move(carriedText);
                if (emit)
                {
                    AgentEvent done;
                    done.kind = EventKind::Done;
                    done.output = finalText_;
                    done.usage = session_.totals;
                    emit(done);
                }
                return true;
            }
        }

        std::string root_{"."};
        Model &model_;
        std::vector<std::unique_ptr<Tool>> tools_{};
        AgentConfig cfg_{};
        ApproveFn approveFn_{nullptr};
        ToolCtx ctx_{};
        Session session_{};
        RepeatToolGuard repeatGuard_{};
        std::string finalText_{};
    };

} // namespace mynet::agent

namespace mynet
{
    using agent::Agent;
}
