#pragma once

/**
 * @file agentSession.hpp
 * @brief Agent 会话状态、KV 前缀缓存稳定性管理器、工具配对平衡压缩与重复工具调用守护。
 *
 * 深度融合三项目核心机制并复用 mynet 基础组件：
 *  - PrefixStabilityManager (Codewhale prefix_cache.rs)：复用 mynet::digest::sha256 对
 *    「System Prompt + Tool Schema」固定前缀做 SHA-256 指纹钉住与漂移检测；
 *  - RepeatToolGuard (deepseek-harness repeat-tool-reminder)：规范化 JSON 参数键序，
 *    连续重复调用达阈值时注入分级提醒；
 *  - Compactor (deepseek-harness compaction + Codewhale compaction.rs)：保障 assistant
 *    tool_calls 与 tool_result 配对不撕裂的平衡裁剪、陈旧工具输出剪枝与摘要检查点；
 *  - Session (termagent session.rs + deepseek-harness inbox.ts)：追加式日志、JSONL 持久化、
 *    steer (next-step) / followup (next-turn) 队列与会话级权限缓存。
 */

#include "agent/common.hpp"
#include "digest.hpp"
#include "encoding.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace mynet::agent
{

    // =========================================================================
    // 1. KV 前缀缓存稳定性管理器 (Codewhale PrefixStabilityManager)
    // =========================================================================

    struct PrefixFingerprint
    {
        std::string systemSha256{};
        std::string toolsSha256{};
        std::string combinedSha256{};

        [[nodiscard]] static inline std::string sha256Hex(std::string_view data)
        {
            std::span<const uint8_t> sp(reinterpret_cast<const uint8_t *>(data.data()), data.size());
            if (auto h = mynet::digest::sha256(sp); h.has_value())
            {
                return mynet::encoding::toHex(std::span<const uint8_t>(h->data(), h->size()));
            }
            return {};
        }

        [[nodiscard]] static inline PrefixFingerprint compute(std::string_view systemText,
                                                              std::string_view toolsSchema)
        {
            PrefixFingerprint fp;
            fp.systemSha256 = sha256Hex(systemText);
            fp.toolsSha256 = sha256Hex(toolsSchema);
            fp.combinedSha256 = sha256Hex(fp.systemSha256 + ":" + fp.toolsSha256);
            return fp;
        }
    };

    enum class PrefixStatus : uint8_t
    {
        Pinned,
        Stable,
        Repinned,
        Drift,
    };

    struct PrefixCheckResult
    {
        PrefixStatus status{PrefixStatus::Stable};
        bool systemChanged{false};
        bool toolsChanged{false};
        std::string reason{};
    };

    class PrefixStabilityManager
    {
    public:
        inline void pin(std::string_view systemText, std::string_view toolsSchema,
                        std::string reason = "initial")
        {
            pinned_ = PrefixFingerprint::compute(systemText, toolsSchema);
            pinReason_ = std::move(reason);
        }

        [[nodiscard]] inline PrefixCheckResult check(std::string_view systemText, std::string_view toolsSchema)
        {
            ++checkCount_;
            const PrefixFingerprint cur = PrefixFingerprint::compute(systemText, toolsSchema);
            if (!pinned_.has_value())
            {
                pinned_ = cur;
                pinReason_ = "initial";
                return PrefixCheckResult{PrefixStatus::Pinned, false, false, "initial"};
            }
            if (cur.combinedSha256 == pinned_->combinedSha256)
            {
                return PrefixCheckResult{PrefixStatus::Stable, false, false, ""};
            }
            ++driftCount_;
            const bool sysChanged = (cur.systemSha256 != pinned_->systemSha256);
            const bool toolsChanged = (cur.toolsSha256 != pinned_->toolsSha256);
            std::string desc = "undeclared prefix drift:";
            if (sysChanged)
                desc += " system";
            if (toolsChanged)
                desc += " tools";
            return PrefixCheckResult{PrefixStatus::Drift, sysChanged, toolsChanged, std::move(desc)};
        }

        inline PrefixCheckResult repin(std::string_view systemText, std::string_view toolsSchema,
                                       std::string reason)
        {
            const PrefixFingerprint cur = PrefixFingerprint::compute(systemText, toolsSchema);
            const bool sysChanged = pinned_.has_value() && cur.systemSha256 != pinned_->systemSha256;
            const bool toolsChanged = pinned_.has_value() && cur.toolsSha256 != pinned_->toolsSha256;
            pinned_ = cur;
            pinReason_ = std::move(reason);
            return PrefixCheckResult{PrefixStatus::Repinned, sysChanged, toolsChanged, pinReason_};
        }

        [[nodiscard]] inline uint64_t checkCount() const noexcept { return checkCount_; }
        [[nodiscard]] inline uint64_t driftCount() const noexcept { return driftCount_; }
        [[nodiscard]] inline const std::optional<PrefixFingerprint> &pinned() const noexcept { return pinned_; }

    private:
        std::optional<PrefixFingerprint> pinned_{std::nullopt};
        std::string pinReason_{};
        uint64_t checkCount_{0};
        uint64_t driftCount_{0};
    };

    // =========================================================================
    // 2. 重复工具调用守护 (deepseek-harness repeat-tool-reminder)
    // =========================================================================

    class RepeatToolGuard
    {
    public:
        explicit RepeatToolGuard(std::vector<size_t> thresholds = {3, 5, 8}, size_t previewChars = 500)
            : thresholds_(std::move(thresholds)), previewChars_(previewChars == 0 ? 500 : previewChars)
        {
            std::sort(thresholds_.begin(), thresholds_.end());
        }

        inline void onUserMessage() noexcept
        {
            lastKey_.clear();
            consecutiveCount_ = 0;
        }

        /**
         * @brief 记录一次工具调用；达到配置阈值时返回应注入下一轮的提醒文本
         */
        [[nodiscard]] inline std::optional<std::string> observe(std::string_view toolName,
                                                                std::string_view rawArgs)
        {
            const std::string canonical = jsonutil::canonicalize(rawArgs);
            std::string key;
            key.reserve(toolName.size() + canonical.size() + 2);
            key.append(toolName);
            key.push_back('|');
            key.append(canonical);

            if (key == lastKey_)
            {
                ++consecutiveCount_;
            }
            else
            {
                lastKey_ = std::move(key);
                consecutiveCount_ = 1;
            }

            if (thresholds_.empty() ||
                std::find(thresholds_.begin(), thresholds_.end(), consecutiveCount_) == thresholds_.end())
            {
                return std::nullopt;
            }

            if (consecutiveCount_ == thresholds_.front())
            {
                return std::string(
                    "You are repeating the exact same tool call with identical arguments. "
                    "Carefully analyze the previous result before calling again: if the task is "
                    "not complete, try a different approach or different arguments instead of repeating.");
            }

            std::string preview = canonical;
            if (preview.size() > previewChars_)
            {
                preview = canonical.substr(0, previewChars_) + "... (+" +
                          std::to_string(canonical.size() - previewChars_) + " chars)";
            }
            return "Repeated tool call detected:\n- tool: " + std::string(toolName) +
                   "\n- consecutive_calls: " + std::to_string(consecutiveCount_) +
                   "\n- arguments: " + preview +
                   "\nThe repeated calls are not making progress. Do not call this tool with these exact arguments "
                   "again. Choose a different action or finish if enough evidence has been gathered.";
        }

        [[nodiscard]] inline size_t consecutiveCount() const noexcept { return consecutiveCount_; }

    private:
        std::vector<size_t> thresholds_;
        size_t previewChars_;
        std::string lastKey_{};
        size_t consecutiveCount_{0};
    };

    // =========================================================================
    // 3. 工具配对平衡检查、剪枝与上下文压缩 (deepseek-harness + Codewhale)
    // =========================================================================

    struct CompactionOutcome
    {
        bool compacted{false};
        size_t messagesBefore{0};
        size_t messagesAfter{0};
        size_t prunedToolResults{0};
        size_t truncatedMessages{0};
        size_t prunedBytes{0};
        size_t estimatedTokensBefore{0};
        size_t estimatedTokensAfter{0};
        std::string summary{};
    };

    class Compactor
    {
    public:
        using SummarizerFn = std::function<std::string(const std::vector<Message> &span)>;

        /**
         * @brief 在不截断 UTF-8 多字节字符边界的前提下截断字符串
         */
        [[nodiscard]] static inline std::string truncateUtf8(std::string_view s, size_t maxBytes)
        {
            if (s.size() <= maxBytes)
            {
                return std::string(s);
            }
            size_t end = maxBytes;
            while (end > 0 && (static_cast<unsigned char>(s[end]) & 0xC0) == 0x80)
            {
                --end;
            }
            return std::string(s.substr(0, end));
        }

        /**
         * @brief 估算单段文本的近似 Token 数（兼顾 ASCII ~4 bytes/token 与 UTF-8 多字节字符 ~2 bytes/token）
         */
        [[nodiscard]] static inline size_t estimateTextTokens(std::string_view text) noexcept
        {
            if (text.empty())
            {
                return 0;
            }
            size_t asciiBytes = 0;
            size_t nonAsciiBytes = 0;
            for (unsigned char c : text)
            {
                if (c < 0x80)
                {
                    ++asciiBytes;
                }
                else
                {
                    ++nonAsciiBytes;
                }
            }
            return (asciiBytes / 4) + ((nonAsciiBytes + 1) / 2);
        }

        /**
         * @brief 估算消息序列 + 前缀的近似 Token 数（避免重复计算已在 messages[0] 中的 systemPrompt）
         */
        [[nodiscard]] static inline size_t estimateTokens(const std::vector<Message> &messages,
                                                          std::string_view systemPrompt = "",
                                                          std::string_view toolsSchema = "") noexcept
        {
            size_t tokens = estimateTextTokens(toolsSchema);
            const bool systemAlreadyInMessages =
                !systemPrompt.empty() && !messages.empty() && messages[0].role == Role::System &&
                messages[0].content == systemPrompt;
            if (!systemAlreadyInMessages)
            {
                tokens += estimateTextTokens(systemPrompt);
            }
            for (const auto &m : messages)
            {
                tokens += estimateTextTokens(m.content) + estimateTextTokens(m.reasoning) +
                          estimateTextTokens(m.name) + 6;
                for (const auto &tc : m.tool_calls)
                {
                    tokens += estimateTextTokens(tc.name) + estimateTextTokens(tc.arguments) + 4;
                }
            }
            return tokens + 1;
        }

        /**
         * @brief 计算每个消息边界切分点 i (0..N) 是否保持 tool_calls 与 tool_result 配对完整
         */
        [[nodiscard]] static inline std::vector<bool> computeBalancedCuts(const std::vector<Message> &messages)
        {
            std::vector<bool> balanced(messages.size() + 1, false);
            int64_t openCalls = 0;
            balanced[0] = true;
            for (size_t i = 0; i < messages.size(); ++i)
            {
                const auto &m = messages[i];
                if (m.role == Role::Assistant)
                {
                    openCalls += static_cast<int64_t>(m.tool_calls.size());
                }
                else if (m.role == Role::Tool)
                {
                    openCalls = std::max<int64_t>(0, openCalls - 1);
                }
                balanced[i + 1] = (openCalls == 0);
            }
            return balanced;
        }

        /**
         * @brief 剪枝旧窗口中过大的 Tool 输出，保留最近 keepRecent 个消息不变，不破坏配对结构
         */
        static inline size_t pruneStaleToolResults(std::vector<Message> &messages, size_t keepRecent = 8,
                                                   size_t staleThresholdBytes = 2048,
                                                   size_t *bytesFreedOut = nullptr)
        {
            if (messages.size() <= keepRecent)
            {
                return 0;
            }
            const size_t staleEnd = messages.size() - keepRecent;
            size_t pruned = 0;
            size_t bytesFreed = 0;
            for (size_t i = 0; i < staleEnd; ++i)
            {
                if (messages[i].role == Role::Tool && messages[i].content.size() > staleThresholdBytes)
                {
                    const size_t origSize = messages[i].content.size();
                    std::string head = truncateUtf8(messages[i].content, 256);
                    messages[i].content = head + "\n...[pruned " + std::to_string(origSize - head.size()) +
                                          " bytes of stale tool output]";
                    if (origSize > messages[i].content.size())
                    {
                        bytesFreed += (origSize - messages[i].content.size());
                    }
                    ++pruned;
                }
            }
            if (bytesFreedOut != nullptr)
            {
                *bytesFreedOut += bytesFreed;
            }
            return pruned;
        }

        /**
         * @brief 对指定文本做首尾保留的截断（UTF-8 安全），用于紧急溢出或超大单条消息兜底
         */
        [[nodiscard]] static inline bool truncateMessageContent(std::string &content, size_t maxBytes,
                                                                std::string_view label, size_t &bytesFreedOut)
        {
            if (content.size() <= maxBytes)
            {
                return false;
            }
            const size_t origSize = content.size();
            const size_t headCap = (maxBytes * 2) / 3;
            const size_t tailCap = maxBytes - headCap;
            const std::string head = truncateUtf8(content, headCap);
            std::string tail;
            if (tailCap > 0 && content.size() > head.size() + tailCap)
            {
                size_t start = content.size() - tailCap;
                while (start < content.size() && (static_cast<unsigned char>(content[start]) & 0xC0) == 0x80)
                {
                    ++start;
                }
                tail = content.substr(start);
            }
            std::string replacement = head + "\n...[truncated " + std::to_string(origSize - head.size() - tail.size()) +
                                      " bytes of " + std::string(label) + "]";
            if (!tail.empty())
            {
                replacement += "\n" + tail;
            }
            if (replacement.size() >= origSize)
            {
                return false;
            }
            bytesFreedOut += (origSize - replacement.size());
            content = std::move(replacement);
            return true;
        }

        /**
         * @brief 当预估 token 超过预算阈值（或处于紧急溢出恢复模式）时，执行配对平衡的剪枝/折叠/兜底截断
         */
        static inline CompactionOutcome compactIfNeeded(std::vector<Message> &messages, size_t maxContextTokens,
                                                          double thresholdRatio, size_t keepRecent,
                                                          std::string_view systemPrompt, std::string_view toolsSchema,
                                                          const SummarizerFn &summarizer = nullptr,
                                                          bool emergency = false,
                                                          size_t observedContextTokens = 0)
        {
            CompactionOutcome out;
            out.messagesBefore = messages.size();
            out.messagesAfter = messages.size();
            out.estimatedTokensBefore = estimateTokens(messages, systemPrompt, toolsSchema);
            out.estimatedTokensAfter = out.estimatedTokensBefore;

            if (messages.empty() || (!emergency && maxContextTokens == 0))
            {
                return out;
            }

            const size_t triggerTokens =
                emergency ? 0 : static_cast<size_t>(static_cast<double>(maxContextTokens) * thresholdRatio);
            size_t curTokens = std::max(out.estimatedTokensBefore, observedContextTokens);
            if (!emergency && curTokens <= triggerTokens)
            {
                return out;
            }

            const size_t startIdx = (!messages.empty() && messages[0].role == Role::System) ? 1 : 0;

            // 第一阶段：温和剪枝旧工具输出（保留最近 keepRecent 条消息）
            out.prunedToolResults += pruneStaleToolResults(messages, keepRecent, 2048, &out.prunedBytes);
            out.estimatedTokensAfter = estimateTokens(messages, systemPrompt, toolsSchema);
            const size_t prunedEst = (out.estimatedTokensBefore > out.estimatedTokensAfter)
                                         ? (out.estimatedTokensBefore - out.estimatedTokensAfter)
                                         : 0;
            const size_t effectiveTokensAfterPrune =
                (observedContextTokens > prunedEst)
                    ? std::max(out.estimatedTokensAfter, observedContextTokens - prunedEst)
                    : out.estimatedTokensAfter;
            if (!emergency && effectiveTokensAfterPrune <= triggerTokens)
            {
                out.compacted = (out.prunedToolResults > 0 || out.prunedBytes > 0);
                out.messagesAfter = messages.size();
                return out;
            }

            // 第二阶段：寻找保留最近 keepRecent 条消息的最安全配对平衡切分点进行折叠
            size_t cutIdx = 0;
            if (messages.size() > startIdx + 1)
            {
                const auto balanced = computeBalancedCuts(messages);
                const size_t targetCut = (messages.size() > keepRecent) ? (messages.size() - keepRecent) : startIdx;
                for (size_t i = targetCut; i > startIdx; --i)
                {
                    if (balanced[i])
                    {
                        cutIdx = i;
                        break;
                    }
                }
                // 紧急模式下如果默认窗口内找不到切分点，放宽到任意非空平衡切分点
                if (emergency && cutIdx <= startIdx)
                {
                    for (size_t i = messages.size() - 1; i > startIdx; --i)
                    {
                        if (balanced[i])
                        {
                            cutIdx = i;
                            break;
                        }
                    }
                }
            }

            const bool canFold = emergency ? (cutIdx > startIdx) : (cutIdx > startIdx + 1);
            if (canFold)
            {
                std::vector<Message> span(messages.begin() + static_cast<std::ptrdiff_t>(startIdx),
                                          messages.begin() + static_cast<std::ptrdiff_t>(cutIdx));
                // 避免在紧急模式下把唯一一条已压缩的 checkpoint 再包一层导致无限膨胀
                const bool singleCheckpoint = (span.size() == 1 && span[0].source == MessageSource::CompactCheckpoint);
                if (!singleCheckpoint)
                {
                    std::string summary = summarizer ? summarizer(span) : buildDeterministicSummary(span);

                    std::vector<Message> next;
                    next.reserve(startIdx + 1 + (messages.size() - cutIdx));
                    if (startIdx == 1)
                    {
                        next.push_back(std::move(messages[0]));
                    }
                    next.push_back(Message::user("[Compacted Conversation Checkpoint]\n" + summary,
                                                 MessageSource::CompactCheckpoint));
                    for (size_t i = cutIdx; i < messages.size(); ++i)
                    {
                        next.push_back(std::move(messages[i]));
                    }

                    messages = std::move(next);
                    out.compacted = true;
                    out.messagesAfter = messages.size();
                    out.estimatedTokensAfter = estimateTokens(messages, systemPrompt, toolsSchema);
                    out.summary = std::move(summary);
                }
            }

            // 第三阶段（兜底）：仍然超预算，或处于紧急溢出且尚未腾出足够空间时：
            // 1) 清理非最后一条消息的 reasoning 推理过程
            // 2) 截断最近窗口内也过大的 Tool 输出
            // 3) 紧急模式下若仍未压下体积，对超大单条非 System 消息做首尾保留截断
            const bool needMoreReduction =
                emergency ? (!out.compacted || out.estimatedTokensAfter >= out.estimatedTokensBefore)
                          : (out.estimatedTokensAfter > triggerTokens ||
                             (!out.compacted && effectiveTokensAfterPrune > triggerTokens));
            if (needMoreReduction)
            {
                for (size_t i = startIdx; i + 1 < messages.size(); ++i)
                {
                    if (!messages[i].reasoning.empty())
                    {
                        out.prunedBytes += messages[i].reasoning.size();
                        messages[i].reasoning.clear();
                        ++out.truncatedMessages;
                    }
                }

                const size_t toolCap = emergency ? 1024 : 4096;
                for (size_t i = startIdx; i < messages.size(); ++i)
                {
                    if (messages[i].role == Role::Tool && messages[i].content.size() > toolCap)
                    {
                        if (truncateMessageContent(messages[i].content, toolCap, "tool output", out.prunedBytes))
                        {
                            ++out.prunedToolResults;
                        }
                    }
                }

                if (emergency)
                {
                    const size_t msgCap = 2048;
                    for (size_t i = startIdx; i < messages.size(); ++i)
                    {
                        if (messages[i].role == Role::Tool)
                        {
                            continue;
                        }
                        size_t targetCap = msgCap;
                        if (messages[i].content.size() > targetCap)
                        {
                            if (truncateMessageContent(messages[i].content, targetCap, "message content",
                                                       out.prunedBytes))
                            {
                                ++out.truncatedMessages;
                            }
                        }
                        else if (out.prunedBytes == 0 && !out.compacted && messages[i].content.size() > 512)
                        {
                            // 单条消息本身并不超过 2048 但确实触发了溢出时，按一半进一步压缩
                            targetCap = messages[i].content.size() / 2;
                            if (truncateMessageContent(messages[i].content, targetCap, "message content",
                                                       out.prunedBytes))
                            {
                                ++out.truncatedMessages;
                            }
                        }
                    }
                }

                out.estimatedTokensAfter = estimateTokens(messages, systemPrompt, toolsSchema);
                out.messagesAfter = messages.size();
                if (out.prunedToolResults > 0 || out.truncatedMessages > 0 || out.prunedBytes > 0)
                {
                    out.compacted = true;
                }
            }

            return out;
        }

    private:
        [[nodiscard]] static inline std::string buildDeterministicSummary(const std::vector<Message> &span)
        {
            static constexpr size_t kMaxSummaryBytes = 4096;
            size_t userCount = 0;
            size_t assistantCount = 0;
            size_t toolCount = 0;
            size_t priorCheckpoints = 0;

            std::vector<std::string> recentUserGoals;
            std::vector<std::string> recentAssistantNotes;
            std::vector<std::string> recentToolActions;

            auto normalizeSnippet = [](std::string_view text, size_t maxBytes)
            {
                std::string snippet = truncateUtf8(text, maxBytes);
                std::replace(snippet.begin(), snippet.end(), '\n', ' ');
                std::replace(snippet.begin(), snippet.end(), '\r', ' ');
                return snippet;
            };

            for (const auto &m : span)
            {
                if (m.source == MessageSource::CompactCheckpoint)
                {
                    ++priorCheckpoints;
                    std::string prev = normalizeSnippet(m.content, 480);
                    if (!prev.empty())
                    {
                        recentAssistantNotes.push_back("[prev_checkpoint] " + std::move(prev));
                        if (recentAssistantNotes.size() > 4)
                        {
                            recentAssistantNotes.erase(recentAssistantNotes.begin());
                        }
                    }
                    continue;
                }

                if (m.role == Role::User && m.source == MessageSource::User)
                {
                    ++userCount;
                    recentUserGoals.push_back(normalizeSnippet(m.content, 160));
                    if (recentUserGoals.size() > 6)
                    {
                        recentUserGoals.erase(recentUserGoals.begin());
                    }
                }
                else if (m.role == Role::Assistant)
                {
                    ++assistantCount;
                    for (const auto &tc : m.tool_calls)
                    {
                        std::string action = tc.name;
                        if (!tc.arguments.empty())
                        {
                            action += "(" + normalizeSnippet(tc.arguments, 80) + ")";
                        }
                        recentToolActions.push_back(std::move(action));
                        if (recentToolActions.size() > 12)
                        {
                            recentToolActions.erase(recentToolActions.begin());
                        }
                    }
                    if (!m.content.empty())
                    {
                        recentAssistantNotes.push_back(normalizeSnippet(m.content, 200));
                        if (recentAssistantNotes.size() > 4)
                        {
                            recentAssistantNotes.erase(recentAssistantNotes.begin());
                        }
                    }
                }
                else if (m.role == Role::Tool)
                {
                    ++toolCount;
                    const bool looksError =
                        (m.content.find("error") != std::string::npos || m.content.find("Error") != std::string::npos ||
                         m.content.find("failed") != std::string::npos || m.content.find("EXIT:") != std::string::npos);
                    if (looksError && !m.name.empty())
                    {
                        std::string errNote = m.name + " -> " + normalizeSnippet(m.content, 100);
                        recentToolActions.push_back(std::move(errNote));
                        if (recentToolActions.size() > 12)
                        {
                            recentToolActions.erase(recentToolActions.begin());
                        }
                    }
                }
            }

            std::string summary;
            summary += "Folded " + std::to_string(span.size()) + " earlier messages:\n";
            summary += "- counts: user=" + std::to_string(userCount) +
                       ", assistant=" + std::to_string(assistantCount) +
                       ", tool_results=" + std::to_string(toolCount);
            if (priorCheckpoints > 0)
            {
                summary += ", prior_checkpoints=" + std::to_string(priorCheckpoints);
            }
            summary += "\n";

            for (const auto &g : recentUserGoals)
            {
                if (summary.size() >= kMaxSummaryBytes)
                    break;
                summary += "- user_request: " + g + "\n";
            }
            for (const auto &a : recentToolActions)
            {
                if (summary.size() >= kMaxSummaryBytes)
                    break;
                summary += "- tool_action: " + a + "\n";
            }
            for (const auto &n : recentAssistantNotes)
            {
                if (summary.size() >= kMaxSummaryBytes)
                    break;
                summary += "- assistant_note: " + n + "\n";
            }
            if (summary.size() > kMaxSummaryBytes)
            {
                summary = truncateUtf8(summary, kMaxSummaryBytes);
            }
            return summary;
        }
    };

    // =========================================================================
    // 4. Session（追加式历史、Inbox steer/followup 队列与 JSONL 持久化）
    // =========================================================================

    struct SessionMeta
    {
        std::string id{};
        std::string title{"New session"};
        int64_t created{0};
        std::string cwd{};
        std::string model{};
    };

    class Session
    {
    public:
        SessionMeta meta{};
        Usage totals{};
        std::vector<Message> messages{};
        std::unordered_set<std::string> approvedTools{};
        PrefixStabilityManager prefixStability{};
        size_t lastReportedContextTokens{0};
        size_t lastEstimateAtUsage{0};

        inline void resetContextEstimate() noexcept
        {
            lastReportedContextTokens = 0;
            lastEstimateAtUsage = 0;
        }

        Session() { meta.created = static_cast<int64_t>(std::time(nullptr)); }
        explicit Session(std::string cwd, std::string model = "", std::string id = "")
        {
            meta.id = std::move(id);
            meta.cwd = std::move(cwd);
            meta.model = std::move(model);
            meta.created = static_cast<int64_t>(std::time(nullptr));
        }
        Session(Session &&o) noexcept
            : meta(std::move(o.meta)),
              totals(o.totals),
              messages(std::move(o.messages)),
              approvedTools(std::move(o.approvedTools)),
              prefixStability(std::move(o.prefixStability)),
              lastReportedContextTokens(o.lastReportedContextTokens),
              lastEstimateAtUsage(o.lastEstimateAtUsage),
              nextStepInbox_(std::move(o.nextStepInbox_)),
              nextTurnInbox_(std::move(o.nextTurnInbox_))
        {
        }
        Session &operator=(Session &&o) noexcept
        {
            if (this != &o)
            {
                meta = std::move(o.meta);
                totals = o.totals;
                messages = std::move(o.messages);
                approvedTools = std::move(o.approvedTools);
                prefixStability = std::move(o.prefixStability);
                lastReportedContextTokens = o.lastReportedContextTokens;
                lastEstimateAtUsage = o.lastEstimateAtUsage;
                nextStepInbox_ = std::move(o.nextStepInbox_);
                nextTurnInbox_ = std::move(o.nextTurnInbox_);
            }
            return *this;
        }
        Session(const Session &) = delete;
        Session &operator=(const Session &) = delete;

        // ---- Inbox 队列（对齐 deepseek-harness steer / followup） ----

        inline void steer(Message msg)
        {
            std::lock_guard<std::mutex> lk(inboxMutex_);
            nextStepInbox_.push_back(std::move(msg));
        }

        inline void followup(Message msg)
        {
            std::lock_guard<std::mutex> lk(inboxMutex_);
            nextTurnInbox_.push_back(std::move(msg));
        }

        [[nodiscard]] inline std::vector<Message> drainSteers()
        {
            std::lock_guard<std::mutex> lk(inboxMutex_);
            std::vector<Message> out = std::move(nextStepInbox_);
            nextStepInbox_.clear();
            return out;
        }

        [[nodiscard]] inline std::optional<Message> popFollowup()
        {
            std::lock_guard<std::mutex> lk(inboxMutex_);
            if (nextTurnInbox_.empty())
            {
                return std::nullopt;
            }
            Message m = std::move(nextTurnInbox_.front());
            nextTurnInbox_.erase(nextTurnInbox_.begin());
            return m;
        }

        [[nodiscard]] inline bool hasFollowups() const
        {
            std::lock_guard<std::mutex> lk(inboxMutex_);
            return !nextTurnInbox_.empty();
        }

        // ---- JSONL 持久化（对齐 termagent session.rs & deepseek-harness） ----

        [[nodiscard]] inline bool saveJsonl(const std::filesystem::path &path) const
        {
            std::error_code ec;
            if (!path.parent_path().empty())
            {
                std::filesystem::create_directories(path.parent_path(), ec);
                if (ec)
                    return false;
            }
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            if (!out)
                return false;

            out << "{\"kind\":\"meta\",\"id\":" << jsonutil::quote(meta.id)
                << ",\"title\":" << jsonutil::quote(meta.title) << ",\"created\":" << meta.created
                << ",\"cwd\":" << jsonutil::quote(meta.cwd) << ",\"model\":" << jsonutil::quote(meta.model) << "}\n";

            for (const auto &m : messages)
            {
                out << "{\"kind\":\"message\",\"message\":";
                std::string msgJson;
                openai::appendChatMessageJson(msgJson, m.toOpenAiMessage());
                out << msgJson << "}\n";
            }
            out << "{\"kind\":\"usage\",\"input\":" << totals.input << ",\"output\":" << totals.output
                << ",\"cached\":" << totals.cachedInput << ",\"reasoning\":" << totals.reasoning << "}\n";
            return out.good();
        }

        [[nodiscard]] static inline std::optional<Session> loadJsonl(const std::filesystem::path &path)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in)
                return std::nullopt;
            Session s;
            std::string line;
            while (std::getline(in, line))
            {
                if (line.empty())
                    continue;
                auto parsed = mynet::json::Parser(line).parse();
                if (!parsed || !parsed->isObject())
                    continue;
                const std::string_view kind = (*parsed)["kind"].asString("");
                if (kind == "meta")
                {
                    s.meta.id = std::string((*parsed)["id"].asString(""));
                    s.meta.title = std::string((*parsed)["title"].asString("New session"));
                    s.meta.created = (*parsed)["created"].asInt(0);
                    s.meta.cwd = std::string((*parsed)["cwd"].asString(""));
                    s.meta.model = std::string((*parsed)["model"].asString(""));
                }
                else if (kind == "usage")
                {
                    s.totals.input = static_cast<uint64_t>(std::max<int64_t>(0, (*parsed)["input"].asInt(0)));
                    s.totals.output = static_cast<uint64_t>(std::max<int64_t>(0, (*parsed)["output"].asInt(0)));
                    s.totals.cachedInput = static_cast<uint64_t>(std::max<int64_t>(0, (*parsed)["cached"].asInt(0)));
                    s.totals.reasoning = static_cast<uint64_t>(std::max<int64_t>(0, (*parsed)["reasoning"].asInt(0)));
                }
                else if (kind == "message")
                {
                    if (const auto *mv = parsed->get("message"); mv != nullptr && mv->isObject())
                    {
                        std::string arrJson = "{\"messages\":[";
                        arrJson += mynet::json::dump(*mv);
                        arrJson += "]}";
                        if (auto wrapped = mynet::json::Parser(arrJson).parse(); wrapped.has_value())
                        {
                            if (auto req = openai::parseChatRequestJson(*wrapped); req && !req->messages.empty())
                            {
                                s.messages.push_back(Message::fromOpenAiMessage(req->messages.front()));
                            }
                        }
                    }
                }
            }
            return s;
        }

    private:
        mutable std::mutex inboxMutex_{};
        std::vector<Message> nextStepInbox_{};
        std::vector<Message> nextTurnInbox_{};
    };

} // namespace mynet::agent
