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

#include "agentTypes.hpp"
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
        std::string summary{};
    };

    class Compactor
    {
    public:
        using SummarizerFn = std::function<std::string(const std::vector<Message> &span)>;

        /**
         * @brief 估算消息序列 + 前缀的近似 Token 数（约 4 字节/token）
         */
        [[nodiscard]] static inline size_t estimateTokens(const std::vector<Message> &messages,
                                                          std::string_view systemPrompt = "",
                                                          std::string_view toolsSchema = "") noexcept
        {
            size_t chars = systemPrompt.size() + toolsSchema.size();
            for (const auto &m : messages)
            {
                chars += m.content.size() + m.reasoning.size() + m.name.size() + 24;
                for (const auto &tc : m.tool_calls)
                {
                    chars += tc.name.size() + tc.arguments.size() + 16;
                }
            }
            return (chars / 4) + 1;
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
                                                   size_t staleThresholdBytes = 2048)
        {
            if (messages.size() <= keepRecent)
            {
                return 0;
            }
            const size_t staleEnd = messages.size() - keepRecent;
            size_t pruned = 0;
            for (size_t i = 0; i < staleEnd; ++i)
            {
                if (messages[i].role == Role::Tool && messages[i].content.size() > staleThresholdBytes)
                {
                    const size_t origSize = messages[i].content.size();
                    std::string head = messages[i].content.substr(0, 256);
                    messages[i].content = head + "\n...[pruned " + std::to_string(origSize - 256) +
                                          " bytes of stale tool output]";
                    ++pruned;
                }
            }
            return pruned;
        }

        /**
         * @brief 当预估 token 超过预算阈值时，执行配对平衡的历史折叠压缩
         */
        static inline CompactionOutcome compactIfNeeded(std::vector<Message> &messages, size_t maxContextTokens,
                                                          double thresholdRatio, size_t keepRecent,
                                                          std::string_view systemPrompt, std::string_view toolsSchema,
                                                          const SummarizerFn &summarizer = nullptr)
        {
            CompactionOutcome out;
            out.messagesBefore = messages.size();
            out.messagesAfter = messages.size();

            if (maxContextTokens == 0 || messages.size() <= keepRecent + 2)
            {
                return out;
            }

            const size_t triggerTokens =
                static_cast<size_t>(static_cast<double>(maxContextTokens) * thresholdRatio);
            size_t curTokens = estimateTokens(messages, systemPrompt, toolsSchema);
            if (curTokens <= triggerTokens)
            {
                return out;
            }

            // 第一阶段：温和剪枝旧工具输出
            out.prunedToolResults = pruneStaleToolResults(messages, keepRecent);
            curTokens = estimateTokens(messages, systemPrompt, toolsSchema);
            if (curTokens <= triggerTokens)
            {
                out.compacted = out.prunedToolResults > 0;
                return out;
            }

            // 第二阶段：寻找保留最近 keepRecent 条消息的最安全配对平衡切分点
            const auto balanced = computeBalancedCuts(messages);
            const size_t startIdx = (!messages.empty() && messages[0].role == Role::System) ? 1 : 0;
            const size_t targetCut = (messages.size() > keepRecent) ? (messages.size() - keepRecent) : startIdx;

            size_t cutIdx = 0;
            for (size_t i = targetCut; i > startIdx; --i)
            {
                if (balanced[i])
                {
                    cutIdx = i;
                    break;
                }
            }
            if (cutIdx <= startIdx + 1)
            {
                out.compacted = out.prunedToolResults > 0;
                return out;
            }

            std::vector<Message> span(messages.begin() + static_cast<std::ptrdiff_t>(startIdx),
                                      messages.begin() + static_cast<std::ptrdiff_t>(cutIdx));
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
            out.summary = std::move(summary);
            return out;
        }

    private:
        [[nodiscard]] static inline std::string buildDeterministicSummary(const std::vector<Message> &span)
        {
            std::string summary;
            summary += "Folded " + std::to_string(span.size()) + " earlier messages:\n";
            size_t userCount = 0;
            size_t toolCount = 0;
            std::vector<std::string> recentUserGoals;
            for (const auto &m : span)
            {
                if (m.role == Role::User && m.source == MessageSource::User)
                {
                    ++userCount;
                    std::string snippet = m.content.substr(0, std::min<size_t>(m.content.size(), 120));
                    std::replace(snippet.begin(), snippet.end(), '\n', ' ');
                    recentUserGoals.push_back(std::move(snippet));
                    if (recentUserGoals.size() > 4)
                    {
                        recentUserGoals.erase(recentUserGoals.begin());
                    }
                }
                else if (m.role == Role::Tool)
                {
                    ++toolCount;
                }
            }
            summary += "- user_turns: " + std::to_string(userCount) + ", tool_results: " + std::to_string(toolCount) +
                       "\n";
            for (const auto &g : recentUserGoals)
            {
                summary += "- user_request: " + g + "\n";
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
