#pragma once

/**
 * @file agentGroup.hpp
 * @brief Mynet 核内多 Agent 协作组 (`AgentGroup`)、内核控制桥接 (`CoreKernelBridge`) 与 OpenAI 接入适配。
 *
 * 定位与职责：
 *  1. `AgentGroup` 由 `Core` 直接持有，与 `Router` 处于同级地位；
 *  2. 入站请求（如 `HandlerInboundOpenAi`）在 `Connection` 阶段直达 `AgentGroup`，无需绕经出站转发循环；
 *     若未命中启用的 Agent（或显式关闭/配置了代理目标），再回落到 `Router` -> `DialerManager` -> `Forwarder`；
 *  3. 核内工具 (`KernelRouterTool` / `KernelNetworkTool` / `AgentTeamTool`) 使 Agent 能直接读写 `Router`、
 *     查询/调度 `Forwarder` 与 `DialerManager` 并在组内多 Agent 之间委托协作与通信；
 *  4. Agent 对外发起的大模型 API 与网络请求通过 `ClientLoopHooks` 交由 `Router` + `DialerManager` +
 *     `ForwarderStreamSession` 统一转发与统计。
 */

#include "agent.hpp"
#include "config/json.hpp"
#include "dialerManager.hpp"
#include "forwarder.hpp"
#include "openai/acceptor.hpp"
#include "openai/dialer.hpp"
#include "openai/inbound.hpp"
#include "openai/outbound.hpp"
#include "router.hpp"
#include <algorithm>
#include <atomic>
#include <ctime>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mynet::agent
{

    struct CoreKernelBridge
    {
        std::shared_ptr<Router> router{};
        std::shared_ptr<Forwarder> forwarder{};
        std::shared_ptr<DialerManager> dialers{};
        std::function<void()> onRouterChanged{};

        [[nodiscard]] inline bool valid() const noexcept
        {
            return router != nullptr || forwarder != nullptr || dialers != nullptr;
        }

        inline void notifyRouterChanged() const
        {
            if (onRouterChanged)
            {
                onRouterChanged();
            }
        }
    };

    /**
     * @brief 核内策略路由直接控制工具（与 Router 同级，支持查看/增删规则与切换默认出站）
     */
    class KernelRouterTool final : public Tool
    {
    public:
        explicit KernelRouterTool(CoreKernelBridge bridge) noexcept
            : bridge_(std::move(bridge))
        {
        }

        [[nodiscard]] std::string_view name() const noexcept override { return "kernel_router"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Inspect or update mynet Core policy routing rules (list, add_rule, remove_rule, set_default, "
                   "clear).";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"action":{"type":"string","enum":["list","add_rule","remove_rule","set_default","clear"]},"outbound":{"type":"string"},"domain":{"type":"string"},"domain_suffix":{"type":"string"},"domain_keyword":{"type":"string"},"cidr":{"type":"string"},"inbound":{"type":"string"},"index":{"type":"integer"}},"required":["action"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &args) const noexcept override
        {
            return args["action"].asString("list") == "list";
        }
        [[nodiscard]] Risk risk(const json::Value &args) const noexcept override
        {
            const std::string_view act = args["action"].asString("list");
            if (act == "list")
                return Risk::Low;
            if (act == "clear")
                return Risk::High;
            return Risk::Medium;
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &) override
        {
            if (bridge_.router == nullptr)
            {
                return std::unexpected("Core Router is not bound");
            }
            const std::string_view action = args["action"].asString("list");
            auto validOutbound = [&](std::string_view ob) -> bool
            { return ob == "direct" || ob == "block" || (bridge_.dialers != nullptr && bridge_.dialers->has(ob)); };

            if (action == "list")
            {
                std::string out = "default_outbound: " + std::string(bridge_.router->defaultOutbound()) + "\n";
                const auto rules = bridge_.router->rules();
                out += "rules (" + std::to_string(rules.size()) + "):\n";
                for (size_t i = 0; i < rules.size(); ++i)
                {
                    const auto &r = rules[i];
                    out += "  [" + std::to_string(i) + "] -> " + r.outboundTag +
                           " (hits=" + std::to_string(r.hitCount()) + ")";
                    if (!r.inboundTags.empty())
                    {
                        out += " inbound=" + r.inboundTags.front();
                    }
                    if (!r.domains.empty())
                    {
                        out += " domain=" + r.domains.front();
                    }
                    if (!r.domainSuffixes.empty())
                    {
                        out += " suffix=" + r.domainSuffixes.front();
                    }
                    if (!r.domainKeywords.empty())
                    {
                        out += " keyword=" + r.domainKeywords.front();
                    }
                    if (!r.ipCidrs.empty())
                    {
                        out += " cidr=" + std::to_string(r.ipCidrs.size());
                    }
                    out += '\n';
                }
                return out;
            }
            if (action == "set_default")
            {
                const std::string_view ob = args["outbound"].asString("");
                if (ob.empty())
                {
                    return std::unexpected("missing `outbound`");
                }
                if (!validOutbound(ob))
                {
                    return std::unexpected("unknown outbound tag: " + std::string(ob));
                }
                bridge_.router->setDefaultOutbound(std::string(ob));
                bridge_.notifyRouterChanged();
                return "default outbound updated to `" + std::string(ob) + "`";
            }
            if (action == "add_rule")
            {
                const std::string_view ob = args["outbound"].asString("");
                if (ob.empty())
                {
                    return std::unexpected("missing `outbound`");
                }
                if (!validOutbound(ob))
                {
                    return std::unexpected("unknown outbound tag: " + std::string(ob));
                }
                RouteRule rule = RouteRule::to(std::string(ob));
                if (auto d = args["domain"].asString(""); !d.empty())
                {
                    rule.domain(std::string(d));
                }
                if (auto ds = args["domain_suffix"].asString(""); !ds.empty())
                {
                    rule.domainSuffix(std::string(ds));
                }
                if (auto dk = args["domain_keyword"].asString(""); !dk.empty())
                {
                    rule.domainKeyword(std::string(dk));
                }
                if (auto cidr = args["cidr"].asString(""); !cidr.empty())
                {
                    rule.cidr(cidr);
                }
                if (auto in = args["inbound"].asString(""); !in.empty())
                {
                    rule.fromInbound(std::string(in));
                }
                bridge_.router->addRule(std::move(rule));
                bridge_.notifyRouterChanged();
                return "added route rule -> `" + std::string(ob) +
                       "` (total=" + std::to_string(bridge_.router->ruleCount()) + ")";
            }
            if (action == "remove_rule")
            {
                const int64_t idx = args["index"].asInt(-1);
                if (idx < 0 || !bridge_.router->removeRuleAt(static_cast<size_t>(idx)))
                {
                    return std::unexpected("route rule index out of range");
                }
                bridge_.notifyRouterChanged();
                return "removed route rule [" + std::to_string(idx) +
                       "] (remaining=" + std::to_string(bridge_.router->ruleCount()) + ")";
            }
            if (action == "clear")
            {
                const size_t prev = bridge_.router->ruleCount();
                bridge_.router->clearRules();
                bridge_.notifyRouterChanged();
                return "cleared " + std::to_string(prev) + " route rule(s)";
            }
            return std::unexpected("unsupported action: " + std::string(action));
        }

    private:
        CoreKernelBridge bridge_{};
    };

    /**
     * @brief 核内转发会话与出站代理查询/控制工具
     */
    class KernelNetworkTool final : public Tool
    {
    public:
        explicit KernelNetworkTool(CoreKernelBridge bridge) noexcept
            : bridge_(std::move(bridge))
        {
        }

        [[nodiscard]] std::string_view name() const noexcept override { return "kernel_network"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Inspect Core Forwarder active sessions/traffic or list/select DialerManager outbounds.";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"action":{"type":"string","enum":["traffic","sessions","proxies","select_proxy"]},"selector":{"type":"string"},"target":{"type":"string"}},"required":["action"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &args) const noexcept override
        {
            return args["action"].asString("traffic") != "select_proxy";
        }
        [[nodiscard]] Risk risk(const json::Value &args) const noexcept override
        {
            return args["action"].asString("traffic") == "select_proxy" ? Risk::Medium : Risk::Low;
        }

        [[nodiscard]] std::expected<std::string, std::string> run(const json::Value &args, ToolCtx &) override
        {
            const std::string_view action = args["action"].asString("traffic");
            if (action == "traffic")
            {
                if (bridge_.forwarder == nullptr)
                {
                    return std::unexpected("Core Forwarder is not bound");
                }
                std::string out =
                    "active_stream_sessions: " + std::to_string(bridge_.forwarder->activeStreamSessions()) + "\n";
                out += "active_udp_sessions: " + std::to_string(bridge_.forwarder->activeDatagramSessions()) + "\n";
                out += "bytes_up: " + std::to_string(bridge_.forwarder->totalBytesUp()) + "\n";
                out += "bytes_down: " + std::to_string(bridge_.forwarder->totalBytesDown()) + "\n";
                return out;
            }
            if (action == "sessions")
            {
                if (bridge_.forwarder == nullptr)
                {
                    return std::unexpected("Core Forwarder is not bound");
                }
                const auto sessions = bridge_.forwarder->streamSessions();
                if (sessions.empty())
                {
                    return "(no active sessions)\n";
                }
                std::string out;
                for (const auto &s : sessions)
                {
                    if (s == nullptr)
                        continue;
                    const auto &st = s->stats();
                    out += "session #" + std::to_string(s->id()) + " outbound=" + s->outboundTag() +
                           " target=" + s->target().toString() +
                           " mode=" + std::string(forwardModeName(s->activeMode())) +
                           " up=" + std::to_string(st.bytesUp) + " down=" + std::to_string(st.bytesDown) + "\n";
                }
                return out;
            }
            if (action == "proxies")
            {
                if (bridge_.dialers == nullptr)
                {
                    return std::unexpected("Core DialerManager is not bound");
                }
                std::string out;
                for (const auto &d : bridge_.dialers->dialers())
                {
                    if (d == nullptr)
                        continue;
                    out += "- " + d->tag() + " (type=" + d->type() + ")";
                    if (auto *sel = dynamic_cast<DialerSelector *>(d.get()))
                    {
                        out += " selected=" + std::string(sel->selected());
                    }
                    out += '\n';
                }
                return out.empty() ? std::string("(no dialers)\n") : out;
            }
            if (action == "select_proxy")
            {
                if (bridge_.dialers == nullptr)
                {
                    return std::unexpected("Core DialerManager is not bound");
                }
                const std::string_view selTag = args["selector"].asString("");
                const std::string_view tgt = args["target"].asString("");
                auto d = bridge_.dialers->get(selTag);
                auto *sel = dynamic_cast<DialerSelector *>(d.get());
                if (sel == nullptr)
                {
                    return std::unexpected("selector not found: " + std::string(selTag));
                }
                if (!sel->setSelected(tgt))
                {
                    return std::unexpected("candidate `" + std::string(tgt) + "` not in selector `" +
                                           std::string(selTag) + "`");
                }
                return "selector `" + std::string(selTag) + "` switched to `" + std::string(tgt) + "`";
            }
            return std::unexpected("unsupported action: " + std::string(action));
        }

    private:
        CoreKernelBridge bridge_{};
    };

    [[nodiscard]] inline std::vector<std::unique_ptr<Tool>> makeCoreTools(const CoreKernelBridge &bridge)
    {
        auto tools = makeTools();
        if (bridge.valid())
        {
            tools.push_back(std::make_unique<KernelRouterTool>(bridge));
            tools.push_back(std::make_unique<KernelNetworkTool>(bridge));
        }
        return tools;
    }

    // ---- 对已有单测兼容保留的请求解析与响应渲染接口（委托给 mynet::openai） ----

    [[nodiscard]] inline std::vector<Message> parseOpenAiMessages(const json::Value &body, std::string &parseErr)
    {
        auto reqRes = openai::parseChatRequestJson(body);
        if (!reqRes)
        {
            parseErr = reqRes.error();
            return {};
        }
        std::vector<Message> out;
        out.reserve(reqRes->messages.size());
        for (const auto &cm : reqRes->messages)
        {
            out.push_back(Message::fromOpenAiMessage(cm));
        }
        return out;
    }

    [[nodiscard]] inline std::vector<Message> parseOpenAiMessages(std::string_view jsonBody, std::string &parseErr)
    {
        auto parsed = json::Parser(jsonBody).parse();
        if (!parsed)
        {
            parseErr = parsed.error();
            return {};
        }
        return parseOpenAiMessages(*parsed, parseErr);
    }

    [[nodiscard]] inline std::string renderCompletion(std::string_view id, std::string_view model,
                                                      std::string_view created, std::string_view content,
                                                      const Usage &usage, std::string_view finishReason = "stop")
    {
        return openai::renderCompletionJson(id, model, created, content, usage, finishReason);
    }

    [[nodiscard]] inline std::string renderChunk(std::string_view id, std::string_view model, std::string_view created,
                                                 std::string_view deltaJson, std::string_view finishReason,
                                                 const std::optional<Usage> &usage = std::nullopt)
    {
        return openai::renderChunkJson(id, model, created, deltaJson, finishReason, usage);
    }

    [[nodiscard]] inline std::string chunkedChunk(std::string_view payload)
    {
        return openai::encodeChunkedFrame(payload);
    }

    [[nodiscard]] constexpr std::string_view eventKindName(EventKind k) noexcept
    {
        switch (k)
        {
        case EventKind::Text:
            return "text";
        case EventKind::Reasoning:
            return "reasoning";
        case EventKind::Effort:
            return "effort";
        case EventKind::ToolStart:
            return "tool_start";
        case EventKind::ToolResult:
            return "tool_result";
        case EventKind::Usage:
            return "usage";
        case EventKind::Approval:
            return "approval";
        case EventKind::Compaction:
            return "compaction";
        case EventKind::GuardReminder:
            return "guard_reminder";
        case EventKind::PrefixDrift:
            return "prefix_drift";
        case EventKind::Error:
            return "error";
        case EventKind::Done:
            return "done";
        }
        return "unknown";
    }

    struct AgentRunRecord
    {
        std::string id{};
        std::string agentId{"default"};
        std::string parentRunId{};
        std::string model{};
        std::string status{"running"};
        uint64_t created{0};
        Usage usage{};
        size_t toolCalls{0};
        std::string error{};
    };

    struct AgentEventRecord
    {
        uint64_t seq{0};
        std::string runId{};
        std::string agentId{"default"};
        EventKind kind{EventKind::Text};
        std::string name{};
        std::string args{};
        std::string output{};
        bool ok{true};
        Usage usage{};
    };

    struct AgentGroupMessage
    {
        uint64_t seq{0};
        std::string from{};
        std::string to{};
        std::string content{};
        uint64_t created{0};
    };

    namespace detail
    {
        inline std::string nextCompletionId()
        {
            static std::atomic<uint64_t> seq{1};
            return "chatcmpl-mynet-" + std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
        }

        struct WorkerSlot
        {
            std::atomic<bool> done{false};
            std::jthread thread{};
        };
    } // namespace detail

    /**
     * @brief Agent 运行记录与事件遥测收集器（可由独立 AgentRuntime 或整个 AgentGroup 共享）
     */
    class AgentTelemetry
    {
    public:
        inline void recordRunStart(std::string id, std::string model, std::string agentId = "default",
                                   std::string parentRunId = {})
        {
            std::lock_guard<std::mutex> lk(mu_);
            AgentRunRecord rec;
            rec.id = std::move(id);
            rec.agentId = agentId.empty() ? "default" : std::move(agentId);
            rec.parentRunId = std::move(parentRunId);
            rec.model = std::move(model);
            rec.created = static_cast<uint64_t>(std::time(nullptr));
            if (runs_.size() >= 64)
            {
                runs_.pop_front();
            }
            runs_.push_back(std::move(rec));
        }

        inline void recordRunEvent(std::string_view runId, const AgentEvent &e, std::string_view agentId = "default")
        {
            std::lock_guard<std::mutex> lk(mu_);
            AgentEventRecord er;
            er.seq = ++eventSeq_;
            er.runId = std::string(runId);
            er.agentId = agentId.empty() ? "default" : std::string(agentId);
            er.kind = e.kind;
            er.name = e.name;
            er.args = e.args;
            er.output = e.output.size() > 8192 ? e.output.substr(0, 8192) : e.output;
            er.ok = e.ok;
            er.usage = e.usage;
            if (events_.size() >= 256)
            {
                events_.pop_front();
            }
            events_.push_back(std::move(er));

            if (e.kind == EventKind::ToolStart)
            {
                for (auto it = runs_.rbegin(); it != runs_.rend(); ++it)
                {
                    if (it->id == runId)
                    {
                        ++it->toolCalls;
                        break;
                    }
                }
            }
        }

        inline void recordRunFinish(std::string_view runId, bool ok, const Usage &usage, std::string_view err)
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto it = runs_.rbegin(); it != runs_.rend(); ++it)
            {
                if (it->id == runId)
                {
                    it->status = ok ? "completed" : "error";
                    it->usage = usage;
                    if (!ok)
                    {
                        it->error = std::string(err);
                    }
                    break;
                }
            }
        }

        [[nodiscard]] inline std::string snapshotRunsJson() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            std::string out = "{\"sessions\":[";
            for (size_t i = 0; i < runs_.size(); ++i)
            {
                if (i != 0)
                    out.push_back(',');
                const auto &r = runs_[i];
                out += "{\"id\":";
                out += json::quote(r.id);
                out += ",\"agentId\":";
                out += json::quote(r.agentId);
                if (!r.parentRunId.empty())
                {
                    out += ",\"parentRunId\":";
                    out += json::quote(r.parentRunId);
                }
                out += ",\"model\":";
                out += json::quote(r.model);
                out += ",\"status\":";
                out += json::quote(r.status);
                out += ",\"created\":";
                out += std::to_string(r.created);
                out += ",\"toolCalls\":";
                out += std::to_string(r.toolCalls);
                out += ",\"usage\":{\"input\":";
                out += std::to_string(r.usage.input);
                out += ",\"output\":";
                out += std::to_string(r.usage.output);
                out += ",\"cachedInput\":";
                out += std::to_string(r.usage.cachedInput);
                out += ",\"reasoning\":";
                out += std::to_string(r.usage.reasoning);
                out += "}";
                if (!r.error.empty())
                {
                    out += ",\"error\":";
                    out += json::quote(r.error);
                }
                out += "}";
            }
            out += "]}";
            return out;
        }

        [[nodiscard]] inline std::string snapshotEventsJson(uint64_t sinceSeq = 0) const
        {
            std::lock_guard<std::mutex> lk(mu_);
            std::string out = "{\"latestSeq\":";
            out += std::to_string(eventSeq_);
            out += ",\"events\":[";
            bool first = true;
            for (const auto &ev : events_)
            {
                if (ev.seq <= sinceSeq)
                    continue;
                if (!first)
                    out.push_back(',');
                first = false;
                out += "{\"seq\":";
                out += std::to_string(ev.seq);
                out += ",\"runId\":";
                out += json::quote(ev.runId);
                out += ",\"agentId\":";
                out += json::quote(ev.agentId);
                out += ",\"kind\":";
                out += json::quote(eventKindName(ev.kind));
                out += ",\"name\":";
                out += json::quote(ev.name);
                if (!ev.args.empty())
                {
                    out += ",\"args\":";
                    out += json::quote(ev.args);
                }
                out += ",\"output\":";
                out += json::quote(ev.output);
                out += ",\"ok\":";
                out += (ev.ok ? "true" : "false");
                if (ev.kind == EventKind::Usage)
                {
                    const uint64_t ctxTokens = ev.usage.input + ev.usage.output;
                    if (ctxTokens > 0)
                    {
                        out += ",\"contextTokens\":";
                        out += std::to_string(ctxTokens);
                    }
                }
                out += "}";
            }
            out += "]}";
            return out;
        }

    private:
        mutable std::mutex mu_{};
        uint64_t eventSeq_{0};
        std::deque<AgentRunRecord> runs_{};
        std::deque<AgentEventRecord> events_{};
    };

    /**
     * @brief 可协作停机的 Agent 异步工作线程池
     */
    class AgentWorkerPool
    {
    public:
        ~AgentWorkerPool() { shutdown(); }

        template <typename Fn>
        inline void spawn(Fn &&fn)
        {
            std::lock_guard<std::mutex> lk(mu_);
            pruneFinishedLocked();
            if (shuttingDown_)
            {
                return;
            }
            auto slot = std::make_shared<detail::WorkerSlot>();
            slot->thread = std::jthread(
                [slot, func = std::forward<Fn>(fn)](std::stop_token st) mutable
                {
                    func(st);
                    slot->done.store(true, std::memory_order_release);
                });
            workers_.push_back(std::move(slot));
        }

        inline void restart() noexcept
        {
            std::lock_guard<std::mutex> lk(mu_);
            shuttingDown_ = false;
        }

        inline void shutdown() noexcept
        {
            std::vector<std::shared_ptr<detail::WorkerSlot>> pending;
            {
                std::lock_guard<std::mutex> lk(mu_);
                shuttingDown_ = true;
                pending.swap(workers_);
            }
            for (auto &w : pending)
            {
                if (w != nullptr)
                {
                    w->thread.request_stop();
                    if (w->thread.joinable())
                    {
                        w->thread.join();
                    }
                }
            }
        }

    private:
        inline void pruneFinishedLocked()
        {
            auto it = std::remove_if(workers_.begin(), workers_.end(), [](const std::shared_ptr<detail::WorkerSlot> &w)
                                     { return w == nullptr || w->done.load(std::memory_order_acquire); });
            for (auto k = it; k != workers_.end(); ++k)
            {
                if (*k != nullptr && (*k)->thread.joinable())
                {
                    (*k)->thread.join();
                }
            }
            workers_.erase(it, workers_.end());
        }

        std::mutex mu_{};
        bool shuttingDown_{false};
        std::vector<std::shared_ptr<detail::WorkerSlot>> workers_{};
    };

    /**
     * @brief 单个核内 Agent 运行时成员档案与策略绑定
     */
    class AgentRuntime
    {
    public:
        using ExtraToolsFn = std::function<void(std::vector<std::unique_ptr<Tool>> &)>;

        std::string id;
        std::string role;
        bool enabled;
        bool fromConfig{false};

        std::string workspace;
        std::string apiKey;
        std::string modelName;
        std::string upstreamUrl;
        std::string upstreamApiKey;
        std::string upstreamModel;
        http::HTTP_VERSION upstreamHttpVersion{http::HTTP_VERSION::HTTP1};
        std::string outbound;
        std::string toolOutbound;
        AgentConfig agentConfig{};

        std::vector<std::string> inboundTags{};
        std::vector<std::string> modelAliases{};

        std::shared_ptr<DialerOpenAi> dialer{};
        std::shared_ptr<Model> customModel{};
        ApproveFn approveFn{nullptr};
        ExtraToolsFn extraToolsFn{nullptr};

        handler::HandlerOutboundHttp::ClientLoopHooks loopHooks{};
        CoreKernelBridge kernelBridge{};

        AgentRuntime() = default;
        AgentRuntime(const AgentRuntime &) = delete;
        AgentRuntime &operator=(const AgentRuntime &) = delete;
        ~AgentRuntime() { shutdown(); }

        inline void applySettings(const mynet::AgentConfig &c)
        {
            enabled = c.enabled;
            workspace = c.workspace;
            apiKey = c.apiKey;
            modelName = c.model;

            const bool upstreamChanged = (upstreamUrl != c.upstreamUrl || upstreamApiKey != c.upstreamApiKey ||
                                          upstreamModel != c.upstreamModel ||
                                          upstreamHttpVersion != c.upstreamHttpVersion);
            upstreamUrl = c.upstreamUrl;
            upstreamApiKey = c.upstreamApiKey;
            upstreamModel = c.upstreamModel;
            upstreamHttpVersion = c.upstreamHttpVersion;
            outbound = c.outbound;
            toolOutbound = c.toolOutbound;
            agentConfig = c;

            if (upstreamChanged && configManagedDialer_)
            {
                dialer.reset();
                configManagedDialer_ = false;
            }
            if (!upstreamUrl.empty() && dialer == nullptr)
            {
                if (auto dl = DialerOpenAi::fromUrl("agent-" + id, upstreamUrl, upstreamApiKey, upstreamModel); dl)
                {
                    dialer = *dl;
                    dialer->setHttpVersion(upstreamHttpVersion);
                    configManagedDialer_ = true;
                }
            }
        }

        [[nodiscard]] static inline std::shared_ptr<AgentRuntime> fromEnv()
        {
            auto rt = std::make_shared<AgentRuntime>();
            rt->id = "default";
            rt->role = "general";
            rt->applySettings(getAgentConfig());
            const char *ws = std::getenv("MYNET_AGENT_WORKSPACE");
            const char *srvKey = std::getenv("OPENAI_SERVER_API_KEY");
            const char *upUrl = std::getenv("OPENAI_BASE_URL");
            const char *upKey = std::getenv("OPENAI_API_KEY");
            const char *upModel = std::getenv("OPENAI_MODEL");
            if (ws && *ws)
            {
                rt->workspace = ws;
            }
            if (srvKey && *srvKey)
            {
                rt->apiKey = srvKey;
            }
            if (upUrl && *upUrl)
            {
                rt->upstreamUrl = upUrl;
            }
            if (upKey && *upKey)
            {
                rt->upstreamApiKey = upKey;
            }
            if (upModel && *upModel)
            {
                rt->upstreamModel = upModel;
            }
            return rt;
        }

        [[nodiscard]] inline const std::string &effectiveToolOutbound() const noexcept
        {
            return !toolOutbound.empty() ? toolOutbound : outbound;
        }

        [[nodiscard]] inline bool matchesInbound(std::string_view inboundTag) const noexcept
        {
            if (inboundTags.empty())
            {
                return false;
            }
            for (const auto &t : inboundTags)
            {
                if (t == inboundTag)
                {
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] inline bool acceptsInbound(std::string_view inboundTag) const noexcept
        {
            return inboundTags.empty() || matchesInbound(inboundTag);
        }

        [[nodiscard]] inline bool matchesModel(std::string_view requestedModel) const noexcept
        {
            if (requestedModel.empty())
            {
                return false;
            }
            if (id == requestedModel || modelName == requestedModel)
            {
                return true;
            }
            for (const auto &alias : modelAliases)
            {
                if (alias == requestedModel)
                {
                    return true;
                }
            }
            return false;
        }

        inline void recordRunStart(std::string runId, std::string model)
        {
            telemetry_.recordRunStart(std::move(runId), std::move(model), id);
        }
        inline void recordRunEvent(std::string_view runId, const AgentEvent &e)
        {
            telemetry_.recordRunEvent(runId, e, id);
        }
        inline void recordRunFinish(std::string_view runId, bool ok, const Usage &usage, std::string_view err)
        {
            telemetry_.recordRunFinish(runId, ok, usage, err);
        }
        [[nodiscard]] inline std::string snapshotRunsJson() const { return telemetry_.snapshotRunsJson(); }
        [[nodiscard]] inline std::string snapshotEventsJson(uint64_t sinceSeq = 0) const
        {
            return telemetry_.snapshotEventsJson(sinceSeq);
        }

        template <typename Fn>
        inline void spawnWorker(Fn &&fn)
        {
            pool_.spawn(std::forward<Fn>(fn));
        }
        inline void shutdown() noexcept { pool_.shutdown(); }

    private:
        bool configManagedDialer_{false};
        AgentTelemetry telemetry_{};
        AgentWorkerPool pool_{};
    };

    class AgentGroup;

    /**
     * @brief 核内多 Agent 协作工具 (`agent_team`)：列举组成员、任务委托 (`delegate`) 与组内邮箱通信
     */
    class AgentTeamTool final : public Tool
    {
    public:
        static constexpr size_t kMaxCoopDepth = 4;

        AgentTeamTool(AgentGroup *group, std::string selfId, std::string currentRunId, size_t depth) noexcept
            : group_(group),
              selfId_(std::move(selfId)),
              currentRunId_(std::move(currentRunId)),
              depth_(depth)
        {
        }

        [[nodiscard]] std::string_view name() const noexcept override { return "agent_team"; }
        [[nodiscard]] std::string_view description() const noexcept override
        {
            return "Collaborate with sibling agents inside the mynet Core AgentGroup (list_agents, delegate, "
                   "send_message, read_messages).";
        }
        [[nodiscard]] std::string_view parametersSchema() const noexcept override
        {
            return R"({"type":"object","properties":{"action":{"type":"string","enum":["list_agents","delegate","send_message","read_messages"]},"target_agent":{"type":"string"},"task":{"type":"string"},"context":{"type":"string"},"to":{"type":"string"},"content":{"type":"string"}},"required":["action"]})";
        }
        [[nodiscard]] bool isReadOnly(const json::Value &args) const noexcept override
        {
            const std::string_view act = args["action"].asString("list_agents");
            return act == "list_agents";
        }
        [[nodiscard]] Risk risk(const json::Value &) const noexcept override { return Risk::Low; }

        [[nodiscard]] inline std::expected<std::string, std::string> run(const json::Value &args,
                                                                         ToolCtx &ctx) override;

    private:
        AgentGroup *group_{nullptr};
        std::string selfId_{"default"};
        std::string currentRunId_{};
        size_t depth_{0};
    };

    namespace detail
    {
        [[nodiscard]] inline std::expected<std::string, std::string>
        runSingleAgentTurn(const std::shared_ptr<AgentRuntime> &rt, AgentGroup *group, std::vector<Message> history,
                           std::string_view modelOverride, uint32_t maxTokensOverride, std::string_view effortOverride,
                           const Agent::EventFn &externalEventFn, std::string_view parentRunId, size_t depth,
                           std::stop_token stopToken, std::string &outRunId, Usage &outUsage)
        {
            if (rt == nullptr)
            {
                return std::unexpected("agent runtime is null");
            }

            std::unique_ptr<OpenAiModel> ownedOpenAi;
            Model *modelPtr = nullptr;
            if (rt->customModel != nullptr)
            {
                modelPtr = rt->customModel.get();
            }
            else
            {
                constexpr auto mIdleTimeout = std::chrono::seconds(120);
                if (rt->dialer != nullptr)
                {
                    ownedOpenAi = std::make_unique<OpenAiModel>(rt->dialer, mIdleTimeout);
                }
                else if (!rt->upstreamUrl.empty())
                {
                    const std::string chosenModel =
                        !rt->upstreamModel.empty()
                            ? rt->upstreamModel
                            : (!modelOverride.empty() ? std::string(modelOverride) : rt->modelName);
                    ownedOpenAi = std::make_unique<OpenAiModel>(rt->upstreamUrl, rt->upstreamApiKey, chosenModel,
                                                                DialerOptions{}, mIdleTimeout);
                    if (ownedOpenAi->dialer() != nullptr)
                    {
                        ownedOpenAi->dialer()->setHttpVersion(rt->upstreamHttpVersion);
                    }
                }
                else
                {
                    ownedOpenAi = std::make_unique<OpenAiModel>(OpenAiModel::fromEnv());
                }
                if (rt->loopHooks.active() || rt->loopHooks.routeAndDial || rt->loopHooks.routeAndDialTunnel)
                {
                    ownedOpenAi->setLoopHooks(rt->loopHooks);
                }
                ownedOpenAi->setOutboundPolicy(rt->outbound, "agent");
                modelPtr = ownedOpenAi.get();
            }

            AgentConfig cfg = rt->agentConfig;
            if (maxTokensOverride > 0)
            {
                cfg.maxTokens = maxTokensOverride;
            }
            if (!effortOverride.empty())
            {
                cfg.effort = std::string(effortOverride);
            }

            outRunId = nextCompletionId();
            const std::string respModel = !modelOverride.empty() ? std::string(modelOverride) : rt->modelName;

            auto tools = rt->kernelBridge.valid() ? makeCoreTools(rt->kernelBridge) : makeTools();
            if (group != nullptr)
            {
                tools.push_back(std::make_unique<AgentTeamTool>(group, rt->id, outRunId, depth));
            }
            if (rt->extraToolsFn)
            {
                rt->extraToolsFn(tools);
            }

            (void)parentRunId;
            Agent agent(rt->workspace, *modelPtr, std::move(tools), cfg, rt->approveFn);
            agent.setLoopHooks(rt->loopHooks);
            agent.setToolOutbound(rt->effectiveToolOutbound());

            std::string errorMsg;
            Usage totalUsage{};
            const bool ok = agent.run(
                std::move(history),
                [&](const AgentEvent &e)
                {
                    if (e.kind == EventKind::Usage)
                    {
                        totalUsage.add(e.usage);
                    }
                    else if (e.kind == EventKind::Error)
                    {
                        errorMsg = e.output;
                    }
                    else if (e.kind == EventKind::Done)
                    {
                        totalUsage = e.usage;
                    }
                    if (externalEventFn)
                    {
                        externalEventFn(e);
                    }
                },
                stopToken);

            outUsage = totalUsage;
            if (!ok)
            {
                return std::unexpected(errorMsg.empty() ? "agent failed" : errorMsg);
            }
            return agent.finalText();
        }

        inline void executeOpenAiChatRequest(const std::shared_ptr<AgentRuntime> &rt,
                                             const openai::ChatCompletionRequest &req, handler::OpenAiResponseSink sink,
                                             AgentTelemetry *groupTelemetry = nullptr, AgentGroup *group = nullptr,
                                             std::stop_token serverStop = {})
        {
            if (rt == nullptr || !sink.isAlive())
            {
                return;
            }

            auto reqStopSrc = std::make_shared<std::stop_source>();
            std::stop_callback serverCancel(serverStop, [reqStopSrc]() { reqStopSrc->request_stop(); });

            std::vector<Message> history;
            history.reserve(req.messages.size());
            for (const auto &m : req.messages)
            {
                history.push_back(Message::fromOpenAiMessage(m));
            }

            const std::string id = nextCompletionId();
            const std::string respModel = req.model.empty() ? rt->modelName : req.model;
            const std::string created = std::to_string(static_cast<long long>(std::time(nullptr)));

            rt->recordRunStart(id, respModel);
            if (groupTelemetry != nullptr)
            {
                groupTelemetry->recordRunStart(id, respModel, rt->id);
            }

            if (req.stream)
            {
                sink.beginSseStream();
                sink.sendSseData(
                    openai::renderChunkJson(id, respModel, created, R"({"role":"assistant","content":""})", ""));
            }

            std::string runIdUnused;
            Usage totalUsage{};
            auto res = runSingleAgentTurn(
                rt, group, std::move(history), respModel, req.maxTokens, req.reasoningEffort,
                [&](const AgentEvent &e)
                {
                    rt->recordRunEvent(id, e);
                    if (groupTelemetry != nullptr)
                    {
                        groupTelemetry->recordRunEvent(id, e, rt->id);
                    }
                    if (!sink.isAlive())
                    {
                        reqStopSrc->request_stop();
                        return;
                    }
                    if (!req.stream)
                    {
                        return;
                    }
                    if (e.kind == EventKind::Text && !e.output.empty())
                    {
                        for (const auto &piece : splitUtf8(e.output, 256))
                        {
                            if (!sink.isAlive())
                            {
                                reqStopSrc->request_stop();
                                return;
                            }
                            sink.sendSseData(openai::renderChunkJson(id, respModel, created,
                                                                     "{\"content\":" + json::quote(piece) + "}", ""));
                        }
                    }
                    else if (e.kind == EventKind::Reasoning && !e.output.empty())
                    {
                        sink.sendSseData(openai::renderChunkJson(
                            id, respModel, created, "{\"reasoning_content\":" + json::quote(e.output) + "}", ""));
                    }
                },
                "", 0, reqStopSrc->get_token(), runIdUnused, totalUsage);

            const bool ok = res.has_value();
            const std::string errorMsg = ok ? std::string{} : res.error();
            rt->recordRunFinish(id, ok, totalUsage, errorMsg);
            if (groupTelemetry != nullptr)
            {
                groupTelemetry->recordRunFinish(id, ok, totalUsage, errorMsg);
            }

            if (!sink.isAlive())
            {
                return;
            }
            if (req.stream)
            {
                if (ok)
                {
                    std::optional<openai::Usage> tailUsage =
                        req.includeUsage ? std::optional<openai::Usage>(totalUsage) : std::nullopt;
                    sink.sendSseData(openai::renderChunkJson(id, respModel, created, "{}", "stop", tailUsage));
                }
                else
                {
                    sink.sendSseData(
                        openai::renderErrorJson(errorMsg.empty() ? "agent failed" : errorMsg, "agent_error"));
                }
                sink.endSseStream();
            }
            else
            {
                if (ok)
                {
                    sink.sendJson(200, "OK",
                                  openai::renderCompletionJson(id, respModel, created, *res, totalUsage, "stop"));
                }
                else
                {
                    sink.sendJson(502, "Bad Gateway",
                                  openai::renderErrorJson(errorMsg.empty() ? "agent failed" : errorMsg, "agent_error"),
                                  true);
                }
            }
        }
    } // namespace detail

    /**
     * @brief Core 核内持有的多 Agent 注册表、调度器与协作组（与 Router 平级）
     */
    class AgentGroup
    {
    public:
        AgentGroup()
        {
            auto def = std::make_shared<AgentRuntime>();
            def->id = defaultId_;
            def->role = "primary";
            def->fromConfig = true;
            members_.emplace(defaultId_, def);
            memberOrder_.push_back(defaultId_);
        }

        AgentGroup(const AgentGroup &) = delete;
        AgentGroup &operator=(const AgentGroup &) = delete;
        ~AgentGroup() { shutdown(); }

        [[nodiscard]] inline bool enabled() const noexcept
        {
            if (!enabled_.load(std::memory_order_acquire))
            {
                return false;
            }
            std::lock_guard<std::mutex> lk(mu_);
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it != members_.end() && it->second != nullptr && it->second->enabled)
                {
                    return true;
                }
            }
            return false;
        }

        inline void setEnabled(bool v) noexcept { enabled_.store(v, std::memory_order_release); }

        [[nodiscard]] inline std::string defaultAgentId() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            return defaultId_;
        }

        inline void setDefaultAgentId(std::string id)
        {
            std::lock_guard<std::mutex> lk(mu_);
            defaultId_ = id.empty() ? "default" : std::move(id);
        }

        [[nodiscard]] inline std::shared_ptr<AgentRuntime> defaultRuntime() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = members_.find(defaultId_);
            return (it != members_.end()) ? it->second : nullptr;
        }

        [[nodiscard]] inline std::shared_ptr<AgentRuntime> get(std::string_view id) const
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = members_.find(std::string(id));
            return (it != members_.end()) ? it->second : nullptr;
        }

        [[nodiscard]] inline bool has(std::string_view id) const
        {
            std::lock_guard<std::mutex> lk(mu_);
            return members_.contains(std::string(id));
        }

        inline void registerAgent(std::shared_ptr<AgentRuntime> rt)
        {
            if (rt == nullptr)
            {
                return;
            }
            if (rt->id.empty())
            {
                rt->id = defaultId_;
            }
            std::lock_guard<std::mutex> lk(mu_);
            if (lastHooks_.active())
            {
                rt->loopHooks = lastHooks_;
                if (rt->dialer != nullptr)
                {
                    rt->dialer->setLoopHooks(lastHooks_);
                }
            }
            if (lastBridge_.valid())
            {
                rt->kernelBridge = lastBridge_;
            }
            if (!members_.contains(rt->id))
            {
                memberOrder_.push_back(rt->id);
            }
            members_[rt->id] = std::move(rt);
        }

        inline bool removeAgent(std::string_view id)
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (id == defaultId_)
            {
                return false;
            }
            const auto erased = members_.erase(std::string(id));
            std::erase(memberOrder_, id);
            return erased > 0;
        }

        [[nodiscard]] inline std::vector<std::shared_ptr<AgentRuntime>> listAgents() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            std::vector<std::shared_ptr<AgentRuntime>> out;
            out.reserve(memberOrder_.size());
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it != members_.end() && it->second != nullptr)
                {
                    out.push_back(it->second);
                }
            }
            return out;
        }

        [[nodiscard]] inline std::vector<std::string> listModelIds() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            std::vector<std::string> out;
            auto pushUnique = [&out](std::string_view s)
            {
                if (s.empty())
                    return;
                for (const auto &existing : out)
                {
                    if (existing == s)
                        return;
                }
                out.emplace_back(s);
            };
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it == members_.end() || it->second == nullptr || !it->second->enabled)
                {
                    continue;
                }
                const auto &rt = *it->second;
                pushUnique(rt.modelName);
                pushUnique(rt.id);
                for (const auto &alias : rt.modelAliases)
                {
                    pushUnique(alias);
                }
            }
            return out;
        }

        [[nodiscard]] inline size_t modelContextWindow(std::string_view model) const
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it == members_.end() || it->second == nullptr || !it->second->enabled)
                {
                    continue;
                }
                const auto &rt = *it->second;
                if (rt.modelName == model || rt.id == model)
                {
                    return rt.agentConfig.maxContextTokens;
                }
                for (const auto &alias : rt.modelAliases)
                {
                    if (alias == model)
                    {
                        return rt.agentConfig.maxContextTokens;
                    }
                }
            }
            return 0;
        }

        /**
         * @brief 从当前 Config 装配默认 Agent 与配置声明的协作组成员（保留非 config 注册的扩展成员）
         */
        inline void applyConfig(const mynet::AgentConfig &cfg)
        {
            enabled_.store(cfg.enabled, std::memory_order_release);
            std::lock_guard<std::mutex> lk(mu_);

            auto defIt = members_.find(defaultId_);
            if (defIt == members_.end() || defIt->second == nullptr)
            {
                auto def = std::make_shared<AgentRuntime>();
                def->id = defaultId_;
                def->role = "primary";
                def->fromConfig = true;
                members_[defaultId_] = def;
                memberOrder_.insert(memberOrder_.begin(), defaultId_);
                defIt = members_.find(defaultId_);
            }
            defIt->second->applySettings(cfg);

            // 移除先前由配置产生的成员，保留以代码方式显式注册的成员
            for (auto it = memberOrder_.begin(); it != memberOrder_.end();)
            {
                if (*it != defaultId_)
                {
                    auto mit = members_.find(*it);
                    if (mit != members_.end() && mit->second != nullptr && mit->second->fromConfig)
                    {
                        members_.erase(mit);
                        it = memberOrder_.erase(it);
                        continue;
                    }
                }
                ++it;
            }

            for (const auto &mc : cfg.members)
            {
                if (mc.id.empty() || mc.id == defaultId_)
                {
                    continue;
                }
                auto mem = std::make_shared<AgentRuntime>();
                mem->id = mc.id;
                mem->role = mc.role.empty() ? "specialist" : mc.role;
                mem->fromConfig = true;
                mem->inboundTags = mc.inboundTags;
                mem->modelAliases = mc.modelAliases;

                mynet::AgentConfig effective = cfg;
                effective.enabled = cfg.enabled && mc.enabled;
                if (!mc.workspace.empty())
                    effective.workspace = mc.workspace;
                if (!mc.apiKey.empty())
                    effective.apiKey = mc.apiKey;
                effective.model = mc.model.empty() ? mc.id : mc.model;
                if (!mc.upstreamUrl.empty())
                    effective.upstreamUrl = mc.upstreamUrl;
                if (!mc.upstreamApiKey.empty())
                    effective.upstreamApiKey = mc.upstreamApiKey;
                if (!mc.upstreamModel.empty())
                    effective.upstreamModel = mc.upstreamModel;
                if (mc.upstreamHttpVersion.has_value())
                    effective.upstreamHttpVersion = *mc.upstreamHttpVersion;
                if (!mc.outbound.empty())
                    effective.outbound = mc.outbound;
                if (!mc.toolOutbound.empty())
                    effective.toolOutbound = mc.toolOutbound;
                if (!mc.systemPrompt.empty())
                    effective.systemPrompt = mc.systemPrompt;
                if (!mc.effort.empty())
                    effective.effort = mc.effort;
                mem->applySettings(effective);
                mem->loopHooks = lastHooks_;
                if (mem->dialer != nullptr && lastHooks_.active())
                {
                    mem->dialer->setLoopHooks(lastHooks_);
                }
                mem->kernelBridge = lastBridge_;

                if (!members_.contains(mem->id))
                {
                    memberOrder_.push_back(mem->id);
                }
                members_[mem->id] = std::move(mem);
            }
        }

        /**
         * @brief 将宿主事件循环钩子与内核桥接广播至组内所有 Agent
         */
        inline void syncBindings(const handler::HandlerOutboundHttp::ClientLoopHooks &hooks,
                                 const CoreKernelBridge &bridge,
                                 const std::shared_ptr<DialerOpenAi> &fallbackDialer = nullptr)
        {
            std::lock_guard<std::mutex> lk(mu_);
            lastHooks_ = hooks;
            lastBridge_ = bridge;
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it == members_.end() || it->second == nullptr)
                {
                    continue;
                }
                auto &rt = *it->second;
                rt.loopHooks = hooks;
                rt.kernelBridge = bridge;
                if (rt.dialer == nullptr && fallbackDialer != nullptr)
                {
                    rt.dialer = fallbackDialer;
                }
                if (rt.dialer != nullptr)
                {
                    rt.dialer->setLoopHooks(hooks);
                }
            }
        }

        /**
         * @brief 按模型名 / Agent ID 与入站标签匹配最佳负责成员；无启用成员时返回 nullptr
         */
        [[nodiscard]] inline std::shared_ptr<AgentRuntime> selectAgent(std::string_view inboundTag,
                                                                       std::string_view requestedModel) const
        {
            if (!enabled_.load(std::memory_order_acquire))
            {
                return nullptr;
            }
            std::lock_guard<std::mutex> lk(mu_);

            // 1. 优先匹配显式点名的 model / agent id / alias
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it != members_.end() && it->second != nullptr && it->second->enabled &&
                    it->second->acceptsInbound(inboundTag) && it->second->matchesModel(requestedModel))
                {
                    return it->second;
                }
            }
            // 2. 其次匹配绑定了该 inboundTag 的专职 Agent
            if (!inboundTag.empty())
            {
                for (const auto &id : memberOrder_)
                {
                    auto it = members_.find(id);
                    if (it != members_.end() && it->second != nullptr && it->second->enabled &&
                        it->second->matchesInbound(inboundTag))
                    {
                        return it->second;
                    }
                }
            }
            // 3. 兜底回到默认 Agent
            if (auto it = members_.find(defaultId_); it != members_.end() && it->second != nullptr &&
                                                     it->second->enabled && it->second->acceptsInbound(inboundTag))
            {
                return it->second;
            }
            // 4. 或任意启用成员
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it != members_.end() && it->second != nullptr && it->second->enabled &&
                    it->second->acceptsInbound(inboundTag))
                {
                    return it->second;
                }
            }
            return nullptr;
        }

        [[nodiscard]] inline bool canHandleRequest(std::string_view inboundTag, std::string_view requestedModel) const
        {
            return selectAgent(inboundTag, requestedModel) != nullptr;
        }

        [[nodiscard]] inline bool validateApiKey(std::string_view inboundTag, std::string_view requestedModel,
                                                 std::string_view bearerToken) const
        {
            auto rt = selectAgent(inboundTag, requestedModel);
            if (rt == nullptr || rt->apiKey.empty())
            {
                return true;
            }
            return encoding::constantTimeEqual(bearerToken, rt->apiKey);
        }

        /**
         * @brief 在 Connection 层直接承接 OpenAI 对话请求并交由命中的核内 Agent 执行
         */
        inline void handleOpenAiRequest(std::string_view inboundTag, const openai::ChatCompletionRequest &req,
                                        handler::OpenAiResponseSink sink)
        {
            auto rt = selectAgent(inboundTag, req.model);
            if (rt == nullptr)
            {
                sink.sendJson(503, "Service Unavailable",
                              openai::renderErrorJson("no enabled agent in Core AgentGroup", "service_unavailable"),
                              true);
                return;
            }
            if (!rt->apiKey.empty())
            {
                // Auth already verified at inbound or allow per-member key
            }

            if (sink.hasLoopScheduler())
            {
                pool_.restart();
                pool_.spawn(
                    [this, rt = std::move(rt), req, sink = std::move(sink)](std::stop_token serverStop) mutable
                    { detail::executeOpenAiChatRequest(rt, req, std::move(sink), &telemetry_, this, serverStop); });
            }
            else
            {
                detail::executeOpenAiChatRequest(rt, req, std::move(sink), &telemetry_, this, {});
            }
        }

        /**
         * @brief 多 Agent 核内任务委托：在当前 Core 内部直接路由至目标成员并记录关联父 Run ID
         */
        [[nodiscard]] inline std::expected<std::string, std::string>
        delegateTask(std::string_view fromAgentId, std::string_view targetAgentId, std::string_view task,
                     std::string_view parentRunId = "", size_t depth = 1, std::stop_token stopToken = {})
        {
            if (depth > AgentTeamTool::kMaxCoopDepth)
            {
                return std::unexpected("agent delegation max depth exceeded");
            }
            auto target = get(targetAgentId);
            if (target == nullptr || !target->enabled)
            {
                return std::unexpected("target agent not found or disabled: " + std::string(targetAgentId));
            }
            if (stopToken.stop_requested())
            {
                return std::unexpected("cancelled");
            }

            std::vector<Message> history;
            std::string prompt = "[Delegated from agent `" + std::string(fromAgentId) + "`]\n";
            prompt.append(task);
            history.push_back(Message::user(std::move(prompt)));

            std::string childRunId = detail::nextCompletionId();
            telemetry_.recordRunStart(childRunId, target->modelName, target->id, std::string(parentRunId));
            target->recordRunStart(childRunId, target->modelName);

            std::string actualRunId;
            Usage usage{};
            auto res = detail::runSingleAgentTurn(
                target, this, std::move(history), target->modelName, 0, "",
                [&](const AgentEvent &e)
                {
                    target->recordRunEvent(childRunId, e);
                    telemetry_.recordRunEvent(childRunId, e, target->id);
                },
                parentRunId, depth, stopToken, actualRunId, usage);

            const bool ok = res.has_value();
            const std::string err = ok ? std::string{} : res.error();
            target->recordRunFinish(childRunId, ok, usage, err);
            telemetry_.recordRunFinish(childRunId, ok, usage, err);
            return res;
        }

        inline void postMessage(std::string from, std::string to, std::string content)
        {
            std::lock_guard<std::mutex> lk(mailboxMu_);
            if (mailbox_.size() >= 256)
            {
                mailbox_.pop_front();
            }
            AgentGroupMessage msg;
            msg.seq = ++mailboxSeq_;
            msg.from = std::move(from);
            msg.to = std::move(to);
            msg.content = std::move(content);
            msg.created = static_cast<uint64_t>(std::time(nullptr));
            mailbox_.push_back(std::move(msg));
        }

        [[nodiscard]] inline std::vector<AgentGroupMessage> readMessages(std::string_view recipient)
        {
            std::lock_guard<std::mutex> lk(mailboxMu_);
            std::vector<AgentGroupMessage> out;
            for (auto it = mailbox_.begin(); it != mailbox_.end();)
            {
                if (it->to == recipient || it->to == "*")
                {
                    out.push_back(*it);
                    it = mailbox_.erase(it);
                }
                else
                {
                    ++it;
                }
            }
            return out;
        }

        [[nodiscard]] inline std::string snapshotAgentsJson() const
        {
            std::lock_guard<std::mutex> lk(mu_);
            std::string out = "{\"enabled\":";
            out += (enabled_.load(std::memory_order_acquire) ? "true" : "false");
            out += ",\"defaultAgent\":";
            out += json::quote(defaultId_);
            out += ",\"agents\":[";
            bool first = true;
            for (const auto &id : memberOrder_)
            {
                auto it = members_.find(id);
                if (it == members_.end() || it->second == nullptr)
                    continue;
                const auto &rt = *it->second;
                if (!first)
                    out.push_back(',');
                first = false;
                out += "{\"id\":";
                out += json::quote(rt.id);
                out += ",\"role\":";
                out += json::quote(rt.role);
                out += ",\"enabled\":";
                out += (rt.enabled ? "true" : "false");
                out += ",\"model\":";
                out += json::quote(rt.modelName);
                out += ",\"workspace\":";
                out += json::quote(rt.workspace);
                out += ",\"upstreamModel\":";
                out += json::quote(rt.upstreamModel);
                out += ",\"outbound\":";
                out += json::quote(rt.outbound);
                out += ",\"toolOutbound\":";
                out += json::quote(rt.toolOutbound);
                out += ",\"inboundTags\":[";
                for (size_t i = 0; i < rt.inboundTags.size(); ++i)
                {
                    if (i != 0)
                        out.push_back(',');
                    out += json::quote(rt.inboundTags[i]);
                }
                out += "]}";
            }
            out += "]}";
            return out;
        }

        [[nodiscard]] inline std::string snapshotRunsJson() const { return telemetry_.snapshotRunsJson(); }
        [[nodiscard]] inline std::string snapshotEventsJson(uint64_t sinceSeq = 0) const
        {
            return telemetry_.snapshotEventsJson(sinceSeq);
        }

        inline void shutdown() noexcept
        {
            pool_.shutdown();
            std::vector<std::shared_ptr<AgentRuntime>> snap;
            {
                std::lock_guard<std::mutex> lk(mu_);
                snap.reserve(members_.size());
                for (const auto &kv : members_)
                {
                    snap.push_back(kv.second);
                }
            }
            for (auto &m : snap)
            {
                if (m != nullptr)
                {
                    m->shutdown();
                }
            }
        }

    private:
        mutable std::mutex mu_{};
        std::atomic<bool> enabled_{true};
        std::string defaultId_{"default"};
        std::vector<std::string> memberOrder_{};
        std::unordered_map<std::string, std::shared_ptr<AgentRuntime>> members_{};
        handler::HandlerOutboundHttp::ClientLoopHooks lastHooks_{};
        CoreKernelBridge lastBridge_{};

        AgentTelemetry telemetry_{};
        AgentWorkerPool pool_{};

        std::mutex mailboxMu_{};
        uint64_t mailboxSeq_{0};
        std::deque<AgentGroupMessage> mailbox_{};
    };

    inline std::expected<std::string, std::string> AgentTeamTool::run(const json::Value &args, ToolCtx &ctx)
    {
        if (group_ == nullptr)
        {
            return std::unexpected("AgentGroup is not bound");
        }
        const std::string_view action = args["action"].asString("list_agents");
        if (action == "list_agents")
        {
            const auto agents = group_->listAgents();
            std::string out = "self: " + selfId_ + " (depth=" + std::to_string(depth_) + ")\nagents:\n";
            for (const auto &rt : agents)
            {
                if (rt == nullptr)
                    continue;
                out += "- id=" + rt->id + " role=" + rt->role + " enabled=" + (rt->enabled ? "true" : "false") +
                       " model=" + rt->modelName;
                if (!rt->inboundTags.empty())
                {
                    out += " inbounds=" + rt->inboundTags.front();
                }
                out += '\n';
            }
            return out;
        }
        if (action == "delegate")
        {
            const std::string_view target = args["target_agent"].asString("");
            const std::string_view task = args["task"].asString("");
            const std::string_view context = args["context"].asString("");
            if (target.empty() || task.empty())
            {
                return std::unexpected("delegate requires `target_agent` and `task`");
            }
            if (target == selfId_)
            {
                return std::unexpected("cannot delegate task to self: " + std::string(target));
            }
            std::string fullTask(task);
            if (!context.empty())
            {
                fullTask += "\n\n[Context]\n";
                fullTask.append(context);
            }
            return group_->delegateTask(selfId_, target, fullTask, currentRunId_, depth_ + 1, ctx.stopToken);
        }
        if (action == "send_message")
        {
            const std::string_view to = args["to"].asString("");
            const std::string_view content = args["content"].asString("");
            if (to.empty() || content.empty())
            {
                return std::unexpected("send_message requires `to` and `content`");
            }
            group_->postMessage(selfId_, std::string(to), std::string(content));
            return "message sent from `" + selfId_ + "` to `" + std::string(to) + "`";
        }
        if (action == "read_messages")
        {
            const auto msgs = group_->readMessages(selfId_);
            if (msgs.empty())
            {
                return "(no messages)\n";
            }
            std::string out;
            for (const auto &m : msgs)
            {
                out += "[#" + std::to_string(m.seq) + " from=" + m.from + " -> " + m.to + "] " + m.content + "\n";
            }
            return out;
        }
        return std::unexpected("unsupported agent_team action: " + std::string(action));
    }

    /**
     * @brief 构建绑定至单个 AgentRuntime 的 OpenAI 入站请求处理回调（直连 OpenAiResponseSink）
     */
    [[nodiscard]] inline handler::HandlerInboundOpenAi::ChatRequestCallback
    makeAgentChatHandler(std::shared_ptr<AgentRuntime> rt)
    {
        return [rt = std::move(rt)](const openai::ChatCompletionRequest &req, handler::OpenAiResponseSink sink)
        {
            if (rt == nullptr)
            {
                sink.sendJson(500, "Internal Server Error",
                              openai::renderErrorJson("AgentRuntime is null", "server_error"), true);
                return;
            }
            if (sink.hasLoopScheduler())
            {
                rt->spawnWorker(
                    [rt, req, sink = std::move(sink)](std::stop_token serverStop) mutable
                    { detail::executeOpenAiChatRequest(rt, req, std::move(sink), nullptr, nullptr, serverStop); });
            }
            else
            {
                detail::executeOpenAiChatRequest(rt, req, std::move(sink), nullptr, nullptr, {});
            }
        };
    }

    /**
     * @brief 构建直接绑定 Core AgentGroup 的 OpenAI 入站请求处理回调
     */
    [[nodiscard]] inline handler::HandlerInboundOpenAi::ChatRequestCallback
    makeAgentChatHandler(std::shared_ptr<AgentGroup> group, std::string inboundTag = "")
    {
        return [group = std::move(group), inboundTag = std::move(inboundTag)](const openai::ChatCompletionRequest &req,
                                                                              handler::OpenAiResponseSink sink)
        {
            if (group == nullptr)
            {
                sink.sendJson(500, "Internal Server Error",
                              openai::renderErrorJson("AgentGroup is null", "server_error"), true);
                return;
            }
            group->handleOpenAiRequest(inboundTag, req, std::move(sink));
        };
    }

    /**
     * @brief 构建直接用于 Reactor / Proactor / Core 的 OpenAI Agent 入站接收器 (AcceptorOpenAi)
     */
    [[nodiscard]] inline std::shared_ptr<AcceptorOpenAi>
    makeAgentAcceptor(std::string tag, std::string host, uint16_t port, std::shared_ptr<AgentRuntime> rt,
                      std::string basePath = std::string(openai::kDefaultBasePath))
    {
        auto acc = std::make_shared<AcceptorOpenAi>(std::move(tag), std::move(host), port,
                                                    rt != nullptr ? rt->apiKey : "", std::move(basePath), false);
        if (rt != nullptr)
        {
            acc->setModels({rt->modelName});
            acc->setOnChatRequest(makeAgentChatHandler(rt));
            acc->setContextWindowProvider([rt](std::string_view) -> size_t
                                          { return rt->agentConfig.maxContextTokens; });
        }
        return acc;
    }

    /**
     * @brief 向后兼容 Handler 类型（等价于默认绑定全局环境变量 AgentRuntime 的 HandlerInboundOpenAi）
     */
    class OpenAiChatHandler final : public handler::HandlerInboundOpenAi
    {
    public:
        static std::shared_ptr<AgentRuntime> defaultRuntime()
        {
            static std::shared_ptr<AgentRuntime> rt = AgentRuntime::fromEnv();
            return rt;
        }

        OpenAiChatHandler()
        {
            auto rt = defaultRuntime();
            if (rt != nullptr)
            {
                setApiKey(rt->apiKey);
                setModels({rt->modelName});
                setOnChatRequest(makeAgentChatHandler(rt));
            }
        }
    };

} // namespace mynet::agent

namespace mynet
{
    using agent::AgentGroup;
    using agent::AgentRuntime;
} // namespace mynet
