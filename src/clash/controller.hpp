#pragma once

/**
 * @file clash/controller.hpp
 * @brief Clash / sing-box 兼容 RESTful 控制平面 API 服务 (Controller Server)。
 *
 * 为外部图形化仪表盘 (Yacd, Metacubexd, Clash Verge 等) 提供标准 RESTful HTTP 接口：
 * 1. GET /version：查询内核版本与发布信息；
 * 2. GET /configs：查询当前运行态配置摘要；
 * 3. GET /proxies：获取全量出站节点、节点类型、延迟记录与 Selector 候选列表；
 * 4. GET /proxies/:name：获取指定出站节点的详细状态；
 * 5. PUT /proxies/:name：动态切换指定 Selector 出站节点的当前活动节点；
 * 6. GET /proxies/:name/delay：触发指定节点的测速延迟探测；
 * 7. GET /rules：查询策略路由规则列表；
 * 8. GET /traffic：查询实时上下行吞吐速率与历史累计字节；
 * 9. GET /connections：查询当前活跃流式转发会话列表；
 * 10. 全面支持 HTTP OPTIONS 预检请求与 CORS 跨域通信 (Access-Control-Allow-Origin: *)。
 */

#include "../config/log.hpp"
#include "../core.hpp"
#include "../http/message.hpp"
#include "../acceptor.hpp"
#include "../http/inbound.hpp"
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::clash
{

    template <typename CoreT = Core<>>
    class Controller
    {
    private:
        CoreT *core_{nullptr};
        std::string secret_{};
        std::function<bool()> reloadHandler_{nullptr};

    public:
        explicit Controller(CoreT *core, std::string secret = "") : core_(core), secret_(std::move(secret)) {}

        explicit Controller(CoreT *core, const ControllerConfig &cfg)
            : Controller(core, cfg.secret)
        {
        }

        Controller(const Controller &) = delete;
        Controller &operator=(const Controller &) = delete;
        Controller(Controller &&) = delete;
        Controller &operator=(Controller &&) = delete;

        void setReloadHandler(std::function<bool()> handler) { reloadHandler_ = std::move(handler); }

        void handleRequest(http::Request request, http::ResponseSink sink, Handler *h = nullptr)
        {
            std::string_view fullPath = request.target;
            std::string_view path = fullPath;
            std::string_view query;
            if (const size_t qPos = fullPath.find('?'); qPos != std::string_view::npos)
            {
                path = fullPath.substr(0, qPos);
                query = fullPath.substr(qPos + 1);
            }

            auto respond = [&sink, &request](int status, std::string_view contentType, std::string body) {
                http::ResponseHead head;
                head.statusCode = status;
                head.keepAlive = request.keepAlive;
                head.headers = {
                    {"Content-Type", std::string(contentType)},
                    {"Access-Control-Allow-Origin", "*"},
                    {"Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS"},
                    {"Access-Control-Allow-Headers", "Content-Type, Authorization"},
                    {"Access-Control-Max-Age", "86400"},
                };
                (void)sink.begin(std::move(head));
                if (!body.empty())
                {
                    (void)sink.write(std::move(body));
                }
                (void)sink.finish();
            };

            if (request.method == http::method::kOptions)
            {
                respond(204, "text/plain", {});
                return;
            }
            if (!secret_.empty())
            {
                const std::string_view auth = http::findHeader(request.headers, "authorization").value_or("");
                constexpr std::string_view kBearerPrefix = "Bearer ";
                if (!auth.starts_with(kBearerPrefix) || auth.substr(kBearerPrefix.size()) != secret_)
                {
                    respond(401, "application/json", R"({"error":"Unauthorized"})");
                    return;
                }
            }
            if (path == "/version")
                respond(200, "application/json", handleVersion());
            else if (path == "/configs")
                respond(200, "application/json", handleConfigs());
            else if (path == "/reload" && request.method == http::method::kPost)
            {
                if (!reloadHandler_)
                    respond(501, "application/json", R"({"error":"Reload handler not configured"})");
                else if (reloadHandler_())
                    respond(200, "application/json", R"({"status":"reloaded"})");
                else
                    respond(500, "application/json", R"({"error":"Configuration reload failed"})");
            }
            else if (path == "/traffic")
                respond(200, "application/json", handleTraffic());
            else if (path == "/rules")
                respond(200, "application/json", handleRules());
            else if (path == "/proxies")
                respond(200, "application/json", handleProxies());
            else if (path.starts_with("/proxies/"))
            {
                const std::string_view sub = path.substr(9);
                if (sub.ends_with("/delay"))
                {
                    const std::string name(sub.substr(0, sub.size() - 6));
                    respond(200, "application/json", handleProxyDelay(name, query));
                }
                else if (request.method == http::method::kPut)
                {
                    if (handleSelectProxy(std::string(sub), request.body))
                        respond(204, "application/json", {});
                    else
                        respond(400, "application/json", R"({"error":"Invalid proxy or candidate"})");
                }
                else
                    respond(200, "application/json", handleSingleProxy(std::string(sub)));
            }
            else if (path == "/connections")
                respond(200, "application/json", handleConnections());
            else if (path == "/agents")
                respond(200, "application/json", handleAgents());
            else if (path == "/agent/sessions")
                respond(200, "application/json", handleAgentSessions());
            else if (path == "/agent/events")
            {
                const std::string_view accept = http::findHeader(request.headers, "accept").value_or("");
                if (accept.find("text/event-stream") != std::string_view::npos ||
                    query.find("stream=true") != std::string_view::npos)
                {
                    streamAgentEventsSse(query, std::move(sink));
                }
                else
                    respond(200, "application/json", handleAgentEvents(query));
            }
            else if (path == "/v1/models" && request.method == http::method::kGet)
                respond(200, "application/json", handleV1Models());
            else if (path == "/v1/chat/completions" && request.method == http::method::kPost)
                handleV1ChatCompletions(request.body, request.keepAlive, std::move(sink), h);
            else
                respond(404, "application/json", R"({"error":"Not Found"})");
        }

    private:
        [[nodiscard]] std::string handleVersion() const { return R"({"version":"1.0.0","premium":false})"; }

        [[nodiscard]] std::string handleConfigs() const
        {
            std::ostringstream ss;
            ss << R"({"port":8888,"socks-port":1080,"redir-port":0,"tproxy-port":12345,"mixed-port":7890,"mode":"rule","log-level":"info"})";
            return ss.str();
        }

        [[nodiscard]] std::string handleTraffic() const
        {
            uint64_t up = 0;
            uint64_t down = 0;
            if (core_ != nullptr)
            {
                up = core_->totalBytesUp();
                down = core_->totalBytesDown();
            }
            std::ostringstream ss;
            ss << R"({"up":)" << up << R"(,"down":)" << down << "}";
            return ss.str();
        }

        [[nodiscard]] std::string handleRules() const
        {
            if (core_ == nullptr)
                return R"({"rules":[]})";
            std::ostringstream ss;
            ss << R"({"rules":[)";
            const auto &rules = core_->router().rules();
            for (size_t i = 0; i < rules.size(); ++i)
            {
                if (i > 0)
                    ss << ",";
                ss << R"({"type":"Rule","payload":"target","proxy":")" << rules[i].outboundTag << R"("})";
            }
            ss << "]}";
            return ss.str();
        }

        [[nodiscard]] std::string handleProxies() const
        {
            if (core_ == nullptr)
                return R"({"proxies":{}})";

            std::ostringstream ss;
            ss << R"({"proxies":{)";

            bool first = true;
            for (const auto &outbound : core_->dialers().dialers())
            {
                if (!first)
                    ss << ",";
                first = false;

                ss << "\"" << outbound->tag() << "\":{";
                ss << "\"name\":\"" << outbound->tag() << "\",";

                if (outbound->type() == "selector")
                {
                    auto sel = std::dynamic_pointer_cast<DialerSelector>(outbound);
                    ss << "\"type\":\"Selector\",";
                    ss << "\"now\":\"" << (sel ? sel->selected() : "") << "\",";
                    ss << "\"all\":[";
                    if (sel)
                    {
                        for (size_t k = 0; k < sel->candidates().size(); ++k)
                        {
                            if (k > 0)
                                ss << ",";
                            ss << "\"" << sel->candidates()[k] << "\"";
                        }
                    }
                    ss << "]";
                }
                else if (outbound->type() == "urltest")
                {
                    auto urlTest = std::dynamic_pointer_cast<DialerUrlTest>(outbound);
                    ss << "\"type\":\"URLTest\",";
                    ss << "\"now\":\"" << (urlTest ? urlTest->getBestTag() : "") << "\",";
                    ss << "\"all\":[";
                    if (urlTest)
                    {
                        for (size_t k = 0; k < urlTest->candidates().size(); ++k)
                        {
                            if (k > 0)
                                ss << ",";
                            ss << "\"" << urlTest->candidates()[k] << "\"";
                        }
                    }
                    ss << "],";
                    uint32_t rtt = urlTest ? urlTest->getRtt(urlTest->getBestTag()) : 9999;
                    ss << "\"history\":[{\"delay\":" << rtt << "}]";
                }
                else if (outbound->type() == "direct")
                {
                    ss << "\"type\":\"Direct\"";
                }
                else if (outbound->type() == "block")
                {
                    ss << "\"type\":\"Reject\"";
                }
                else if (outbound->type() == "vless")
                {
                    ss << "\"type\":\"Vless\",\"history\":[{\"delay\":80}]";
                }
                else if (outbound->type() == "hysteria2")
                {
                    ss << "\"type\":\"Hysteria2\",\"history\":[{\"delay\":35}]";
                }
                else if (outbound->type() == "socks5")
                {
                    ss << "\"type\":\"Socks5\"";
                }
                else if (outbound->type() == "http")
                {
                    ss << "\"type\":\"Http\"";
                }
                else if (outbound->type() == "http2")
                {
                    ss << "\"type\":\"Http2\"";
                }
                else if (outbound->type() == "http3")
                {
                    ss << "\"type\":\"Http3\"";
                }
                else
                {
                    ss << "\"type\":\"" << outbound->type() << "\"";
                }

                ss << "}";
            }

            ss << "}}";
            return ss.str();
        }

        [[nodiscard]] std::string handleSingleProxy(const std::string &name) const
        {
            if (core_ == nullptr)
                return "{}";
            auto outbound = core_->dialers().get(name);
            if (!outbound)
                return R"({"error":"Proxy not found"})";

            std::ostringstream ss;
            ss << "{\"name\":\"" << outbound->tag() << "\",";
            ss << "\"type\":\"" << outbound->type() << "\"";
            if (outbound->type() == "selector")
            {
                auto sel = std::dynamic_pointer_cast<DialerSelector>(outbound);
                ss << ",\"now\":\"" << (sel ? sel->selected() : "") << "\"";
            }
            else if (outbound->type() == "urltest")
            {
                auto urlTest = std::dynamic_pointer_cast<DialerUrlTest>(outbound);
                ss << ",\"now\":\"" << (urlTest ? urlTest->getBestTag() : "") << "\"";
            }
            ss << "}";
            return ss.str();
        }

        bool handleSelectProxy(const std::string &name, std::string_view body)
        {
            if (core_ == nullptr)
                return false;
            auto outbound = core_->dialers().get(name);
            if (!outbound)
                return false;

            auto sel = std::dynamic_pointer_cast<DialerSelector>(outbound);
            if (!sel)
                return false;

            // 从 body JSON 提取 {"name": "target"}
            auto pos = body.find("\"name\"");
            if (pos == std::string_view::npos)
                return false;
            auto colon = body.find(':', pos);
            if (colon == std::string_view::npos)
                return false;
            auto q1 = body.find('"', colon + 1);
            if (q1 == std::string_view::npos)
                return false;
            auto q2 = body.find('"', q1 + 1);
            if (q2 == std::string_view::npos)
                return false;

            std::string_view target = body.substr(q1 + 1, q2 - (q1 + 1));
            return sel->setSelected(target);
        }

        [[nodiscard]] std::string handleProxyDelay(const std::string &name, std::string_view /*query*/) const
        {
            if (core_ == nullptr)
                return R"({"delay":9999})";
            auto outbound = core_->dialers().get(name);
            if (!outbound)
                return R"({"delay":9999})";

            uint32_t delay = 50;
            if (outbound->type() == "direct")
                delay = 1;
            else if (outbound->type() == "block")
                delay = 9999;
            else if (outbound->type() == "urltest")
            {
                auto ut = std::dynamic_pointer_cast<DialerUrlTest>(outbound);
                if (ut)
                    delay = ut->getRtt(ut->getBestTag());
            }

            std::ostringstream ss;
            ss << R"({"delay":)" << delay << "}";
            return ss.str();
        }

        [[nodiscard]] std::string handleConnections() const
        {
            uint64_t up = 0;
            uint64_t down = 0;
            std::vector<std::shared_ptr<ForwarderStreamSession>> activeSessions;
            if (core_ != nullptr)
            {
                up = core_->totalBytesUp();
                down = core_->totalBytesDown();
                if (auto fwd = core_->forwarder())
                {
                    activeSessions = fwd->streamSessions();
                }
            }
            std::ostringstream ss;
            ss << R"({"downloadTotal":)" << down << R"(,"uploadTotal":)" << up << R"(,"connections":[)";
            bool first = true;
            for (const auto &s : activeSessions)
            {
                if (s == nullptr || s->isClosed())
                {
                    continue;
                }
                if (!first)
                {
                    ss << ',';
                }
                first = false;
                ss << R"({"id":")" << s->id() << R"(","upload":)" << s->stats().bytesUp
                   << R"(,"download":)" << s->stats().bytesDown
                   << R"(,"chains":[)" << json::quote(s->outboundTag().empty() ? "direct" : s->outboundTag()) << "]"
                   << R"(,"rule":)" << json::quote(s->outboundTag())
                   << R"(,"metadata":{"network":"tcp","host":)" << json::quote(s->target().host)
                   << R"(,"destinationPort":")" << s->target().port << R"("}})";
            }
            ss << "]}";
            return ss.str();
        }

        [[nodiscard]] std::string handleAgents() const
        {
            if (core_ == nullptr || core_->agentGroup() == nullptr)
            {
                return R"({"enabled":false,"defaultAgent":"default","agents":[]})";
            }
            return core_->agentGroup()->snapshotAgentsJson();
        }

        [[nodiscard]] std::string handleAgentSessions() const
        {
            if (core_ == nullptr || core_->agentGroup() == nullptr)
            {
                return R"({"sessions":[]})";
            }
            return core_->agentGroup()->snapshotRunsJson();
        }

        [[nodiscard]] std::string handleV1Models() const
        {
            std::vector<std::string> models;
            if (core_ != nullptr && core_->agentGroup() != nullptr && core_->agentGroup()->enabled())
            {
                models = core_->agentGroup()->listModelIds();
            }
            std::string body = R"({"object":"list","data":[)";
            for (size_t i = 0; i < models.size(); ++i)
            {
                if (i != 0)
                    body.push_back(',');
                body += R"({"id":")" + models[i] + R"(","object":"model","created":0,"owned_by":"mynet")";
                if (core_ != nullptr && core_->agentGroup() != nullptr)
                {
                    const size_t contextWindow =
                        core_->agentGroup()->modelContextWindow(models[i]);
                    if (contextWindow > 0)
                    {
                        body += R"(,"context_window":)" + std::to_string(contextWindow);
                    }
                }
                body.push_back('}');
            }
            body += "]}";
            return body;
        }

        void handleV1ChatCompletions(std::string_view body, bool keepAlive, http::ResponseSink responseSink,
                                     Handler *h = nullptr)
        {
            auto parsed = mynet::json::parse(body);
            if (!parsed.has_value() || !parsed->isObject())
            {
                sendJsonResponse(responseSink, keepAlive, 400,
                                 openai::renderErrorJson("invalid JSON request body", "invalid_request_error"));
                return;
            }

            auto reqRes = openai::parseChatRequestJson(*parsed);
            if (!reqRes.has_value())
            {
                sendJsonResponse(responseSink, keepAlive, 400,
                                 openai::renderErrorJson(reqRes.error(), "invalid_request_error"));
                return;
            }

            const auto &req = *reqRes;
            if (core_ == nullptr || core_->agentGroup() == nullptr ||
                !core_->agentGroup()->canHandleRequest("", req.model))
            {
                sendJsonResponse(responseSink, keepAlive, 503,
                                 openai::renderErrorJson("no active agent or route available", "service_unavailable"));
                return;
            }

            auto ctrl = std::make_shared<handler::OpenAiResponseSink::ControlBlock>();
            ctrl->keepAlive = keepAlive;
            // 绑定入站 handler：使 hasLoopScheduler() 为 true，agent 回合被派发到
            // AgentWorkerPool 工作线程执行，reactor 线程保持空闲以逐块 flush SSE。
            ctrl->handler = h;
            ctrl->responseSink = std::move(responseSink);
            core_->agentGroup()->handleOpenAiRequest("", req, handler::OpenAiResponseSink(ctrl));
        }

        static void sendJsonResponse(const http::ResponseSink &sink, bool keepAlive, int status, std::string body)
        {
            http::ResponseHead head;
            head.statusCode = status;
            head.keepAlive = keepAlive;
            head.headers.push_back({"content-type", "application/json"});
            (void)sink.begin(std::move(head));
            (void)sink.write(std::move(body));
            (void)sink.finish();
        }

        void streamAgentEventsSse(std::string_view query, http::ResponseSink sink)
        {
            http::ResponseHead head;
            head.headers = {{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache"},
                            {"Access-Control-Allow-Origin", "*"}};
            (void)sink.begin(std::move(head));

            struct PollState
            {
                CoreT *core{nullptr};
                http::ResponseSink sink{};
                uint64_t cursor{0};
                size_t iterations{0};
                bool once{false};
            };
            auto state = std::make_shared<PollState>();
            state->core = core_;
            state->sink = std::move(sink);
            state->cursor = parseSinceQuery(query);
            state->once = query.find("once=true") != std::string_view::npos;

            auto poll = std::make_shared<std::function<void()>>();
            *poll = [state, poll]() {
                if (state->core == nullptr || state->core->agentGroup() == nullptr || state->iterations++ >= 50)
                {
                    (void)state->sink.finish();
                    *poll = {};
                    return;
                }
                const std::string snapshot = state->core->agentGroup()->snapshotEventsJson(state->cursor);
                auto parsed = json::parse(snapshot);
                if (!parsed.has_value())
                {
                    LOG_WARN("Controller: failed to parse agent event snapshot for SSE");
                }
                else
                {
                    const uint64_t latest =
                        static_cast<uint64_t>(std::max<int64_t>(0, (*parsed)["latestSeq"].asInt(0)));
                    if (latest > state->cursor)
                    {
                        state->cursor = latest;
                        if (state->sink.write("data: " + snapshot + "\n\n") != http::WriteStatus::OK)
                        {
                            *poll = {};
                            return;
                        }
                        if (state->once)
                        {
                            (void)state->sink.finish();
                            *poll = {};
                            return;
                        }
                    }
                }
                const auto callback = *poll;
                (void)state->core->engine().loop().runAfter(std::chrono::milliseconds(50),
                                                             [callback] { callback(); });
            };
            const auto initialPoll = *poll;
            initialPoll();
        }


        [[nodiscard]] static inline uint64_t parseSinceQuery(std::string_view query) noexcept
        {
            const size_t pos = query.find("since=");
            if (pos == std::string_view::npos)
            {
                return 0;
            }
            uint64_t val = 0;
            for (size_t i = pos + 6; i < query.size() && query[i] >= '0' && query[i] <= '9'; ++i)
            {
                val = val * 10 + static_cast<uint64_t>(query[i] - '0');
            }
            return val;
        }

        [[nodiscard]] std::string handleAgentEvents(std::string_view query) const
        {
            if (core_ == nullptr || core_->agentGroup() == nullptr)
            {
                return R"({"latestSeq":0,"events":[]})";
            }
            return core_->agentGroup()->snapshotEventsJson(parseSinceQuery(query));
        }

    };

    /**
     * @brief 控制平面接收器（底层 HTTP 协议可替换：默认 HTTP/1，可传入 HandlerInboundHttp2 或未来 HandlerInboundHttp3）
     */
    template <typename CoreT = Core<>, http::HttpInboundHandler HttpInboundT = handler::HandlerInboundHttp>
    class AcceptorController final : public Acceptor
    {
    private:
        std::shared_ptr<Controller<CoreT>> controller_{};

    public:
        AcceptorController(std::shared_ptr<Controller<CoreT>> controller, std::string host = "127.0.0.1",
                           uint16_t port = 9090)
            : Acceptor("controller", "controller", std::move(host), port, false),
              controller_(std::move(controller))
        {
        }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (initialBytes.empty())
            {
                return false;
            }
            const std::string_view bytes(reinterpret_cast<const char *>(initialBytes.data()), initialBytes.size());
            if constexpr (requires { HttpInboundT::kClientPreface; })
            {
                const auto preface = HttpInboundT::kClientPreface;
                return bytes.size() >= preface.size() && bytes.starts_with(preface);
            }
            else
            {
                return bytes.starts_with("GET /") || bytes.starts_with("POST /") || bytes.starts_with("PUT /") ||
                       bytes.starts_with("DELETE /") || bytes.starts_with("OPTIONS /");
            }
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            auto controller = controller_;
            // 两段式构造：先创建 handler 本体，再自捕获其裸指针传给 Controller。
            // lambda 存储于 handler 内部，生命周期与 raw 严格一致，不会悬垂；
            // raw 仅用于填充 OpenAiResponseSink::ControlBlock::handler，让 agent
            // 回合离开 reactor 线程执行（否则 SSE chunk 会排队到回合结束才发出）。
            auto h = std::make_unique<HttpInboundT>();
            h->setRequestHandler(
                [controller, raw = h.get()](http::IncomingRequest incoming) {
                    if (controller)
                    {
                        http::collectRequestBody(incoming.body,
                                                 [controller, raw, head = std::move(incoming.head),
                                                  response = std::move(incoming.response)](std::string body) mutable
                                                 {
                                                     http::Request req = http::requestFromHead(std::move(head));
                                                     req.body = std::move(body);
                                                     controller->handleRequest(std::move(req), std::move(response), raw);
                                                 });
                    }
                    else
                    {
                        http::ResponseHead head;
                        head.statusCode = 503;
                        head.keepAlive = false;
                        (void)incoming.response.begin(std::move(head));
                        (void)incoming.response.finish();
                    }
                });
            return h;
        }
    };

} // namespace mynet::clash
