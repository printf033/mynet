// 针对 agent 核心模块的单元测试：工具集、OpenAI 消息解析、路径逃逸防护、
// UTF-8 切分、Core 同级 AgentGroup（Connection 直达 + Router/Forwarder 出站）与多 Agent 协作。

#include "agent.hpp"
#include "agentGroup.hpp"
#include "agentModel.hpp"
#include "agentTools.hpp"
#include "agentTypes.hpp"
#include "clash/controller.hpp"
#include "core.hpp"
#include "http/outbound.hpp"
#if defined(MYNET_ENABLE_URING)
#include "proactor.hpp"
#endif

#include <gtest/gtest.h>

namespace mynet::agent
{
    /**
     * @brief 支持预置多轮响应与分块流式回放的单元测试 Mock 模型
     */
    class MockModel final : public Model
    {
    public:
        MockModel() = default;
        explicit MockModel(std::vector<ChatOutcome> script, std::string modelName = "mock-model")
            : script_(std::move(script)), modelName_(std::move(modelName))
        {
        }

        inline void enqueue(ChatOutcome out) { script_.push_back(std::move(out)); }
        inline void setDeltaChunkSize(size_t bytes) noexcept { deltaChunkSize_ = std::max<size_t>(1, bytes); }

        [[nodiscard]] std::string_view name() const noexcept override { return modelName_; }
        [[nodiscard]] size_t calls() const noexcept { return cursor_; }
        [[nodiscard]] const std::vector<std::vector<Message>> &recorded() const noexcept { return recorded_; }
        [[nodiscard]] const std::vector<ChatOptions> &recordedOptions() const noexcept { return recordedOpts_; }

        [[nodiscard]] ChatOutcome chat(const std::vector<Message> &messages,
                                       const std::string &toolsSchemaJson) override
        {
            (void)toolsSchemaJson;
            recorded_.push_back(messages);
            if (cursor_ >= script_.size())
            {
                ChatOutcome err;
                err.error = "MockModel script exhausted";
                return err;
            }
            return script_[cursor_++];
        }

        [[nodiscard]] ChatOutcome chatStream(const std::vector<Message> &messages,
                                             const std::string &toolsSchemaJson,
                                             const ChatOptions &opts,
                                             const DeltaFn &onDelta,
                                             std::stop_token stopToken = {}) override
        {
            recordedOpts_.push_back(opts);
            if (stopToken.stop_requested())
            {
                ChatOutcome out;
                out.error = "request cancelled";
                return out;
            }
            ChatOutcome out = chat(messages, toolsSchemaJson);
            if (onDelta && out.ok() && opts.stream)
            {
                if (!out.reasoning.empty())
                {
                    openai::StreamDelta d;
                    d.reasoning = out.reasoning;
                    onDelta(d);
                }
                for (size_t pos = 0; pos < out.text.size(); pos += deltaChunkSize_)
                {
                    if (stopToken.stop_requested())
                    {
                        ChatOutcome cancelOut;
                        cancelOut.error = "request cancelled";
                        return cancelOut;
                    }
                    openai::StreamDelta d;
                    d.text = out.text.substr(pos, deltaChunkSize_);
                    onDelta(d);
                }
                openai::StreamDelta fin;
                fin.finishReason = out.finishReason;
                fin.usage = out.usage;
                onDelta(fin);
            }
            else if (onDelta && out.ok())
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

    private:
        std::vector<ChatOutcome> script_{};
        std::string modelName_{"mock-model"};
        size_t cursor_{0};
        size_t deltaChunkSize_{8};
        std::vector<std::vector<Message>> recorded_{};
        std::vector<ChatOptions> recordedOpts_{};
    };
} // namespace mynet::agent

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stop_token>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace mynet::agent;

namespace
{
    class AgentTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            root_ = fs::temp_directory_path() / ("mynet_agent_test_" + std::to_string(::getpid()) +
                                                "_" + std::to_string(::rand()));
            std::error_code ec;
            fs::create_directories(root_, ec);
            ASSERT_FALSE(ec) << ec.message();
        }

        void TearDown() override
        {
            std::error_code ec;
            fs::remove_all(root_, ec);
        }

        fs::path root_;
    };

    /// @brief 固定返回错误的模型，用于验证 ChatOutcome.error 经 Agent 传播。
    class ErrorModel final : public Model
    {
    public:
        [[nodiscard]] ChatOutcome chat(const std::vector<Message> &, const std::string &) override
        {
            ChatOutcome out;
            out.error = "boom upstream";
            return out;
        }
    };
} // namespace

TEST_F(AgentTest, MakeToolsHasNineTools)
{
    auto tools = makeTools();
    ASSERT_EQ(tools.size(), 9u);
    const std::vector<std::string> expected = {"read", "write", "edit", "ls",
                                               "grep", "glob", "bash", "todo", "webfetch"};
    for (size_t i = 0; i < expected.size(); ++i)
    {
        ASSERT_NE(tools[i], nullptr);
        EXPECT_EQ(std::string(tools[i]->name()), expected[i]);
    }
    EXPECT_NE(findTool(tools, "bash"), nullptr);
    EXPECT_EQ(findTool(tools, "nonexistent"), nullptr);

    const std::string schema = toolsSchema(tools);
    EXPECT_NE(schema.find("\"read\""), std::string::npos);
    EXPECT_NE(schema.find("\"webfetch\""), std::string::npos);
}

TEST_F(AgentTest, ParseOpenAiMessages)
{
    auto v = mynet::json::Parser(R"({"messages":[
        {"role":"system","content":"你是助手"},
        {"role":"user","content":"hi"},
        {"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a\"}"}}]},
        {"role":"tool","tool_call_id":"c1","name":"read","content":"ok"},
        {"role":"user","content":[{"type":"text","text":"part1"},{"type":"text","text":"part2"}]}
    ]})")
                    .parse();
    ASSERT_TRUE(v.has_value());

    std::string err;
    const auto msgs = parseOpenAiMessages(*v, err);
    ASSERT_TRUE(err.empty());
    ASSERT_EQ(msgs.size(), 5u);

    EXPECT_EQ(msgs[0].role, Role::System);
    EXPECT_EQ(msgs[0].content, "你是助手");
    EXPECT_EQ(msgs[1].role, Role::User);
    EXPECT_EQ(msgs[2].role, Role::Assistant);
    ASSERT_EQ(msgs[2].tool_calls.size(), 1u);
    EXPECT_EQ(msgs[2].tool_calls[0].id, "c1");
    EXPECT_EQ(msgs[2].tool_calls[0].name, "read");
    EXPECT_EQ(msgs[2].tool_calls[0].arguments, R"({"path":"a"})");
    EXPECT_EQ(msgs[3].role, Role::Tool);
    EXPECT_EQ(msgs[3].tool_call_id, "c1");
    EXPECT_EQ(msgs[3].name, "read");
    EXPECT_EQ(msgs[4].content, "part1part2");
}

TEST_F(AgentTest, ParseOpenAiMessagesRejectsMissingArray)
{
    auto v = mynet::json::Parser(R"({"nope":1})").parse();
    ASSERT_TRUE(v.has_value());
    std::string err;
    const auto msgs = parseOpenAiMessages(*v, err);
    EXPECT_TRUE(msgs.empty());
    EXPECT_FALSE(err.empty());
}

TEST_F(AgentTest, SplitUtf8KeepsBoundaries)
{
    const std::string s = "你好世界abc"; // 前 12 字节为 4 个三字节汉字。
    const auto parts = splitUtf8(s, 4);
    for (const auto &p : parts)
    {
        // 每个片段的首字节不能是 UTF-8 连续字节（10xxxxxx），否则说明从字符中间切开。
        EXPECT_FALSE(p.empty() && (static_cast<unsigned char>(p.front()) & 0xC0U) == 0x80U);
    }
    std::string joined;
    for (const auto &p : parts)
    {
        joined.append(p);
    }
    EXPECT_EQ(joined, s);
}

TEST_F(AgentTest, ReadWriteEdit)
{
    ToolCtx ctx;
    ctx.root = root_.string();

    WriteTool write;
    auto w = mynet::json::Parser(R"({"path":"out.txt","content":"hello world"})").parse();
    ASSERT_TRUE(w.has_value());
    ASSERT_TRUE(write.run(*w, ctx).has_value());
    EXPECT_TRUE(fs::exists(root_ / "out.txt"));

    ReadTool read;
    auto r = mynet::json::Parser(R"({"path":"out.txt"})").parse();
    ASSERT_TRUE(r.has_value());
    auto rr = read.run(*r, ctx);
    ASSERT_TRUE(rr.has_value());
    EXPECT_NE(rr->find("hello world"), std::string::npos);

    EditTool edit;
    auto e = mynet::json::Parser(R"({"path":"out.txt","old_string":"world","new_string":"mynet"})").parse();
    ASSERT_TRUE(e.has_value());
    ASSERT_TRUE(edit.run(*e, ctx).has_value());

    std::ifstream in(root_ / "out.txt");
    const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("hello mynet"), std::string::npos);
}

TEST_F(AgentTest, GlobMatches)
{
    ToolCtx ctx;
    ctx.root = root_.string();
    {
        std::ofstream f(root_ / "a.txt");
        f << "x";
    }
    {
        std::ofstream f(root_ / "b.cpp");
        f << "y";
    }

    GlobTool glob;
    auto v = mynet::json::Parser(R"({"pattern":"*.txt"})").parse();
    ASSERT_TRUE(v.has_value());
    auto res = glob.run(*v, ctx);
    ASSERT_TRUE(res.has_value());
    EXPECT_NE(res->find("a.txt"), std::string::npos);
    EXPECT_EQ(res->find("b.cpp"), std::string::npos);
}

TEST_F(AgentTest, GlobPathArgument)
{
    ToolCtx ctx;
    ctx.root = root_.string();
    std::error_code ec;
    fs::create_directories(root_ / "src", ec);
    ASSERT_FALSE(ec) << ec.message();
    {
        std::ofstream f(root_ / "top.txt");
        f << "t";
    }
    {
        std::ofstream f(root_ / "src" / "inner.txt");
        f << "i";
    }

    GlobTool glob;
    // 缺省 path：遍历整个工作区。
    auto all = mynet::json::Parser(R"({"pattern":"**"})").parse();
    ASSERT_TRUE(all.has_value());
    auto allRes = glob.run(*all, ctx);
    ASSERT_TRUE(allRes.has_value());
    EXPECT_NE(allRes->find("top.txt"), std::string::npos);
    EXPECT_NE(allRes->find("src/inner.txt"), std::string::npos);

    // 指定 path=src：只遍历该子目录，输出仍相对工作区根。
    auto sub = mynet::json::Parser(R"({"pattern":"**","path":"src"})").parse();
    ASSERT_TRUE(sub.has_value());
    auto subRes = glob.run(*sub, ctx);
    ASSERT_TRUE(subRes.has_value());
    EXPECT_EQ(subRes->find("top.txt"), std::string::npos);
    EXPECT_NE(subRes->find("src/inner.txt"), std::string::npos);

    // path 越界被拒绝。
    auto esc = mynet::json::Parser(R"({"pattern":"**","path":"../outside"})").parse();
    ASSERT_TRUE(esc.has_value());
    EXPECT_FALSE(glob.run(*esc, ctx).has_value());
}

TEST_F(AgentTest, BashRiskAndBlock)
{
    BashTool bash;
    ToolCtx ctx;
    ctx.root = root_.string();

    ReadTool read;
    auto rv = mynet::json::Parser(R"({"path":"x"})").parse();
    ASSERT_TRUE(rv.has_value());
    EXPECT_EQ(read.risk(*rv), Risk::Low);

    auto high = mynet::json::Parser(R"({"command":"sudo rm -rf /"})").parse();
    ASSERT_TRUE(high.has_value());
    EXPECT_EQ(bash.risk(*high), Risk::High);

    auto med = mynet::json::Parser(R"({"command":"ls -la"})").parse();
    ASSERT_TRUE(med.has_value());
    EXPECT_EQ(bash.risk(*med), Risk::Medium);

    // 提权命令即使绕过 Agent 直接 run 也会被拒绝。
    auto blocked = bash.run(*high, ctx);
    ASSERT_FALSE(blocked.has_value());
    EXPECT_NE(blocked.error().find("refused"), std::string::npos);

    // 普通命令可执行。
    auto echo = mynet::json::Parser(R"({"command":"echo hello-agent"})").parse();
    ASSERT_TRUE(echo.has_value());
    auto er = bash.run(*echo, ctx);
    ASSERT_TRUE(er.has_value());
    EXPECT_NE(er->find("hello-agent"), std::string::npos);
}

TEST_F(AgentTest, OpenAiBuildRequestBody)
{
    std::vector<Message> msgs;
    msgs.push_back(Message::system("sys"));
    msgs.push_back(Message::user("hi \"there\""));
    Message a = Message::assistant("");
    ToolCall tc;
    tc.id = "call_1";
    tc.name = "read";
    tc.arguments = R"({"path":"a.txt"})";
    a.tool_calls.push_back(tc);
    msgs.push_back(std::move(a));
    msgs.push_back(Message::toolResult("call_1", "read", "ok"));

    const std::string body = OpenAiModel::buildRequestBody(msgs, R"([{"type":"function"}])", "test-model");
    auto parsed = mynet::json::Parser(body).parse();
    ASSERT_TRUE(parsed.has_value());

    EXPECT_EQ(std::string(parsed->get("model")->asString("")), "test-model");

    const auto *marr = parsed->get("messages");
    ASSERT_TRUE(marr != nullptr && marr->isArray());
    ASSERT_EQ(marr->asArray().size(), 4u);
    EXPECT_EQ(std::string((*marr)[0]["role"].asString("")), "system");
    EXPECT_EQ(std::string((*marr)[1]["role"].asString("")), "user");
    EXPECT_EQ(std::string((*marr)[1]["content"].asString("")), "hi \"there\"");
    EXPECT_EQ(std::string((*marr)[2]["role"].asString("")), "assistant");
    EXPECT_EQ(std::string((*marr)[3]["role"].asString("")), "tool");
    EXPECT_EQ(std::string((*marr)[3]["tool_call_id"].asString("")), "call_1");
    EXPECT_EQ(std::string((*marr)[3]["name"].asString("")), "read");

    const auto &calls = (*marr)[2]["tool_calls"];
    ASSERT_TRUE(calls.isArray());
    ASSERT_EQ(calls.asArray().size(), 1u);
    EXPECT_EQ(std::string(calls[0]["id"].asString("")), "call_1");
    EXPECT_EQ(std::string(calls[0]["function"]["name"].asString("")), "read");
    EXPECT_EQ(std::string(calls[0]["function"]["arguments"].asString("")), R"({"path":"a.txt"})");

    const auto *tools = parsed->get("tools");
    ASSERT_TRUE(tools != nullptr && tools->isArray());
    EXPECT_EQ(tools->asArray().size(), 1u);
}

TEST_F(AgentTest, OpenAiBuildRequestBodyWithoutTools)
{
    const std::string body = OpenAiModel::buildRequestBody({Message::user("hi")}, "", "m");
    auto parsed = mynet::json::Parser(body).parse();
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->get("tools"), nullptr);
}

TEST_F(AgentTest, OpenAiParseResponseText)
{
    const std::string resp = R"({
        "choices":[{"message":{"role":"assistant","content":"你好","reasoning_content":"想想"}}],
        "usage":{"prompt_tokens":12,"completion_tokens":3}
    })";
    const auto out = OpenAiModel::parseResponse(resp);
    EXPECT_TRUE(out.error.empty());
    EXPECT_EQ(out.text, "你好");
    EXPECT_EQ(out.reasoning, "想想");
    EXPECT_TRUE(out.tool_calls.empty());
    EXPECT_EQ(out.usage.input, 12u);
    EXPECT_EQ(out.usage.output, 3u);
}

TEST_F(AgentTest, OpenAiParseResponseToolCalls)
{
    const std::string resp = R"({
        "choices":[{"message":{"role":"assistant","content":null,"tool_calls":[
            {"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a\"}"}}
        ]}}]
    })";
    const auto out = OpenAiModel::parseResponse(resp);
    EXPECT_TRUE(out.error.empty());
    ASSERT_EQ(out.tool_calls.size(), 1u);
    EXPECT_EQ(out.tool_calls[0].id, "c1");
    EXPECT_EQ(out.tool_calls[0].name, "read");
    EXPECT_EQ(out.tool_calls[0].arguments, R"({"path":"a"})");
}

TEST_F(AgentTest, OpenAiParseResponseErrorAndEmpty)
{
    auto err = OpenAiModel::parseResponse(R"({"error":{"message":"bad key"}})");
    EXPECT_FALSE(err.error.empty());
    EXPECT_NE(err.error.find("bad key"), std::string::npos);

    auto none = OpenAiModel::parseResponse(R"({"choices":[]})");
    EXPECT_FALSE(none.error.empty());

    auto bad = OpenAiModel::parseResponse("not json");
    EXPECT_FALSE(bad.error.empty());
}

TEST_F(AgentTest, ModelErrorPropagatesAsEvent)
{
    ErrorModel model;
    Agent agent(root_.string(), model, makeTools());
    std::vector<AgentEvent> events;
    agent.run({Message::user("hi")}, [&](const AgentEvent &e) { events.push_back(e); });

    bool sawError = false;
    for (const auto &e : events)
    {
        if (e.kind == EventKind::Error)
        {
            sawError = true;
            EXPECT_EQ(e.output, "boom upstream");
        }
    }
    EXPECT_TRUE(sawError);
    EXPECT_EQ(agent.finalText(), "boom upstream");
}

TEST_F(AgentTest, WebfetchSsrGuardRejectsPrivateHosts)
{
    using mynet::agent::detail::ssrfCheckUrl;
    // 数字 IP 与 localhost 均在本地解析，不依赖外部网络。
    EXPECT_FALSE(ssrfCheckUrl("http://127.0.0.1/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://localhost/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://169.254.169.254/latest/meta-data/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://10.0.0.1/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://172.16.0.1/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://192.168.1.1/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://100.64.0.1/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://[::1]/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://[fc00::1]/").has_value());
    EXPECT_FALSE(ssrfCheckUrl("http://[fe80::1]/").has_value());

    // 公网数字 IP 放行（只解析不连接，稳定）。
    EXPECT_TRUE(ssrfCheckUrl("https://8.8.8.8/").has_value());
    EXPECT_TRUE(ssrfCheckUrl("https://1.1.1.1/").has_value());
}

TEST_F(AgentTest, WebfetchToolBlocksPrivateHosts)
{
    ToolCtx ctx;
    ctx.root = root_.string();
    WebfetchTool wf;
    auto v = mynet::json::Parser(R"({"url":"http://127.0.0.1:1/"})").parse();
    ASSERT_TRUE(v.has_value());
    auto r = wf.run(*v, ctx);
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().find("private"), std::string::npos);
}

TEST_F(AgentTest, OpenAiSseDecoderHandlesUtf8SplitAndUsage)
{
    using namespace mynet::openai;
    std::vector<StreamDelta> deltas;
    SseDecoder dec;
    std::string sseErr;
    auto onEvent = [&](std::string_view evJson) { deltas.push_back(parseSseChunkJson(evJson)); };

    // 把多字节 UTF-8 中文事件切在任意字节边界逐段喂入
    const std::string raw =
        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"思考\"}}]}\n\n"
        "data: {\"choices\":[{\"delta\":{\"content\":\"你好世界\"}}]}\n\n"
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"a\"}}]}}]}\n\n"
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\".txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":80},\"completion_tokens_details\":{\"reasoning_tokens\":12}}}\n\n"
        "data: [DONE]\n\n";

    for (size_t i = 0; i < raw.size(); i += 7)
    {
        ASSERT_TRUE(dec.feed(std::string_view(raw).substr(i, std::min<size_t>(7, raw.size() - i)), onEvent, sseErr))
            << sseErr;
    }
    ASSERT_TRUE(dec.finish(onEvent, sseErr)) << sseErr;
    EXPECT_TRUE(dec.isDone());
    StreamAccumulator acc;
    for (const auto &d : deltas)
    {
        acc.push(d);
    }
    const auto out = acc.finalize(200);
    EXPECT_TRUE(out.ok());
    EXPECT_EQ(out.reasoning, "思考");
    EXPECT_EQ(out.text, "你好世界");
    EXPECT_EQ(out.finishReason, "tool_calls");
    EXPECT_EQ(out.usage.input, 100u);
    EXPECT_EQ(out.usage.output, 20u);
    EXPECT_EQ(out.usage.cachedInput, 80u);
    EXPECT_EQ(out.usage.reasoning, 12u);
    ASSERT_EQ(out.toolCalls.size(), 1u);
    EXPECT_EQ(out.toolCalls[0].id, "c1");
    EXPECT_EQ(out.toolCalls[0].name, "read");
    EXPECT_EQ(out.toolCalls[0].arguments, R"({"path":"a.txt"})");
}

TEST_F(AgentTest, OpenAiFallbackToolCallParsers)
{
    using namespace mynet::openai;
    const std::string txt1 =
        "Let me inspect.\n[TOOL_CALL]{\"name\":\"ls\",\"arguments\":{\"path\":\".\"}}[/TOOL_CALL]\nDone.";
    auto fb1 = parseFallbackToolCalls(txt1);
    ASSERT_EQ(fb1.toolCalls.size(), 1u);
    EXPECT_EQ(fb1.toolCalls[0].name, "ls");
    EXPECT_NE(fb1.cleanText.find("Let me inspect."), std::string::npos);

    const std::string txt2 =
        "Checking\n<invoke name=\"read\">\n<parameter name=\"path\">main.cpp</parameter>\n</invoke>";
    auto fb2 = parseFallbackToolCalls(txt2);
    ASSERT_EQ(fb2.toolCalls.size(), 1u);
    EXPECT_EQ(fb2.toolCalls[0].name, "read");
    EXPECT_NE(fb2.toolCalls[0].arguments.find("main.cpp"), std::string::npos);
}

TEST_F(AgentTest, PrefixStabilityAndRepeatToolGuard)
{
    PrefixStabilityManager psm;
    auto c1 = psm.check("sys-a", "[tools-1]");
    EXPECT_EQ(c1.status, PrefixStatus::Pinned);

    auto c2 = psm.check("sys-a", "[tools-1]");
    EXPECT_EQ(c2.status, PrefixStatus::Stable);

    auto c3 = psm.check("sys-a", "[tools-2]");
    EXPECT_EQ(c3.status, PrefixStatus::Drift);
    EXPECT_FALSE(c3.systemChanged);
    EXPECT_TRUE(c3.toolsChanged);

    auto c4 = psm.repin("sys-a", "[tools-2]", "updated");
    EXPECT_EQ(c4.status, PrefixStatus::Repinned);

    RepeatToolGuard guard({3, 5});
    EXPECT_FALSE(guard.observe("read", R"({"path":"a","limit":10})").has_value());
    EXPECT_FALSE(guard.observe("read", R"({"limit":10,"path":"a"})").has_value());
    auto r3 = guard.observe("read", R"( { "path" : "a" , "limit" : 10 } )");
    ASSERT_TRUE(r3.has_value());
    EXPECT_FALSE(guard.observe("read", R"({"path":"a","limit":10})").has_value());
    auto r5 = guard.observe("read", R"({"path":"a","limit":10})");
    ASSERT_TRUE(r5.has_value());
    EXPECT_NE(r5->find("5"), std::string::npos);

    guard.onUserMessage();
    EXPECT_FALSE(guard.observe("read", R"({"path":"a","limit":10})").has_value());
}

TEST_F(AgentTest, CompactorBalancedCutsAndOverflowRecovery)
{
    std::vector<Message> msgs;
    msgs.push_back(Message::system("sys"));
    msgs.push_back(Message::user("step 1"));
    msgs.push_back(Message::assistant("ok 1"));
    msgs.push_back(Message::user("step 2"));
    msgs.push_back(Message::assistant("", {ToolCall{"t1", "read", R"({"path":"a"})"},
                                           ToolCall{"t2", "read", R"({"path":"b"})"}}));
    msgs.push_back(Message::toolResult("t1", "read", std::string(1500, 'x')));
    msgs.push_back(Message::toolResult("t2", "read", std::string(1500, 'y')));
    msgs.push_back(Message::user("step 3"));
    msgs.push_back(Message::assistant("ok 3"));

    const auto balanced = Compactor::computeBalancedCuts(msgs);
    ASSERT_EQ(balanced.size(), msgs.size() + 1);
    EXPECT_TRUE(balanced[4]);
    EXPECT_FALSE(balanced[5]); // assistant 带 2 个 tool_calls 后未配对禁止切分
    EXPECT_FALSE(balanced[6]); // 只回了 1 个 tool_result 仍未配对禁止切分
    EXPECT_TRUE(balanced[7]);  // 2 个 tool_result 全部配对后才允许切分

    // 测试上下文溢出错误自动压缩恢复
    class OverflowOnceModel final : public Model
    {
    public:
        int attempts{0};
        ChatOutcome chat(const std::vector<Message> &m, const std::string &) override
        {
            ++attempts;
            if (attempts == 1)
            {
                ChatOutcome err;
                err.httpStatus = 400;
                err.error = "This model's maximum context length exceeded";
                return err;
            }
            EXPECT_LT(m.size(), 9u);
            ChatOutcome ok;
            ok.text = "recovered-after-compaction";
            ok.finishReason = "stop";
            return ok;
        }
    } model;

    AgentConfig cfg;
    cfg.keepRecentMessages = 2;
    Agent agent(root_.string(), model, makeTools(), cfg);
    std::vector<AgentEvent> evs;
    ASSERT_TRUE(agent.run(msgs, [&](const AgentEvent &e) { evs.push_back(e); }));
    EXPECT_EQ(model.attempts, 2);
    EXPECT_EQ(agent.finalText(), "recovered-after-compaction");
    bool sawCompact = false;
    for (const auto &e : evs)
    {
        if (e.kind == EventKind::Compaction)
            sawCompact = true;
    }
    EXPECT_TRUE(sawCompact);
}

TEST_F(AgentTest, ParallelToolBatchPreservesOrderAndApprovalGate)
{
    {
        std::ofstream f1(root_ / "p1.txt");
        f1 << "alpha";
        std::ofstream f2(root_ / "p2.txt");
        f2 << "beta";
    }

    MockModel model;
    ChatOutcome turn1;
    turn1.tool_calls = {
        ToolCall{"c1", "read", R"({"path":"p1.txt"})"},
        ToolCall{"c2", "read", R"({"path":"p2.txt"})"},
        ToolCall{"c3", "write", R"({"path":"p3.txt","content":"gamma"})"},
        ToolCall{"c4", "read", R"({"path":"p3.txt"})"},
    };
    ChatOutcome turn2;
    turn2.text = "batch-complete";
    turn2.finishReason = "stop";
    model.enqueue(turn1);
    model.enqueue(turn2);

    AgentConfig cfg;
    cfg.autoApprove = false;
    int approvalPrompts = 0;
    ApproveFn approve = [&](const ApprovalRequest &req) -> ApprovalDecision
    {
        ++approvalPrompts;
        EXPECT_EQ(req.tool, "write");
        return ApprovalDecision::AllowSession;
    };

    Agent agent(root_.string(), model, makeTools(), cfg, approve);
    agent.steer(Message::user("stay concise", MessageSource::User));
    agent.followup(Message::user("final check", MessageSource::User));

    ChatOutcome turn3;
    turn3.text = "followup-complete";
    turn3.finishReason = "stop";
    model.enqueue(turn3);

    std::vector<std::string> toolOrder;
    ASSERT_TRUE(agent.run({Message::user("go")}, [&](const AgentEvent &e)
                          {
                              if (e.kind == EventKind::ToolResult)
                                  toolOrder.push_back(e.id);
                          }));

    EXPECT_EQ(approvalPrompts, 1);
    ASSERT_EQ(toolOrder.size(), 4u);
    EXPECT_EQ(toolOrder[0], "c1");
    EXPECT_EQ(toolOrder[1], "c2");
    EXPECT_EQ(toolOrder[2], "c3");
    EXPECT_EQ(toolOrder[3], "c4");
    EXPECT_EQ(agent.finalText(), "followup-complete");
    EXPECT_TRUE(std::filesystem::exists(root_ / "p3.txt"));
}

TEST_F(AgentTest, BashScrubsSensitiveEnvAndSupportsCancel)
{
    EXPECT_TRUE(mynet::agent::safety::isSensitiveEnvName("OPENAI_API_KEY"));
    EXPECT_TRUE(mynet::agent::safety::isSensitiveEnvName("MY_SECRET_TOKEN"));
    EXPECT_FALSE(mynet::agent::safety::isSensitiveEnvName("PATH"));

    std::stop_source stopSrc;
    std::jthread killer([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        stopSrc.request_stop();
    });
    const auto t0 = std::chrono::steady_clock::now();
    auto res = mynet::agent::safety::runShellCommand("sleep 10", root_.string(), 5000, 4096, stopSrc.get_token());
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
    ASSERT_FALSE(res.has_value());
    EXPECT_NE(res.error().find("cancelled"), std::string::npos);
    EXPECT_LT(elapsed, 2000);
}

TEST_F(AgentTest, SessionJsonlPersistenceRoundTrip)
{
    Session s(root_.string(), "gpt-4o-mini", "sess-42");
    s.totals.input = 50;
    s.totals.output = 12;
    s.messages.push_back(Message::user("read x"));
    s.messages.push_back(Message::assistant("ok", {ToolCall{"c1", "read", R"({"path":"x"})"}}));
    s.messages.push_back(Message::toolResult("c1", "read", "1| hi"));
    s.messages.push_back(Message::assistant("done"));

    const auto path = root_ / "session.jsonl";
    ASSERT_TRUE(s.saveJsonl(path));
    auto loaded = Session::loadJsonl(path);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->meta.id, "sess-42");
    EXPECT_EQ(loaded->totals.input, 50u);
    EXPECT_EQ(loaded->totals.output, 12u);
    ASSERT_EQ(loaded->messages.size(), 4u);
    EXPECT_EQ(loaded->messages[1].tool_calls.size(), 1u);
    EXPECT_EQ(loaded->messages[2].tool_call_id, "c1");
}

TEST_F(AgentTest, EndToEndCoreOpenAiProtocolAndAgentLoopback)
{
    {
        std::ofstream f(root_ / "secret_note.txt");
        f << "mynet-openai-e2e-ok";
    }

    mynet::MynetConfig cfg;
    mynet::InboundConfig upCfg;
    upCfg.tag = "openai-up";
    upCfg.protocol = "openai";
    upCfg.host = "127.0.0.1";
    upCfg.port = 0;
    upCfg.password = "sk-upstream";
    cfg.inbounds.push_back(upCfg);

    mynet::InboundConfig agCfg;
    agCfg.tag = "openai-agent";
    agCfg.protocol = "openai";
    agCfg.host = "127.0.0.1";
    agCfg.port = 0;
    agCfg.password = "sk-agent";
    cfg.inbounds.push_back(agCfg);

    mynet::Core<> core(cfg);
    ASSERT_TRUE(core.start().has_value());
    ASSERT_EQ(core.acceptors().acceptors().size(), 2u);

    std::shared_ptr<mynet::AcceptorOpenAi> upAcc;
    std::shared_ptr<mynet::AcceptorOpenAi> agAcc;
    for (const auto &acc : core.acceptors().acceptors())
    {
        if (acc->tag() == "openai-up")
            upAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
        else if (acc->tag() == "openai-agent")
            agAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
    }
    ASSERT_NE(upAcc, nullptr);
    ASSERT_NE(agAcc, nullptr);
    const uint16_t upPort = upAcc->port();
    const uint16_t agPort = agAcc->port();
    ASSERT_GT(upPort, 0u);
    ASSERT_GT(agPort, 0u);

    // 模拟上游 OpenAI 兼容服务端：首轮触发 read 工具，二轮返回流式/非流式总结
    std::atomic<int> upTurn{0};
    upAcc->setModels({"mock-upstream-gpt"});
    upAcc->setOnChatRequest([&](const mynet::openai::ChatCompletionRequest &req, mynet::handler::OpenAiResponseSink sink)
                            {
                                bool hasToolResult = false;
                                for (const auto &m : req.messages)
                                {
                                    if (m.role == mynet::openai::Role::Tool &&
                                        m.content.find("mynet-openai-e2e-ok") != std::string::npos)
                                    {
                                        hasToolResult = true;
                                    }
                                }
                                const int turn = ++upTurn;
                                (void)turn;
                                if (req.stream)
                                {
                                    sink.beginSseStream();
                                    if (!hasToolResult)
                                    {
                                        const std::string delta =
                                            R"({"tool_calls":[{"index":0,"id":"call_e2e_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"secret_note.txt\"}"}}]})";
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "up-1", req.model, "1", delta, "tool_calls"));
                                    }
                                    else
                                    {
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "up-2", req.model, "1",
                                            R"({"reasoning_content":"read verified"})", ""));
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "up-2", req.model, "1",
                                            R"({"content":"Verified: mynet-openai-e2e-ok"})", ""));
                                        mynet::openai::Usage u{10, 5, 4, 0, 2};
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "up-2", req.model, "1", "{}", "stop", u));
                                    }
                                    sink.endSseStream();
                                }
                                else
                                {
                                    mynet::openai::Usage u{8, 4, 0, 0, 0};
                                    sink.sendJson(200, "OK",
                                                  mynet::openai::renderCompletionJson(
                                                      "up-sync", req.model, "1", "sync-ok", u));
                                }
                            });

    // 装配下游一等 Agent 入站网关（复用 DialerOpenAi 访问上游）
    auto rt = std::make_shared<mynet::agent::AgentRuntime>();
    rt->workspace = root_.string();
    rt->apiKey = "sk-agent";
    rt->modelName = "mynet-agent";
    rt->agentConfig.modelTimeoutMs = 3000;
    auto upDialerRes = mynet::DialerOpenAi::fromUrl(
        "upstream", "http://127.0.0.1:" + std::to_string(upPort) + "/v1", "sk-upstream", "mock-upstream-gpt");
    ASSERT_TRUE(upDialerRes.has_value());
    rt->dialer = *upDialerRes;
    agAcc->setModels({"mynet-agent"});
    agAcc->setOnChatRequest(mynet::agent::makeAgentChatHandler(rt));
    agAcc->setContextWindowProvider(
        [rt](std::string_view) -> size_t
        {
            return rt->agentConfig.maxContextTokens;
        });

    core.engine().loop().runAfter(std::chrono::milliseconds(5000), [&]() { core.quit(); });

    std::string streamedText;
    mynet::openai::ChatCompletionOutcome streamOut;
    int unauthorizedStatus = 0;
    mynet::agent::detail::WebFetchResponse modelsResp;

    std::thread clientThread([&]()
                             {
                                 std::this_thread::sleep_for(std::chrono::milliseconds(20));

                                 // 1. 验证 GET /v1/models 复用 HttpClient
                                 mynet::agent::detail::WebFetchRequestOptions mOpts;
                                 mOpts.url = "http://127.0.0.1:" + std::to_string(agPort) + "/v1/models";
                                 mOpts.headers = {{"Authorization", "Bearer sk-agent"}};
                                 mOpts.timeout = std::chrono::seconds(3);
                                 modelsResp = mynet::agent::detail::WebFetchClient::request(mOpts);

                                 // 2. 验证错误 API key 被 Bearer 鉴权拦截返回 401
                                 auto badDialer = mynet::DialerOpenAi::fromUrl(
                                     "bad", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "wrong-key",
                                     "mynet-agent");
                                 if (badDialer)
                                 {
                                     mynet::openai::ChatCompletionRequest req;
                                     req.messages = {mynet::openai::ChatMessage::user("hi")};
                                     auto bo = (*badDialer)->dialChat(req, nullptr, {}, std::chrono::seconds(3));
                                     unauthorizedStatus = bo.httpStatus;
                                 }

                                 // 3. 端到端流式 Agent 调用：DialerOpenAi -> AcceptorOpenAi(Agent) -> ReadTool -> DialerOpenAi -> AcceptorOpenAi(MockLLM)
                                 auto cliDialer = mynet::DialerOpenAi::fromUrl(
                                     "cli", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "sk-agent",
                                     "mynet-agent");
                                 if (cliDialer)
                                 {
                                     mynet::openai::ChatCompletionRequest req;
                                     req.stream = true;
                                     req.messages = {mynet::openai::ChatMessage::user("inspect secret_note.txt")};
                                     streamOut = (*cliDialer)->dialChat(
                                         req,
                                         [&](const mynet::openai::StreamDelta &d) { streamedText.append(d.text); },
                                         {},
                                         std::chrono::seconds(3));
                                 }

                                 core.quit();
                             });

    ASSERT_TRUE(core.run().has_value());
    clientThread.join();
    rt->shutdown();
    core.stop();

    EXPECT_TRUE(modelsResp.ok());
    EXPECT_NE(modelsResp.body.find("mynet-agent"), std::string::npos);
    EXPECT_NE(modelsResp.body.find("\"context_window\":64000"), std::string::npos);
    EXPECT_EQ(unauthorizedStatus, 401);
    EXPECT_TRUE(streamOut.ok()) << streamOut.error;
    EXPECT_EQ(streamOut.text, "Verified: mynet-openai-e2e-ok");
    EXPECT_EQ(streamedText, "Verified: mynet-openai-e2e-ok");
}

TEST_F(AgentTest, CoreConnectionDirectToAgentAndForwarderOutbound)
{
    mynet::MynetConfig cfg;

    mynet::InboundConfig upCfg;
    upCfg.tag = "llm-up";
    upCfg.protocol = "openai";
    upCfg.host = "127.0.0.1";
    upCfg.port = 0;
    upCfg.password = "sk-up";
    cfg.inbounds.push_back(upCfg);

    mynet::InboundConfig agCfg;
    agCfg.tag = "ai-kernel-in";
    agCfg.protocol = "openai";
    agCfg.host = "127.0.0.1";
    agCfg.port = 0;
    agCfg.password = "sk-kernel";
    cfg.inbounds.push_back(agCfg);

    mynet::Core<> core(cfg);
    auto controller = std::make_shared<mynet::clash::Controller<>>(&core);
    core.acceptors().registerAcceptor(std::make_shared<mynet::clash::AcceptorController<>>(
        controller, "127.0.0.1", 0));
    ASSERT_TRUE(core.start().has_value());

    std::shared_ptr<mynet::AcceptorOpenAi> upAcc;
    std::shared_ptr<mynet::AcceptorOpenAi> agAcc;
    std::shared_ptr<mynet::clash::AcceptorController<>> controllerAcc;
    for (const auto &acc : core.acceptors().acceptors())
    {
        if (acc->tag() == "llm-up")
            upAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
        else if (acc->tag() == "ai-kernel-in")
            agAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
        else if (acc->tag() == "controller")
            controllerAcc = std::dynamic_pointer_cast<mynet::clash::AcceptorController<>>(acc);
    }
    ASSERT_NE(upAcc, nullptr);
    ASSERT_NE(agAcc, nullptr);
    ASSERT_NE(controllerAcc, nullptr);
    const uint16_t upPort = upAcc->port();
    const uint16_t agPort = agAcc->port();

    // 不再需要在 Router 中添加虚拟 "agent" 规则：ai-kernel-in 在 Connection 阶段直达核内 AgentGroup！
    agAcc->setModels({"mynet-ai-core"});

    // 上游 Mock LLM：第 1 轮调用 kernel_router(add_rule) + kernel_network(sessions)，第 2 轮返回最终确认文本
    upAcc->setOnChatRequest([](const mynet::openai::ChatCompletionRequest &req, mynet::handler::OpenAiResponseSink sink)
                            {
                                bool hasRouterAck = false;
                                for (const auto &m : req.messages)
                                {
                                    if (m.role == mynet::openai::Role::Tool &&
                                        m.content.find("added route rule") != std::string::npos)
                                    {
                                        hasRouterAck = true;
                                    }
                                }
                                if (req.stream)
                                {
                                    sink.beginSseStream();
                                    if (!hasRouterAck)
                                    {
                                        const std::string delta =
                                            R"({"tool_calls":[{"index":0,"id":"k1","type":"function","function":{"name":"kernel_router","arguments":"{\"action\":\"add_rule\",\"outbound\":\"block\",\"domain\":\"ads.internal.test\"}"}},{"index":1,"id":"k2","type":"function","function":{"name":"kernel_network","arguments":"{\"action\":\"sessions\"}"}}]})";
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "k-1", req.model, "1", delta, "tool_calls"));
                                    }
                                    else
                                    {
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "k-2", req.model, "1", R"({"content":"Kernel rule applied via Router peer"})",
                                            ""));
                                        mynet::openai::Usage u{18, 7, 0, 0, 0};
                                        sink.sendSseData(mynet::openai::renderChunkJson(
                                            "k-2", req.model, "1", "{}", "stop", u));
                                    }
                                    sink.endSseStream();
                                }
                                else
                                {
                                    sink.sendJson(200, "OK",
                                                  mynet::openai::renderCompletionJson(
                                                      "k-sync", req.model, "1", "Kernel sync ok", {10, 4, 0, 0, 0}));
                                }
                            });

    auto upDialer = mynet::DialerOpenAi::fromUrl(
        "up-llm", "http://127.0.0.1:" + std::to_string(upPort) + "/v1", "sk-up", "mock-up");
    ASSERT_TRUE(upDialer.has_value());

    // 将 DialerOpenAi 挂载到 Core 核内持有的 AgentGroup 默认成员（对外请求经由 Router + ForwarderStreamSession）
    core.agentRuntime()->workspace = root_.string();
    core.agentRuntime()->modelName = "mynet-ai-core";
    core.agentRuntime()->dialer = *upDialer;
    core.agentRuntime()->agentConfig.modelTimeoutMs = 3000;

    // 同时开启 Clash Controller API 校验可视化遥测
    const uint16_t clashPort = controllerAcc->port();
    ASSERT_GT(clashPort, 0u);

    core.engine().loop().runAfter(std::chrono::milliseconds(6000), [&]() { core.quit(); });

    mynet::openai::ChatCompletionOutcome streamOut;
    std::string streamed;
    mynet::agent::detail::WebFetchResponse agentsResp;
    mynet::agent::detail::WebFetchResponse sessionsResp;
    mynet::agent::detail::WebFetchResponse eventsResp;
    mynet::agent::detail::WebFetchResponse connsResp;

    std::thread clientThread([&]()
                             {
                                 std::this_thread::sleep_for(std::chrono::milliseconds(20));

                                 auto cli = mynet::DialerOpenAi::fromUrl(
                                     "cli", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "sk-kernel",
                                     "mynet-ai-core");
                                 if (cli)
                                 {
                                     mynet::openai::ChatCompletionRequest req;
                                     req.stream = true;
                                     req.messages = {mynet::openai::ChatMessage::user("block ads.internal.test")};
                                     streamOut = (*cli)->dialChat(
                                         req, [&](const mynet::openai::StreamDelta &d) { streamed.append(d.text); }, {},
                                         std::chrono::seconds(4));
                                 }

                                 auto fetchClash = [&](std::string path)
                                 {
                                     mynet::agent::detail::WebFetchRequestOptions opts;
                                     opts.url = "http://127.0.0.1:" + std::to_string(clashPort) + path;
                                     opts.timeout = std::chrono::seconds(2);
                                     return mynet::agent::detail::WebFetchClient::request(opts);
                                 };
                                 agentsResp = fetchClash("/agents");
                                 sessionsResp = fetchClash("/agent/sessions");
                                 eventsResp = fetchClash("/agent/events?stream=true&once=true");
                                 connsResp = fetchClash("/connections");

                                 core.quit();
                             });

    ASSERT_TRUE(core.run().has_value());
    clientThread.join();

    EXPECT_TRUE(streamOut.ok()) << streamOut.error;
    EXPECT_EQ(streamOut.text, "Kernel rule applied via Router peer");
    EXPECT_EQ(streamed, "Kernel rule applied via Router peer");

    // Agent 链路直接复用 Connection，不经过 Forwarder 转发
    EXPECT_EQ(core.forwarder()->totalBytesUp(), 0u);
    EXPECT_EQ(core.forwarder()->totalBytesDown(), 0u);

    // 验证核内 Agent 通过 kernel_router 真实修改了 Router，使 ads.internal.test 命中 block
    mynet::RouteContext testCtx;
    testCtx.network = mynet::NetworkType::TCP;
    testCtx.target = mynet::Address::fromDomain("ads.internal.test", 443);
    EXPECT_EQ(core.router().match(testCtx), "block");

    // 验证 Clash 控制平面能够检索到 AgentGroup 成员、运行记录、工具事件与连接汇总
    EXPECT_TRUE(agentsResp.ok()) << agentsResp.error;
    EXPECT_NE(agentsResp.body.find("\"id\":\"default\""), std::string::npos);
    EXPECT_TRUE(sessionsResp.ok()) << sessionsResp.error;
    EXPECT_NE(sessionsResp.body.find("\"status\":\"completed\""), std::string::npos);
    EXPECT_TRUE(eventsResp.ok()) << eventsResp.error;
    EXPECT_NE(eventsResp.body.find("\"kernel_router\""), std::string::npos);
    EXPECT_NE(eventsResp.body.find("\"kernel_network\""), std::string::npos);
    EXPECT_TRUE(connsResp.ok()) << connsResp.error;
    EXPECT_NE(connsResp.body.find("\"downloadTotal\":"), std::string::npos);

    core.stop();
}

TEST_F(AgentTest, CoreAgentGroupMultiAgentCollaboration)
{
    mynet::MynetConfig cfg;
    mynet::InboundConfig agCfg;
    agCfg.tag = "team-in";
    agCfg.protocol = "openai";
    agCfg.host = "127.0.0.1";
    agCfg.port = 0;
    cfg.inbounds.push_back(agCfg);

    mynet::Core<> core(cfg);
    ASSERT_TRUE(core.start().has_value());

    const uint16_t agPort = core.acceptors().acceptors().front()->port();

    // 默认 coordinator Agent：第 1 轮向 router-ops 发消息 + delegate，第 2 轮汇总结论返回
    auto coordModel = std::make_shared<MockModel>();
    ChatOutcome c1;
    c1.tool_calls = {
        ToolCall{.id = "m1",
                 .name = "agent_team",
                 .arguments = R"({"action":"send_message","to":"router-ops","content":"priority:high"})"},
        ToolCall{.id = "d1",
                 .name = "agent_team",
                 .arguments = R"({"action":"delegate","target_agent":"router-ops","task":"add block rule for tracker.local"})"},
    };
    ChatOutcome c2;
    c2.text = "coordinator verified delegation";
    c2.finishReason = "stop";
    coordModel->enqueue(c1);
    coordModel->enqueue(c2);

    core.agentRuntime()->workspace = root_.string();
    core.agentRuntime()->role = "coordinator";
    core.agentRuntime()->modelName = "coord-agent";
    core.agentRuntime()->customModel = coordModel;

    // 专职 router-ops Agent：先读邮箱，再调用 kernel_router 添加规则并返回确认
    auto opsModel = std::make_shared<MockModel>();
    ChatOutcome o1;
    o1.tool_calls = {
        ToolCall{.id = "r1", .name = "agent_team", .arguments = R"({"action":"read_messages"})"},
        ToolCall{.id = "k1",
                 .name = "kernel_router",
                 .arguments = R"({"action":"add_rule","outbound":"block","domain":"tracker.local"})"},
    };
    ChatOutcome o2;
    o2.text = "router-ops blocked tracker.local";
    o2.finishReason = "stop";
    opsModel->enqueue(o1);
    opsModel->enqueue(o2);

    auto opsRt = std::make_shared<AgentRuntime>();
    opsRt->id = "router-ops";
    opsRt->role = "routing";
    opsRt->workspace = root_.string();
    opsRt->modelName = "router-ops";
    opsRt->customModel = opsModel;
    core.agents().registerAgent(opsRt);

    core.engine().loop().runAfter(std::chrono::milliseconds(5000), [&]() { core.quit(); });

    mynet::openai::ChatCompletionOutcome out;
    std::thread cli([&]()
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        auto c = mynet::DialerOpenAi::fromUrl(
                            "cli", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "", "coord-agent");
                        if (c)
                        {
                            mynet::openai::ChatCompletionRequest req;
                            req.stream = false;
                            req.messages = {mynet::openai::ChatMessage::user("block tracker.local via team")};
                            out = (*c)->dialChat(req, nullptr, {}, std::chrono::seconds(4));
                        }
                        core.quit();
                    });

    ASSERT_TRUE(core.run().has_value());
    cli.join();
    core.stop();

    EXPECT_TRUE(out.ok()) << out.error;
    EXPECT_EQ(out.text, "coordinator verified delegation");

    mynet::RouteContext ctx;
    ctx.network = mynet::NetworkType::TCP;
    ctx.target = mynet::Address::fromDomain("tracker.local", 443);
    EXPECT_EQ(core.router().match(ctx), "block");

    // 组级遥测中同时记录了 default 与 router-ops 的运行轨迹
    const std::string runsJson = core.agents().snapshotRunsJson();
    EXPECT_NE(runsJson.find("\"agentId\":\"default\""), std::string::npos);
    EXPECT_NE(runsJson.find("\"agentId\":\"router-ops\""), std::string::npos);
}

TEST_F(AgentTest, CoreAgentFallbackToRouterAndRespectsOutboundPolicy)
{
    mynet::MynetConfig cfg;
    mynet::InboundConfig upCfg;
    upCfg.tag = "up-direct";
    upCfg.protocol = "openai";
    upCfg.host = "127.0.0.1";
    upCfg.port = 0;
    cfg.inbounds.push_back(upCfg);

    mynet::InboundConfig agCfg;
    agCfg.tag = "fallback-in";
    agCfg.protocol = "openai";
    agCfg.host = "127.0.0.1";
    agCfg.port = 0;
    cfg.inbounds.push_back(agCfg);

    // 1. 当 Agent 禁用时，入站 OpenAI 请求按原 Router -> Forwarder 路由转发到上游
    cfg.agent.enabled = false;
    mynet::Core<> core(cfg);
    ASSERT_TRUE(core.start().has_value());

    std::shared_ptr<mynet::AcceptorOpenAi> upAcc;
    std::shared_ptr<mynet::AcceptorOpenAi> agAcc;
    for (const auto &acc : core.acceptors().acceptors())
    {
        if (acc->tag() == "up-direct")
            upAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
        else if (acc->tag() == "fallback-in")
            agAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
    }
    ASSERT_NE(upAcc, nullptr);
    ASSERT_NE(agAcc, nullptr);

    const uint16_t upPort = upAcc->port();
    const uint16_t agPort = agAcc->port();
    agAcc->setForwardTarget(mynet::Address::fromHostPort("127.0.0.1", upPort));

    upAcc->setOnChatRequest([](const mynet::openai::ChatCompletionRequest &req, mynet::handler::OpenAiResponseSink sink)
                            {
                                sink.sendJson(200, "OK",
                                              mynet::openai::renderCompletionJson(
                                                  "fb-1", req.model, "1", "routed-when-no-agent", {5, 3, 0, 0, 0}));
                            });

    core.engine().loop().runAfter(std::chrono::milliseconds(5000), [&]() { core.quit(); });

    mynet::openai::ChatCompletionOutcome fbOut;
    std::thread cli([&]()
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        auto c = mynet::DialerOpenAi::fromUrl(
                            "cli", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "", "m");
                        if (c)
                        {
                            mynet::openai::ChatCompletionRequest req;
                            req.stream = false;
                            req.messages = {mynet::openai::ChatMessage::user("ping fallback")};
                            fbOut = (*c)->dialChat(req, nullptr, {}, std::chrono::seconds(3));
                        }
                        core.quit();
                    });

    ASSERT_TRUE(core.run().has_value());
    cli.join();
    core.stop();

    EXPECT_TRUE(fbOut.ok()) << fbOut.error;
    EXPECT_EQ(fbOut.text, "routed-when-no-agent");
    EXPECT_GT(core.forwarder()->totalBytesUp(), 0u);
    EXPECT_GT(core.forwarder()->totalBytesDown(), 0u);

    // 2. 验证 Agent 启用时，对外请求若被 Router block 规则命中会被阻断
    cfg.agent.enabled = true;
    mynet::Core<> core2(cfg);
    ASSERT_TRUE(core2.start().has_value());
    uint16_t agPort2 = 0;
    for (const auto &acc : core2.acceptors().acceptors())
    {
        if (acc->tag() == "fallback-in")
            agPort2 = acc->port();
    }
    auto dlBlocked = mynet::DialerOpenAi::fromUrl("blk", "http://127.0.0.1:" + std::to_string(upPort) + "/v1", "", "m");
    ASSERT_TRUE(dlBlocked.has_value());
    core2.agentRuntime()->workspace = root_.string();
    core2.agentRuntime()->dialer = *dlBlocked;
    core2.router().addRule(mynet::RouteRule::to("block").fromInbound("agent").port(upPort));

    core2.engine().loop().runAfter(std::chrono::milliseconds(5000), [&]() { core2.quit(); });

    mynet::openai::ChatCompletionOutcome blkOut;
    std::thread cli2([&]()
                     {
                         std::this_thread::sleep_for(std::chrono::milliseconds(20));
                         auto c = mynet::DialerOpenAi::fromUrl(
                             "cli2", "http://127.0.0.1:" + std::to_string(agPort2) + "/v1", "", "mynet-agent");
                         if (c)
                         {
                             mynet::openai::ChatCompletionRequest req;
                             req.stream = false;
                             req.messages = {mynet::openai::ChatMessage::user("try blocked outbound")};
                             blkOut = (*c)->dialChat(req, nullptr, {}, std::chrono::seconds(3));
                         }
                         core2.quit();
                     });

    ASSERT_TRUE(core2.run().has_value());
    cli2.join();
    core2.stop();

    EXPECT_FALSE(blkOut.ok());
    EXPECT_NE(blkOut.error.find("blocked by Core Router"), std::string::npos);
}

#if defined(MYNET_ENABLE_URING)
TEST_F(AgentTest, CoreProactorAgentOpenAiReuseIfAvailable)
{
    mynet::Proactor<> probe;
    EXPECT_TRUE(mynet::handler::HandlerOutboundHttp::makeClientLoopHooks(probe).active());
    auto probeServe = probe.listenTcp("127.0.0.1", 0);
    if (!probeServe)
    {
        GTEST_SKIP() << "listenTcp unavailable";
    }
    probe.loop().runAfter(std::chrono::milliseconds(5), [&]() { probe.stop(); });
    mynet::ServerConfig scfg;
    mynet::ProactorConfig pcfg;
    if (auto sr = probe.serve(scfg, pcfg); !sr)
    {
        GTEST_SKIP() << "io_uring restricted in sandbox environment";
    }

    mynet::MynetConfig cfg;
    mynet::InboundConfig upCfg;
    upCfg.tag = "up-uring";
    upCfg.protocol = "openai";
    upCfg.host = "127.0.0.1";
    upCfg.port = 0;
    cfg.inbounds.push_back(upCfg);

    mynet::InboundConfig agCfg;
    agCfg.tag = "ag-uring";
    agCfg.protocol = "openai";
    agCfg.host = "127.0.0.1";
    agCfg.port = 0;
    cfg.inbounds.push_back(agCfg);

    mynet::Core<mynet::Proactor> core(cfg);
    ASSERT_TRUE(core.start().has_value());

    std::shared_ptr<mynet::AcceptorOpenAi> upAcc;
    std::shared_ptr<mynet::AcceptorOpenAi> agAcc;
    for (const auto &acc : core.acceptors().acceptors())
    {
        if (acc->tag() == "up-uring")
            upAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
        else if (acc->tag() == "ag-uring")
            agAcc = std::dynamic_pointer_cast<mynet::AcceptorOpenAi>(acc);
    }
    ASSERT_NE(upAcc, nullptr);
    ASSERT_NE(agAcc, nullptr);
    const uint16_t upPort = upAcc->port();
    const uint16_t agPort = agAcc->port();

    upAcc->setOnChatRequest([](const mynet::openai::ChatCompletionRequest &req, mynet::handler::OpenAiResponseSink sink)
                            {
                                sink.beginSseStream();
                                sink.sendSseData(mynet::openai::renderChunkJson(
                                    "ur-1", req.model, "1", R"({"content":"Proactor Agent OK"})", "stop"));
                                sink.endSseStream();
                            });

    auto upDl = mynet::DialerOpenAi::fromUrl("up", "http://127.0.0.1:" + std::to_string(upPort) + "/v1", "", "m");
    ASSERT_TRUE(upDl.has_value());
    core.agentRuntime()->workspace = root_.string();
    core.agentRuntime()->dialer = *upDl;
    core.agentRuntime()->agentConfig.modelTimeoutMs = 3000;

    core.engine().loop().runAfter(std::chrono::milliseconds(5000), [&]() { core.quit(); });

    mynet::openai::ChatCompletionOutcome out;
    std::thread cli([&]()
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        auto c = mynet::DialerOpenAi::fromUrl(
                            "c", "http://127.0.0.1:" + std::to_string(agPort) + "/v1", "", "mynet-agent");
                        if (c)
                        {
                            mynet::openai::ChatCompletionRequest req;
                            req.stream = true;
                            req.messages = {mynet::openai::ChatMessage::user("ping")};
                            out = (*c)->dialChat(req, nullptr, {}, std::chrono::seconds(3));
                        }
                        core.quit();
                    });

    ASSERT_TRUE(core.run().has_value());
    cli.join();
    core.stop();

    EXPECT_TRUE(out.ok()) << out.error;
    EXPECT_EQ(out.text, "Proactor Agent OK");
}
#endif
