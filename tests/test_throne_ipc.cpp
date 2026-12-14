#include "../src/throne/frame.hpp"
#include "../src/throne/proto.hpp"
#include "../src/throne/service.hpp"
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <thread>
#include <vector>

using namespace mynet::throne;

// ============================================================================
// 1. 二进制帧编解码单元测试 (Frame Encoding & Decoding)
// ============================================================================

TEST(ThroneIpcTest, RequestFrameEncodeDecode)
{
    uint32_t reqId = 12345;
    std::string method = "Start";
    std::string payload = "\x0a\x0bhello_world";

    std::string encoded = encodeRequestFrame(reqId, method, payload);
    ASSERT_EQ(encoded.size(), 4 + 2 + method.size() + 4 + payload.size());

    std::span<const uint8_t> span(reinterpret_cast<const uint8_t *>(encoded.data()), encoded.size());
    auto frameOpt = decodeRequestFrame(span);

    ASSERT_TRUE(frameOpt.has_value());
    EXPECT_EQ(frameOpt->reqId, reqId);
    EXPECT_EQ(frameOpt->methodName, "Start");
    EXPECT_EQ(frameOpt->payload, payload);
    EXPECT_TRUE(span.empty());
}
TEST(ThroneIpcTest, ResponseFrameEncodeDecode)
{
    uint32_t reqId = 8888;
    uint8_t status = 0;
    std::string payload = "test_response_data";

    std::string encoded = encodeResponseFrame(reqId, status, payload);
    ASSERT_EQ(encoded.size(), 9 + payload.size());

    std::span<const uint8_t> span(reinterpret_cast<const uint8_t *>(encoded.data()), encoded.size());
    auto frameOpt = decodeResponseFrame(span);

    ASSERT_TRUE(frameOpt.has_value());
    EXPECT_EQ(frameOpt->reqId, reqId);
    EXPECT_EQ(frameOpt->status, 0);
    EXPECT_EQ(frameOpt->payload, payload);
    EXPECT_TRUE(span.empty());
}

// ============================================================================
// 2. Protobuf 协议结构编解码单元测试 (Protobuf Wire Encoders & Decoders)
// ============================================================================

TEST(ThroneIpcTest, ErrorRespEncodeDecode)
{
    std::string errStr = "Invalid JSON syntax at line 42";
    std::string enc = proto::encodeErrorResp(errStr);
    EXPECT_FALSE(enc.empty());

    std::string dec = proto::decodeErrorResp(enc);
    EXPECT_EQ(dec, errStr);

    std::string emptyEnc = proto::encodeErrorResp("");
    EXPECT_TRUE(emptyEnc.empty());
    EXPECT_EQ(proto::decodeErrorResp(emptyEnc), "");
}

TEST(ThroneIpcTest, LoadConfigReqEncodeDecode)
{
    proto::LoadConfigReq req;
    req.coreConfig = R"({"inbounds":[{"type":"mixed","listen_port":7890}]})";
    req.disableStats = true;
    req.tunIpv4Cidr = "172.19.0.1/30";

    std::string enc = proto::encodeLoadConfigReq(req);
    EXPECT_FALSE(enc.empty());

    proto::LoadConfigReq dec = proto::decodeLoadConfigReq(enc);
    EXPECT_EQ(dec.coreConfig, req.coreConfig);
    EXPECT_TRUE(dec.disableStats);
    EXPECT_EQ(dec.tunIpv4Cidr, "172.19.0.1/30");
}

TEST(ThroneIpcTest, IsPrivilegedResponseEncodeDecode)
{
    proto::IsPrivilegedResponse p;
    p.hasPrivilege = true;
    p.tunDevice = true;
    p.netAdmin = true;
    p.killSwitchPrivilege = true;
    p.detail = "All Linux capabilities granted";
    p.corePid = 54321;

    std::string enc = proto::encodeIsPrivilegedResponse(p);
    proto::IsPrivilegedResponse dec = proto::decodeIsPrivilegedResponse(enc);

    EXPECT_TRUE(dec.hasPrivilege);
    EXPECT_TRUE(dec.tunDevice);
    EXPECT_TRUE(dec.netAdmin);
    EXPECT_TRUE(dec.killSwitchPrivilege);
    EXPECT_EQ(dec.detail, p.detail);
    EXPECT_EQ(dec.corePid, 54321);
}

TEST(ThroneIpcTest, QueryStatsResponseEncodeDecode)
{
    std::map<std::string, int64_t> ups = {{"direct", 102400}, {"proxy", 512000}};
    std::map<std::string, int64_t> downs = {{"direct", 204800}, {"proxy", 1048576}};

    std::string enc = proto::encodeQueryStatsResponse(ups, downs);

    std::map<std::string, int64_t> decUps;
    std::map<std::string, int64_t> decDowns;
    proto::decodeQueryStatsResponse(enc, decUps, decDowns);

    EXPECT_EQ(decUps["direct"], 102400);
    EXPECT_EQ(decUps["proxy"], 512000);
    EXPECT_EQ(decDowns["direct"], 204800);
    EXPECT_EQ(decDowns["proxy"], 1048576);
}

TEST(ThroneIpcTest, URLTestResponseEncodeDecode)
{
    std::vector<proto::URLTestResult> results = {
        {"hongkong-01", 38, ""},
        {"tokyo-02", 72, ""},
        {"singapore-03", 0, "timeout"},
    };

    std::string enc = proto::encodeTestResponse(results);
    auto dec = proto::decodeTestResponse(enc);

    ASSERT_EQ(dec.size(), 3u);
    EXPECT_EQ(dec[0].outboundTag, "hongkong-01");
    EXPECT_EQ(dec[0].latencyMs, 38);
    EXPECT_TRUE(dec[0].error.empty());

    EXPECT_EQ(dec[1].outboundTag, "tokyo-02");
    EXPECT_EQ(dec[1].latencyMs, 72);

    EXPECT_EQ(dec[2].outboundTag, "singapore-03");
    EXPECT_EQ(dec[2].latencyMs, 0);
    EXPECT_EQ(dec[2].error, "timeout");
}

// ============================================================================
// 3. 端到端 UDS RPC 状态机交互与集成测试 (End-to-End UDS IPC Service)
// ============================================================================

TEST(ThroneIpcTest, EndToEndSocketPairInteraction)
{
    int sv[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

    auto core = std::make_shared<mynet::Core<>>();
    ThroneIpcService service(core);

    bool startCalled = false;
    std::string startedJson;
    service.setOnStart([&](const proto::LoadConfigReq &req) -> std::string {
        startCalled = true;
        startedJson = req.coreConfig;
        return ""; // Success
    });

    bool stopCalled = false;
    service.setOnStop([&]() -> std::string {
        stopCalled = true;
        return "";
    });

    // 启动服务端在 sv[0] 处理
    std::thread srvThread([&service, fd = sv[0]]() {
        service.runOnSocket(fd);
    });

    int clientFd = sv[1];

    auto sendAndRecv = [clientFd](uint32_t reqId, std::string_view method, std::string_view reqPayload) -> ResponseFrame {
        std::string reqBytes = encodeRequestFrame(reqId, method, reqPayload);
        EXPECT_EQ(::send(clientFd, reqBytes.data(), reqBytes.size(), 0), static_cast<ssize_t>(reqBytes.size()));

        std::vector<uint8_t> buf(4096);
        ssize_t n = ::recv(clientFd, buf.data(), buf.size(), 0);
        EXPECT_GT(n, 0);

        std::span<const uint8_t> span(buf.data(), static_cast<size_t>(n));
        auto respOpt = decodeResponseFrame(span);
        EXPECT_TRUE(respOpt.has_value());
        return *respOpt;
    };

    // 1. 模拟 Throne GUI 探针: IsPrivileged
    {
        auto resp = sendAndRecv(1, "IsPrivileged", "");
        EXPECT_EQ(resp.reqId, 1u);
        EXPECT_EQ(resp.status, 0);
        auto priv = proto::decodeIsPrivilegedResponse(resp.payload);
        EXPECT_TRUE(priv.hasPrivilege);
        EXPECT_TRUE(priv.tunDevice);
        EXPECT_TRUE(priv.netAdmin);
        EXPECT_GT(priv.corePid, 0);
    }

    // 2. 模拟 Throne GUI 配置下发: Start
    {
        proto::LoadConfigReq loadReq;
        std::string payload = proto::encodeLoadConfigReq(loadReq);

        auto resp = sendAndRecv(2, "Start", payload);
        EXPECT_EQ(resp.reqId, 2u);
        EXPECT_EQ(resp.status, 0);
        EXPECT_TRUE(startCalled);
        EXPECT_EQ(startedJson, loadReq.coreConfig);
        EXPECT_TRUE(proto::decodeErrorResp(resp.payload).empty());
    }

    // 3. 模拟 Throne GUI 定时轮询: QueryStats
    {
        auto resp = sendAndRecv(3, "QueryStats", "");
        EXPECT_EQ(resp.reqId, 3u);
        EXPECT_EQ(resp.status, 0);

        std::map<std::string, int64_t> ups;
        std::map<std::string, int64_t> downs;
        proto::decodeQueryStatsResponse(resp.payload, ups, downs);
        EXPECT_TRUE(ups.contains("direct"));
        EXPECT_TRUE(downs.contains("direct"));
    }

    // 4. 模拟 Throne GUI 查询默认网卡: GetDefaultInterface
    {
        auto resp = sendAndRecv(4, "GetDefaultInterface", "");
        EXPECT_EQ(resp.reqId, 4u);
        EXPECT_EQ(resp.status, 0);
    }

    // 5. 模拟 Throne GUI 延迟探测: Test
    {
        proto::TestReq tReq;
        tReq.url = "http://cp.cloudflare.com/generate_204";
        std::string payload;
        proto::appendStringField(payload, 4, tReq.url);

        auto resp = sendAndRecv(5, "Test", payload);
        EXPECT_EQ(resp.reqId, 5u);
        EXPECT_EQ(resp.status, 0);
        auto results = proto::decodeTestResponse(resp.payload);
        EXPECT_FALSE(results.empty());
    }

    // 6. 模拟 Throne GUI 连接监控: QueryConnections & CloseConnections
    {
        auto resp = sendAndRecv(6, "QueryConnections", "");
        EXPECT_EQ(resp.reqId, 6u);
        EXPECT_EQ(resp.status, 0);

        proto::CloseConnectionsReq cReq;
        cReq.ids.push_back("9999");
        std::string cPayload;
        for (const auto &id : cReq.ids)
        {
            proto::appendStringField(cPayload, 1, id);
        }
        auto closeResp = sendAndRecv(7, "CloseConnections", cPayload);
        EXPECT_EQ(closeResp.reqId, 7u);
        EXPECT_EQ(closeResp.status, 0);
    }

    // 7. 模拟 Throne GUI 分组出站选择器: QueryAutoSelectors & AutoSelectorAction
    {
        auto resp = sendAndRecv(8, "QueryAutoSelectors", "");
        EXPECT_EQ(resp.reqId, 8u);
        EXPECT_EQ(resp.status, 0);

        proto::AutoSelectorActionReq aReq;
        aReq.tag = "proxy";
        aReq.member = "node1";
        std::string aPayload;
        proto::appendStringField(aPayload, 1, aReq.tag);
        proto::appendStringField(aPayload, 2, aReq.member);
        auto actResp = sendAndRecv(9, "AutoSelectorAction", aPayload);
        EXPECT_EQ(actResp.reqId, 9u);
        EXPECT_EQ(actResp.status, 0);
    }

    // 8. 模拟 Throne GUI 停止核心: Stop
    {
        auto resp = sendAndRecv(10, "Stop", "");
        EXPECT_EQ(resp.reqId, 10u);
        EXPECT_EQ(resp.status, 0);
        EXPECT_TRUE(stopCalled);
        EXPECT_TRUE(proto::decodeErrorResp(resp.payload).empty());
    }

    // 关闭客户端并回收服务端
    ::close(clientFd);
    service.stop();
    if (srvThread.joinable())
    {
        srvThread.join();
    }
}

// ============================================================================
// 4. sing-box JSON 配置解析与转换单元测试 (JSON & Sing-Box Config Parser)
// ============================================================================

TEST(ThroneIpcTest, JsonParserBasics)
{
    std::string_view jsonStr = R"json({
        // 单行注释支持
        "app": "mynet",
        /* 块注释
           支持 */
        "version": 1,
        "pi": 3.1415,
        "enabled": true,
        "empty": null,
        "features": ["splice", "uring", "ebpf",], // 尾逗号支持
        "nested": {
            "key": "val"
        }
    })json";

    auto parsed = mynet::json::parse(jsonStr);
    ASSERT_TRUE(parsed.has_value());
    const auto &val = *parsed;

    EXPECT_EQ(val["app"].asString(), "mynet");
    EXPECT_EQ(val["version"].asInt(), 1);
    EXPECT_DOUBLE_EQ(val["pi"].asDouble(), 3.1415);
    EXPECT_TRUE(val["enabled"].asBool());
    EXPECT_TRUE(val["empty"].isNull());

    ASSERT_EQ(val["features"].asArray().size(), 3u);
    EXPECT_EQ(val["features"][0].asString(), "splice");
    EXPECT_EQ(val["features"][1].asString(), "uring");
    EXPECT_EQ(val["features"][2].asString(), "ebpf");

    EXPECT_EQ(val["nested"]["key"].asString(), "val");
}

TEST(ThroneIpcTest, StartRejectsJsonConfig)
{
    auto core = std::make_shared<mynet::Core<>>();
    ThroneIpcService service(core);

    proto::LoadConfigReq req;
    req.coreConfig = R"({"inbounds":[]})";

    RequestFrame reqFrame{
        .reqId = 101,
        .methodName = "Start",
        .payload = proto::encodeLoadConfigReq(req),
    };

    auto resp = service.dispatch(reqFrame);
    EXPECT_EQ(resp.reqId, 101u);
    EXPECT_EQ(resp.status, 0);
    EXPECT_EQ(
        proto::decodeErrorResp(resp.payload),
        "Sing-box JSON config is not supported in kernel; use Lua config");
    EXPECT_FALSE(core->acceptors().has("mixed-in"));
}
