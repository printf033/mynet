#include "clash/controller.hpp"
#include "core.hpp"
#include "geo.hpp"
#include "process.hpp"
#include "test_config_support.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

using namespace mynet;
using namespace mynet::clash;

namespace
{

    std::string httpExchange(Controller<> &controller, const std::string &request)
    {
        handler::HandlerInboundHttp inbound(
            [&controller](http::IncomingRequest incoming) {
                http::collectRequestBody(incoming.body,
                                         [&controller, head = std::move(incoming.head),
                                          sink = std::move(incoming.response)](std::string body) mutable
                                         {
                                             http::Request req = http::requestFromHead(std::move(head));
                                             req.body = std::move(body);
                                             controller.handleRequest(std::move(req), std::move(sink));
                                         });
            });
        [[maybe_unused]] auto appendResult = inbound.appendRequest(request);
        inbound.handle();
        std::string response;
        while (inbound.hasResponse())
        {
            response.append(inbound.takeResponse());
        }
        return response;
    }

} // namespace

// =============================================================================
// 1. Controller REST API 全量端点测试
// =============================================================================

TEST(ControllerTest, RestApiEndpoints)
{
    Core core;
    core.dialers().registerDialer(std::make_shared<DialerDirect>("direct"));
    core.dialers().registerDialer(std::make_shared<DialerBlock>("block"));
    auto sel =
        std::make_shared<DialerSelector>("proxy", std::vector<std::string>{"direct", "block"}, &core.dialers());
    core.dialers().registerDialer(sel);

    auto urltest =
        std::make_shared<DialerUrlTest>("auto", std::vector<std::string>{"direct", "block"}, &core.dialers());
    core.dialers().registerDialer(urltest);

    Controller ctrl(&core);

    // 1. GET /version
    {
        std::string resp = httpExchange(ctrl, "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(resp.find("200 OK"), std::string::npos);
        EXPECT_NE(resp.find(R"("version":"1.0.0")"), std::string::npos);
        EXPECT_NE(resp.find("Access-Control-Allow-Origin: *"), std::string::npos);
    }

    // 2. GET /configs
    {
        std::string resp = httpExchange(ctrl, "GET /configs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(resp.find("200 OK"), std::string::npos);
        EXPECT_NE(resp.find(R"("mode":"rule")"), std::string::npos);
    }

    // 3. GET /proxies
    {
        std::string resp = httpExchange(ctrl, "GET /proxies HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(resp.find("200 OK"), std::string::npos);
        EXPECT_NE(resp.find(R"("proxy")"), std::string::npos);
        EXPECT_NE(resp.find(R"("Selector")"), std::string::npos);
        EXPECT_NE(resp.find(R"("direct")"), std::string::npos);
    }

    // 4. PUT /proxies/proxy 动态切换出站节点
    {
        EXPECT_EQ(sel->selected(), "direct");
        std::string putReq = "PUT /proxies/proxy HTTP/1.1\r\n"
                             "Host: 127.0.0.1\r\n"
                             "Content-Length: 16\r\n\r\n"
                             R"({"name":"block"})";
        std::string resp = httpExchange(ctrl, putReq);
        EXPECT_NE(resp.find("204 No Content"), std::string::npos);
        EXPECT_EQ(sel->selected(), "block");
    }

    // 5. GET /proxies/direct/delay
    {
        std::string resp = httpExchange(ctrl, "GET /proxies/direct/delay HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(resp.find("200 OK"), std::string::npos);
        EXPECT_NE(resp.find(R"("delay":1)"), std::string::npos);
    }

    // 6. GET /traffic 与 GET /rules
    {
        std::string respTraffic = httpExchange(ctrl, "GET /traffic HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(respTraffic.find("200 OK"), std::string::npos);
        EXPECT_NE(respTraffic.find(R"("up":)"), std::string::npos);

        std::string respRules = httpExchange(ctrl, "GET /rules HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(respRules.find("200 OK"), std::string::npos);
        EXPECT_NE(respRules.find(R"("rules":[)"), std::string::npos);
    }

    // 7. OPTIONS 跨域预检
    {
        std::string resp = httpExchange(ctrl, "OPTIONS /proxies HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(resp.find("204 No Content"), std::string::npos);
        EXPECT_NE(resp.find("Access-Control-Allow-Origin: *"), std::string::npos);
        EXPECT_NE(resp.find("Access-Control-Allow-Methods:"), std::string::npos);
    }

    // OpenAI-compatible requests are handled by the dedicated OpenAI listener, not the controller API.
    {
        const std::string models = httpExchange(ctrl, "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        EXPECT_NE(models.find("404 Not Found"), std::string::npos);

        const std::string completions =
            httpExchange(ctrl, "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                               "Content-Length: 2\r\n\r\n{}");
        EXPECT_NE(completions.find("404 Not Found"), std::string::npos);
    }

}

// =============================================================================
// 2. GeoIP / GeoSite 外部规则文件动态加载测试
// =============================================================================

TEST(ControllerTest, GeoExternalFileLoading)
{
    const std::string cidrFile = "/tmp/test_custom_geoip.txt";
    const std::string siteFile = "/tmp/test_custom_geosite.txt";

    // 写入测试 CIDR 文件 (含注释与空格)
    {
        std::ofstream ofs(cidrFile);
        ofs << "# Custom Country IP CIDR list\n";
        ofs << "  8.8.8.0/24  \n";
        ofs << "\n";
        ofs << "1.1.1.0/24\n";
    }

    // 写入测试 GeoSite 域名文件
    {
        std::ofstream ofs(siteFile);
        ofs << "# Custom Domain categories\n";
        ofs << "domain:custom-portal.org\n";
        ofs << "suffix:service.internal\n";
        ofs << "  mycorp.net  \n";
    }

    auto &geoip = GeoIpMatcher::instance();
    EXPECT_TRUE(geoip.loadFromFile(cidrFile, "custom_country"));

    in_addr ip1{}, ip2{}, ip3{};
    ::inet_pton(AF_INET, "8.8.8.8", &ip1);
    ::inet_pton(AF_INET, "1.1.1.1", &ip2);
    ::inet_pton(AF_INET, "9.9.9.9", &ip3);

    EXPECT_TRUE(geoip.matches(ip1, "custom_country"));
    EXPECT_TRUE(geoip.matches(ip2, "custom_country"));
    EXPECT_FALSE(geoip.matches(ip3, "custom_country"));

    auto &geosite = GeoSiteMatcher::instance();
    EXPECT_TRUE(geosite.loadFromFile(siteFile, "custom_cat"));

    EXPECT_TRUE(geosite.matches("custom-portal.org", "custom_cat"));
    EXPECT_TRUE(geosite.matches("api.service.internal", "custom_cat"));
    EXPECT_TRUE(geosite.matches("mail.mycorp.net", "custom_cat"));
    EXPECT_FALSE(geosite.matches("google.com", "custom_cat"));

    std::filesystem::remove(cidrFile);
    std::filesystem::remove(siteFile);
}

// =============================================================================
// 3. ProcessResolver 进程名解析测试
// =============================================================================

TEST(ControllerTest, ProcessResolverCurrentPid)
{
    pid_t myPid = ::getpid();
    std::string procName = ProcessResolver::getProcessNameByPid(myPid);
    EXPECT_FALSE(procName.empty());
    // 进程名通常为测试执行文件名 (test_controller)
    EXPECT_NE(procName.find("test_controller"), std::string::npos);
}

// =============================================================================
// 4. DialerUrlTest 自动健康探测测试
// =============================================================================

TEST(ControllerTest, UrlTestProbeDirect)
{
    DialerManager mgr;
    mgr.registerDialer(std::make_shared<DialerDirect>("direct-node"));
    mgr.registerDialer(std::make_shared<DialerBlock>("block-node"));

    auto urltest =
        std::make_shared<DialerUrlTest>("auto-probe", std::vector<std::string>{"direct-node", "block-node"}, &mgr);
    mgr.registerDialer(urltest);

    // 探测 direct-node
    uint32_t rttDirect = urltest->probeNode("direct-node");
    EXPECT_EQ(rttDirect, 1u);
    EXPECT_EQ(urltest->getRtt("direct-node"), 1u);

    // 探测 block-node (失败返回 9999)
    uint32_t rttBlock = urltest->probeNode("block-node");
    EXPECT_EQ(rttBlock, 9999u);
    EXPECT_EQ(urltest->getRtt("block-node"), 9999u);

    // probeAll 批处理
    urltest->probeAll();
    EXPECT_EQ(urltest->getBestTag(), "direct-node");
}
