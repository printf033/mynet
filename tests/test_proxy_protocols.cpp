#include "address.hpp"
#include "block/inbound.hpp"
#include "block/outbound.hpp"
#include "block/protocol.hpp"
#include "cipher.hpp"
#include "connection.hpp"
#include "digest.hpp"
#include "direct/inbound.hpp"
#include "direct/outbound.hpp"
#include "direct/protocol.hpp"
#include "dns/cache.hpp"
#include "dns/dns.hpp"
#include "dns/inbound.hpp"
#include "dns/outbound.hpp"
#include "dns/protocol.hpp"
#include "encoding.hpp"
#include "http/inbound.hpp"
#include "http/outbound.hpp"
#include "hysteria2/inbound.hpp"
#include "hysteria2/outbound.hpp"
#include "hysteria2/protocol.hpp"
#include "kdf.hpp"
#include "shadowsocks/inbound.hpp"
#include "shadowsocks/outbound.hpp"
#include "shadowsocks/protocol.hpp"
#include "shadowtls/inbound.hpp"
#include "shadowtls/outbound.hpp"
#include "shadowtls/protocol.hpp"
#include "snell/inbound.hpp"
#include "snell/outbound.hpp"
#include "snell/protocol.hpp"
#include "sniffer.hpp"
#include "socks/inbound.hpp"
#include "socks/outbound.hpp"
#include "socks/socks4_protocol.hpp"
#include "socks/socks5_protocol.hpp"
#include "socks/socks_protocol.hpp"
#include "test_config_support.hpp"
#include "transparent/acceptor.hpp"
#include "transparent/inbound.hpp"
#include "transparent/protocol.hpp"
#include "trojan/inbound.hpp"
#include "trojan/outbound.hpp"
#include "trojan/protocol.hpp"
#include "tuic/inbound.hpp"
#include "tuic/outbound.hpp"
#include "tuic/protocol.hpp"
#include "vless/inbound.hpp"
#include "vless/outbound.hpp"
#include "vless/protocol.hpp"
#include "vmess/inbound.hpp"
#include "vmess/outbound.hpp"
#include "vmess/protocol.hpp"
#include <gtest/gtest.h>
#include <string>
#include <vector>

using namespace mynet;
using namespace mynet::handler;

// 静态概念约束检验：全部代理协议处理器均必须严格满足 HandlerConstraint 与 MandatoryMethodConnection
static_assert(HandlerConstraint<HandlerInboundSocks4>, "HandlerInboundSocks4 must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundSocks4>,
              "HandlerInboundSocks4 must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundSocks>, "HandlerInboundSocks must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundSocks>,
              "HandlerInboundSocks must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundHttp>, "HandlerInboundHttp must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundHttp>,
              "HandlerInboundHttp must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerOutboundHttp>, "HandlerOutboundHttp must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerOutboundHttp>,
              "HandlerOutboundHttp must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundTrojan>, "HandlerInboundTrojan must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundTrojan>,
              "HandlerInboundTrojan must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundVless>, "HandlerInboundVless must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundVless>,
              "HandlerInboundVless must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundVmess>, "HandlerInboundVmess must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundVmess>,
              "HandlerInboundVmess must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundShadowsocks>, "HandlerInboundShadowsocks must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundShadowsocks>,
              "HandlerInboundShadowsocks must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundShadowTls>, "HandlerInboundShadowTls must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundShadowTls>,
              "HandlerInboundShadowTls must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundSnell>, "HandlerInboundSnell must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundSnell>,
              "HandlerInboundSnell must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundHysteria2>, "HandlerInboundHysteria2 must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundHysteria2>,
              "HandlerInboundHysteria2 must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundTuic>, "HandlerInboundTuic must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundTuic>,
              "HandlerInboundTuic must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundRedirect>, "HandlerInboundRedirect must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundRedirect>,
              "HandlerInboundRedirect must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundDirect>, "HandlerInboundDirect must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundDirect>,
              "HandlerInboundDirect must satisfy MandatoryMethodConnection");

static_assert(HandlerConstraint<HandlerInboundBlock>, "HandlerInboundBlock must satisfy HandlerConstraint");
static_assert(MandatoryMethodConnection<HandlerInboundBlock>,
              "HandlerInboundBlock must satisfy MandatoryMethodConnection");

namespace
{
    void feed(Handler &h, const std::vector<uint8_t> &bytes)
    {
        [[maybe_unused]] auto _ =
            h.appendRequest(reinterpret_cast<const char *>(bytes.data()), static_cast<ssize_t>(bytes.size()));
    }

    void feed(Handler &h, std::string_view str)
    {
        [[maybe_unused]] auto _ = h.appendRequest(str.data(), static_cast<ssize_t>(str.size()));
    }
} // namespace

// =============================================================================
// 1. SOCKS4 & SOCKS4a 测试
// =============================================================================

TEST(HandlerSocks4Test, IPv4ConnectSuccess)
{
    HandlerInboundSocks4 handler;
    bool requestCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            requestCalled = true;
            EXPECT_EQ(cmd, socks4::kCmdConnect);
            EXPECT_EQ(target.host, "1.2.3.4");
            EXPECT_EQ(target.port, 80);
        });

    // SOCKS4 CONNECT 请求: VN(0x04) | CMD(0x01) | Port(80: 0x0050) | IP(1.2.3.4: 0x01020304) | USERID("alice\0")
    std::vector<uint8_t> req = {0x04, 0x01, 0x00, 80, 1, 2, 3, 4, 'a', 'l', 'i', 'c', 'e', 0x00};
    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(requestCalled);
    EXPECT_EQ(handler.stage(), Socks4Stage::STREAMING);
    EXPECT_TRUE(handler.isEstablished());
    EXPECT_EQ(handler.userId(), "alice");
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "1.2.3.4:80");

    // 检查服务端 0x5A 成功响应: [0x00, 0x5A, Port(2), IP(4)]
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    ASSERT_EQ(resp.size(), 8u);
    EXPECT_EQ(static_cast<uint8_t>(resp[0]), 0x00);
    EXPECT_EQ(static_cast<uint8_t>(resp[1]), socks4::kRepSuccess);
}

TEST(HandlerSocks4Test, Socks4aDomainConnect)
{
    HandlerInboundSocks4 handler;
    handler.setOnRequest(
        [](uint8_t cmd, const Address &target)
        {
            EXPECT_EQ(cmd, socks4::kCmdConnect);
            EXPECT_EQ(target.type, AddressType::DOMAIN);
            EXPECT_EQ(target.host, "example.com");
            EXPECT_EQ(target.port, 443);
        });

    // SOCKS4a: IP 设为 0.0.0.1，在 USERID\0 之后跟 HOSTNAME\0
    std::vector<uint8_t> req = {
        0x04, 0x01, 0x01, 0xBB,                                         // Port 443
        0,    0,    0,    1,                                            // 0.0.0.1
        'b',  'o',  'b',  0x00,                                         // User "bob"
        'e',  'x',  'a',  'm',  'p', 'l', 'e', '.', 'c', 'o', 'm', 0x00 // Domain
    };
    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(handler.isEstablished());
    EXPECT_EQ(handler.userId(), "bob");
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "example.com:443");
}

TEST(HandlerSocks4Test, AuthFailureRejected)
{
    HandlerInboundSocks4 handler;
    handler.setAuthenticator([](std::string_view uid) { return uid == "admin"; });

    std::vector<uint8_t> req = {0x04, 0x01, 0x00, 80, 10, 0, 0, 1, 'h', 'a', 'c', 'k', 'e', 'r', 0x00};
    feed(handler, req);
    handler.handle();

    EXPECT_EQ(handler.stage(), Socks4Stage::ERROR);
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    ASSERT_EQ(resp.size(), 8u);
    EXPECT_EQ(static_cast<uint8_t>(resp[1]), socks4::kRepRejected);
}

// =============================================================================
// 2. 统一 SOCKS 处理器 (HandlerInboundSocks) 嗅探自适应测试
// =============================================================================

TEST(HandlerSocksTest, AutoDetectSocks4AndSocks5)
{
    // 测试 SOCKS4 路径
    {
        HandlerInboundSocks handler;
        std::vector<uint8_t> req4 = {0x04, 0x01, 0x00, 80, 1, 1, 1, 1, 0x00};
        feed(handler, req4);
        handler.handle();
        EXPECT_EQ(handler.version(), SocksProtocolVersion::SOCKS4);
        EXPECT_TRUE(handler.isEstablished());
        ASSERT_TRUE(handler.targetAddress().has_value());
        EXPECT_EQ(handler.targetAddress()->host, "1.1.1.1");
    }

    // 测试 SOCKS5 路径
    {
        HandlerInboundSocks handler;
        // 1. SOCKS5 初始握手
        feed(handler, std::vector<uint8_t>{0x05, 0x01, 0x00});
        handler.handle();
        EXPECT_EQ(handler.version(), SocksProtocolVersion::SOCKS5);
        [[maybe_unused]] auto _ = handler.takeResponse();

        // 2. SOCKS5 CONNECT
        std::vector<uint8_t> req5 = {0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x00, 53};
        feed(handler, req5);
        handler.handle();
        EXPECT_TRUE(handler.isEstablished());
        ASSERT_TRUE(handler.targetAddress().has_value());
        EXPECT_EQ(handler.targetAddress()->toString(), "8.8.8.8:53");
    }
}

// =============================================================================
// 3. HTTP 代理 (HandlerInboundHttpProxy) 测试
// =============================================================================

TEST(HttpAuthorityTest, ParsesHostPortAndBracketedIpv6)
{
    const auto ipv6 = Address::parseHostPort("[2001:db8::1]:8443", 443);
    ASSERT_TRUE(ipv6.has_value());
    EXPECT_EQ(ipv6->host, "2001:db8::1");
    EXPECT_EQ(ipv6->port, 8443);

    const auto defaultPort = Address::parseHostPort("example.com", 443);
    ASSERT_TRUE(defaultPort.has_value());
    EXPECT_EQ(defaultPort->host, "example.com");
    EXPECT_EQ(defaultPort->port, 443);

    EXPECT_FALSE(Address::parseHostPort("example.com:65536", 443).has_value());
    EXPECT_FALSE(Address::parseHostPort("[2001:db8::1]:", 443).has_value());
}

TEST(HandlerHttpProxyTest, ConnectTunneling)
{
    HandlerInboundHttp handler;
    bool requestCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            requestCalled = true;
            EXPECT_EQ(cmd, http::proxy::kCmdConnect);
            EXPECT_EQ(target.host, "example.com");
            EXPECT_EQ(target.port, 443);
        });

    std::string req = "CONNECT example.com:443 HTTP/1.1\r\n"
                      "Host: example.com:443\r\n"
                      "User-Agent: curl/8.0\r\n\r\n";
    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(requestCalled);
    EXPECT_TRUE(handler.isEstablished());
    EXPECT_TRUE(handler.isConnectMethod());
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    EXPECT_TRUE(resp.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"));
}

TEST(HandlerHttpProxyTest, PlainHttpForwardProxy)
{
    HandlerInboundHttp handler;
    handler.setOnRequest(
        [](uint8_t cmd, const Address &target)
        {
            EXPECT_EQ(cmd, http::proxy::kCmdPlain);
            EXPECT_EQ(target.host, "example.org");
            EXPECT_EQ(target.port, 8080);
        });

    std::string req = "GET http://example.org:8080/index.html HTTP/1.1\r\n"
                      "Host: example.org:8080\r\n\r\n";
    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(handler.isEstablished());
    EXPECT_FALSE(handler.isConnectMethod());
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "example.org:8080");
}

TEST(HandlerHttpProxyTest, BasicAuthCheck)
{
    HandlerInboundHttp handler;
    handler.setAuthenticator([](std::string_view user, std::string_view pass)
                             { return user == "admin" && pass == "secret"; });

    // 1. 无认证 -> 返回 407
    std::string reqNoAuth = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    feed(handler, reqNoAuth);
    handler.handle();
    EXPECT_EQ(handler.stage(), InboundStage::ERROR);
    ASSERT_TRUE(handler.hasResponse());
    std::string resp407 = handler.takeResponse();
    EXPECT_TRUE(resp407.starts_with("HTTP/1.1 407 Proxy Authentication Required"));

    // 2. 带正确 Basic 认证 (admin:secret -> YWRtaW46c2VjcmV0)
    handler.reset();
    std::string reqAuth = "CONNECT example.com:443 HTTP/1.1\r\n"
                          "Host: example.com:443\r\n"
                          "Proxy-Authorization: Basic YWRtaW46c2VjcmV0\r\n\r\n";
    feed(handler, reqAuth);
    handler.handle();
    EXPECT_TRUE(handler.isEstablished());
    ASSERT_TRUE(handler.hasResponse());
    std::string resp200 = handler.takeResponse();
    EXPECT_TRUE(resp200.starts_with("HTTP/1.1 200 Connection Established"));
}

TEST(HandlerHttpProxyTest, OutboundConnectUsesLlhttpAndPreservesTunnelBytes)
{
    HandlerOutboundHttp handler(Address::fromHostPort("example.com", 443));

    handler.handle();
    ASSERT_TRUE(handler.hasResponse());
    EXPECT_TRUE(handler.takeResponse().starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));

    feed(handler, "HTTP/1.1 200 Connection Established\r\n");
    handler.handle();
    EXPECT_EQ(handler.outboundStage(), OutboundStage::CONNECTING);

    feed(handler, "\r\nTLS");
    handler.handle();
    EXPECT_EQ(handler.outboundStage(), OutboundStage::STREAMING);
    ASSERT_EQ(handler.requestBytes(), 3u);
    EXPECT_EQ(std::string(handler.requestBegin(), handler.requestBytes()), "TLS");
}

TEST(HandlerHttpProxyTest, OutboundHttp1ExposesStreamingOutgoingRequest)
{
    HandlerOutboundHttp handler;
    http::RequestHead head;
    head.method = "POST";
    head.target = "/upload";
    head.authority = "example.com";
    auto opened = handler.openRequest(std::move(head));
    ASSERT_TRUE(opened);

    ASSERT_TRUE(handler.hasResponse());
    EXPECT_EQ(handler.takeResponse(),
              "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
    EXPECT_EQ(opened->request.write("abc"), http::WriteStatus::OK);
    EXPECT_EQ(handler.takeResponse(), "3\r\nabc\r\n");
    ASSERT_TRUE(opened->request.finish());
    EXPECT_EQ(handler.takeResponse(), "0\r\n\r\n");

    bool headersReceived = false;
    std::string responseBody;
    bool completed = false;
    opened->response.setEvents({
        .onHeaders = [&headersReceived](const http::ResponseHead &response)
        { headersReceived = response.statusCode == 201; },
        .onBodyChunk = [&responseBody](std::string_view chunk) { responseBody.append(chunk); },
        .onComplete = [&completed] { completed = true; },
    });
    ASSERT_TRUE(
        handler.appendRequest("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok"));
    handler.handle();
    EXPECT_TRUE(headersReceived);
    EXPECT_EQ(responseBody, "ok");
    EXPECT_TRUE(completed);

    auto next = handler.openRequest(http::RequestHead{.method = "GET", .target = "/next"});
    EXPECT_TRUE(next);
}

// =============================================================================
// 4. Trojan 代理协议 (HandlerInboundTrojan) 测试
// =============================================================================

TEST(HandlerTrojanTest, Sha224KeyHandshake)
{
    std::string pass = "trojan-password";
    std::string hexKey = digest::sha224Hex(pass);
    ASSERT_EQ(hexKey.size(), 56u);

    HandlerInboundTrojan handler(pass);
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, trojan::kCmdConnect);
            EXPECT_EQ(target.host, "1.1.1.1");
            EXPECT_EQ(target.port, 853);
        });

    // 构造 Trojan 请求报文：
    // [Key (56B)][\r\n][CMD(1=0x01)][SOCKS5 Addr (1.1.1.1:853)][\r\n][Payload...]
    std::vector<uint8_t> req;
    req.insert(req.end(), hexKey.begin(), hexKey.end());
    req.push_back('\r');
    req.push_back('\n');
    req.push_back(trojan::kCmdConnect);

    // 1.1.1.1:853 -> ATYP(0x01), 1,1,1,1, Port(0x03, 0x55)
    Address target = Address::fromIPv4(htonl(0x01010101), 853);
    target.encodeSocks5(req);

    req.push_back('\r');
    req.push_back('\n');

    // 附加载荷
    std::string payload = "GET /dns-query HTTP/1.1\r\n\r\n";
    req.insert(req.end(), payload.begin(), payload.end());

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
    EXPECT_EQ(handler.stage(), InboundStage::STREAMING);
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "1.1.1.1:853");

    // 握手后残留的载荷数据应保留在 RequestBuffer 中，供直接透传
    EXPECT_EQ(handler.requestBytes(), payload.size());
}

TEST(HandlerTrojanTest, WrongPasswordRejected)
{
    HandlerInboundTrojan handler("correct-password");
    std::string wrongKey = digest::sha224Hex("wrong-password");

    std::vector<uint8_t> req;
    req.insert(req.end(), wrongKey.begin(), wrongKey.end());
    req.push_back('\r');
    req.push_back('\n');
    req.push_back(trojan::kCmdConnect);
    Address::fromIPv4(htonl(0x7F000001), 80).encodeSocks5(req);
    req.push_back('\r');
    req.push_back('\n');

    feed(handler, req);
    handler.handle();

    EXPECT_EQ(handler.stage(), InboundStage::ERROR);
    EXPECT_FALSE(handler.isEstablished());
}

// =============================================================================
// 6. VLESS (v0) 代理协议 (HandlerInboundVless) 测试
// =============================================================================

TEST(HandlerVlessTest, UuidConnectHandshake)
{
    std::string uuidStr = "a1b2c3d4-e5f6-7890-abcd-ef0123456789";
    auto parsedUuid = encoding::parseUuid(uuidStr);
    ASSERT_TRUE(parsedUuid.has_value());

    HandlerInboundVless handler(uuidStr);
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, vless::kCmdTcp);
            EXPECT_EQ(target.host, "github.com");
            EXPECT_EQ(target.port, 443);
        });

    // 构造 VLESS 请求包：
    // [Ver 0x00][UUID 16B][AddonLen 0x00][CMD 0x01][Port 443: 0x01BB][ATYP 0x02][Len 10]["github.com"][Payload...]
    std::vector<uint8_t> req;
    req.push_back(vless::kVersion);
    req.insert(req.end(), parsedUuid->begin(), parsedUuid->end());
    req.push_back(0x00); // addon len = 0
    req.push_back(vless::kCmdTcp);
    req.push_back(0x01); // Port 443 MSB
    req.push_back(0xBB); // Port 443 LSB
    req.push_back(0x02); // ATYP: Domain
    std::string domain = "github.com";
    req.push_back(static_cast<uint8_t>(domain.size()));
    req.insert(req.end(), domain.begin(), domain.end());

    std::string payload = "TLSClientHelloSimulation...";
    req.insert(req.end(), payload.begin(), payload.end());

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
    EXPECT_EQ(handler.stage(), InboundStage::STREAMING);
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "github.com:443");

    // 检查服务端 2 字节响应头 [0x00, 0x00]
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    ASSERT_EQ(resp.size(), 2u);
    EXPECT_EQ(static_cast<uint8_t>(resp[0]), 0x00);
    EXPECT_EQ(static_cast<uint8_t>(resp[1]), 0x00);

    // 载荷数据保留在 RequestBuffer
    EXPECT_EQ(handler.requestBytes(), payload.size());
}

// =============================================================================
// 7. VMess 代理协议 (HandlerInboundVmess) 测试
// =============================================================================

TEST(HandlerVmessTest, AuthAndHeaderDecode)
{
    std::string uuidStr = "de04add9-5c1a-4b08-8e65-244e45cf5483";
    HandlerInboundVmess handler(uuidStr);

    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, vmess::kCmdTcp);
            EXPECT_EQ(target.host, "10.0.0.1");
            EXPECT_EQ(target.port, 80);
        });

    // 16 字节 AuthID
    std::vector<uint8_t> req;
    req.reserve(128);
    req.insert(req.end(), 16, 0xAA);

    // Header 模拟
    req.push_back(vmess::kVersion);
    std::vector<uint8_t> ivKey(32, 0x01); // IV(16) + Key(16)
    req.insert(req.end(), ivKey.begin(), ivKey.end());
    req.push_back(0x55); // RespAuth
    req.push_back(0x00); // Option
    req.push_back(0x03); // Sec
    req.push_back(0x00); // Reserved
    req.push_back(vmess::kCmdTcp);
    req.push_back(0x00); // Port 80
    req.push_back(80);

    // SOCKS5 目标地址
    Address::fromIPv4(htonl(0x0A000001), 80).encodeSocks5(req);

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
}

// =============================================================================
// 8. Shadowsocks AEAD (HandlerInboundShadowsocks) 测试
// =============================================================================

TEST(HandlerShadowsocksTest, NoneCipherDirectCodec)
{
    HandlerInboundShadowsocks handler("none", "");
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(target.host, "127.0.0.1");
            EXPECT_EQ(target.port, 9000);
        });

    std::vector<uint8_t> req;
    Address::fromIPv4(htonl(0x7F000001), 9000).encodeSocks5(req);
    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
}

TEST(HandlerShadowsocksTest, Aes128GcmHandshakeAndDecryption)
{
    std::string pass = "test-password";
    HandlerInboundShadowsocks handler("aes-128-gcm", pass);

    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(target.host, "1.1.1.1");
            EXPECT_EQ(target.port, 53);
        });

    // 客户端加密仿真：
    // 1. 派生主密钥
    std::vector<uint8_t> masterKey(16);
    EVP_BytesToKey(EVP_aes_128_gcm(), EVP_md5(), nullptr, reinterpret_cast<const unsigned char *>(pass.data()),
                   pass.size(), 1, masterKey.data(), nullptr);

    // 2. 生成 16 字节随机 Salt
    std::vector<uint8_t> salt(16, 0x42);

    // 3. 派生子密钥 subkey = HKDF-SHA1
    static constexpr uint8_t kInfo[] = {'s', 's', '-', 's', 'u', 'b', 'k', 'e', 'y'};
    std::vector<uint8_t> subkey(16);
    ASSERT_TRUE(kdf::hkdfSha1(masterKey, salt, kInfo, subkey));

    // 4. 目标地址载荷
    std::vector<uint8_t> plainPayload;
    Address::fromIPv4(htonl(0x01010101), 53).encodeSocks5(plainPayload);

    // 5. 加密 2 字节长度块 (len = plainPayload.size())
    std::array<uint8_t, 12> nonce{};
    std::array<uint8_t, 2> lenBytes = {static_cast<uint8_t>((plainPayload.size() >> 8) & 0xFF),
                                       static_cast<uint8_t>(plainPayload.size() & 0xFF)};
    std::vector<uint8_t> cipherLen;
    std::array<uint8_t, 16> lenTag{};
    ASSERT_TRUE(cipher::aeadEncrypt(EVP_aes_128_gcm(), subkey, nonce, lenBytes, cipherLen, lenTag));

    // 自增 nonce
    nonce[0]++;

    // 6. 加密载荷块
    std::vector<uint8_t> cipherPayload;
    std::array<uint8_t, 16> payloadTag{};
    ASSERT_TRUE(cipher::aeadEncrypt(EVP_aes_128_gcm(), subkey, nonce, plainPayload, cipherPayload, payloadTag));

    // 7. 组装发往服务端的全量字节流：[Salt(16)][CipherLen(2)][LenTag(16)][CipherPayload(N)][PayloadTag(16)]
    std::vector<uint8_t> packet;
    packet.insert(packet.end(), salt.begin(), salt.end());
    packet.insert(packet.end(), cipherLen.begin(), cipherLen.end());
    packet.insert(packet.end(), lenTag.begin(), lenTag.end());
    packet.insert(packet.end(), cipherPayload.begin(), cipherPayload.end());
    packet.insert(packet.end(), payloadTag.begin(), payloadTag.end());

    feed(handler, packet);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
    ASSERT_TRUE(handler.targetAddress().has_value());
    EXPECT_EQ(handler.targetAddress()->toString(), "1.1.1.1:53");
}

// =============================================================================
// 9. ShadowTLS (HandlerInboundShadowTls) 测试
// =============================================================================

TEST(HandlerShadowTlsTest, ClientHelloSniFallbackAndAuth)
{
    Address detour = Address::fromHostPort("127.0.0.1", 8388);
    Address fallback = Address::fromHostPort("cloudflare.com", 443);
    std::string pass = "shadowtls-secret";

    // 辅助函数：构造带有指定 SessionID 和 SNI 的合法 ClientHello 报文
    auto buildClientHello = [](const std::vector<uint8_t> &randomBytes, const std::vector<uint8_t> &sessionId,
                               std::string_view sni) -> std::vector<uint8_t>
    {
        // 1. Extensions
        std::vector<uint8_t> extensions;
        if (!sni.empty())
        {
            // Extension SNI: [Type 0x0000 (2B)][Len (2B)][ServerNameListLen (2B)][NameType 0x00 (1B)][NameLen
            // (2B)][Name]
            std::vector<uint8_t> sniExt;
            const uint16_t nameLen = static_cast<uint16_t>(sni.size());
            const uint16_t listLen = 1 + 2 + nameLen;
            sniExt.push_back(static_cast<uint8_t>((listLen >> 8) & 0xFF));
            sniExt.push_back(static_cast<uint8_t>(listLen & 0xFF));
            sniExt.push_back(0x00); // host_name
            sniExt.push_back(static_cast<uint8_t>((nameLen >> 8) & 0xFF));
            sniExt.push_back(static_cast<uint8_t>(nameLen & 0xFF));
            sniExt.insert(sniExt.end(), sni.begin(), sni.end());

            extensions.push_back(0x00); // Ext Type 0x0000 MSB
            extensions.push_back(0x00); // LSB
            extensions.push_back(static_cast<uint8_t>((sniExt.size() >> 8) & 0xFF));
            extensions.push_back(static_cast<uint8_t>(sniExt.size() & 0xFF));
            extensions.insert(extensions.end(), sniExt.begin(), sniExt.end());
        }

        // 2. Handshake Body
        std::vector<uint8_t> handshake;
        handshake.push_back(0x03); // TLS 1.2 version
        handshake.push_back(0x03);
        handshake.insert(handshake.end(), randomBytes.begin(), randomBytes.end()); // Random (32B)
        handshake.push_back(static_cast<uint8_t>(sessionId.size()));               // SessionID Len
        handshake.insert(handshake.end(), sessionId.begin(), sessionId.end());     // SessionID
        handshake.push_back(0x00);                                                 // Cipher Suites Len (2B) = 2
        handshake.push_back(0x02);
        handshake.push_back(0x13); // TLS_AES_128_GCM_SHA256
        handshake.push_back(0x01);
        handshake.push_back(0x01); // Compression Methods Len = 1
        handshake.push_back(0x00); // null compression

        // Extensions block
        handshake.push_back(static_cast<uint8_t>((extensions.size() >> 8) & 0xFF));
        handshake.push_back(static_cast<uint8_t>(extensions.size() & 0xFF));
        handshake.insert(handshake.end(), extensions.begin(), extensions.end());

        // 3. Handshake Header: [Type 0x01 (1B)][Len 3B]
        std::vector<uint8_t> fullHandshake;
        fullHandshake.push_back(0x01); // ClientHello
        const size_t hsLen = handshake.size();
        fullHandshake.push_back(static_cast<uint8_t>((hsLen >> 16) & 0xFF));
        fullHandshake.push_back(static_cast<uint8_t>((hsLen >> 8) & 0xFF));
        fullHandshake.push_back(static_cast<uint8_t>(hsLen & 0xFF));
        fullHandshake.insert(fullHandshake.end(), handshake.begin(), handshake.end());

        // 4. Record Header: [0x16][0x03, 0x01][Len 2B]
        std::vector<uint8_t> record;
        record.push_back(0x16); // Handshake
        record.push_back(0x03); // TLS 1.0
        record.push_back(0x01);
        const size_t recLen = fullHandshake.size();
        record.push_back(static_cast<uint8_t>((recLen >> 8) & 0xFF));
        record.push_back(static_cast<uint8_t>(recLen & 0xFF));
        record.insert(record.end(), fullHandshake.begin(), fullHandshake.end());

        return record;
    };

    // 场景 A: 普通浏览器 ClientHello (带 SNI "cloudflare.com"，但未包含合法 ShadowTLS 认证令牌)
    {
        HandlerInboundShadowTls handler(ShadowTlsVersion::V3, pass, detour, fallback);
        bool callbackCalled = false;
        handler.setOnRequest(
            [&](bool authed, const Address &target)
            {
                callbackCalled = true;
                EXPECT_FALSE(authed); // 未通过认证
                EXPECT_EQ(target.host, "cloudflare.com");
                EXPECT_EQ(target.port, 443);
            });

        std::vector<uint8_t> random(32, 0x11);
        std::vector<uint8_t> dummySid(32, 0x22);
        std::vector<uint8_t> packet = buildClientHello(random, dummySid, "cloudflare.com");

        feed(handler, packet);
        handler.handle();

        EXPECT_TRUE(callbackCalled);
        EXPECT_TRUE(handler.isEstablished());
        EXPECT_FALSE(handler.isClientAuthenticated());
        EXPECT_EQ(handler.sni(), "cloudflare.com");
        ASSERT_TRUE(handler.targetAddress().has_value());
        EXPECT_EQ(handler.targetAddress()->toString(), "cloudflare.com:443");
    }

    // 场景 B: 合法 ShadowTLS v3 客户端 (SessionID 包含对 Random 的 HMAC-SHA256 签名)
    {
        HandlerInboundShadowTls handler(ShadowTlsVersion::V3, pass, detour, fallback);
        bool callbackCalled = false;
        handler.setOnRequest(
            [&](bool authed, const Address &target)
            {
                callbackCalled = true;
                EXPECT_TRUE(authed); // 认证通过
                EXPECT_EQ(target.toString(), detour.toString());
            });

        std::vector<uint8_t> random(32, 0x33);
        std::vector<uint8_t> hmacKey(pass.begin(), pass.end());
        auto hmacRes = digest::hmacSha256(hmacKey, random);
        ASSERT_TRUE(hmacRes.has_value());

        std::vector<uint8_t> validSid(hmacRes->begin(), hmacRes->end());
        std::vector<uint8_t> packet = buildClientHello(random, validSid, "shadowtls.internal");

        feed(handler, packet);
        handler.handle();

        EXPECT_TRUE(callbackCalled);
        EXPECT_TRUE(handler.isEstablished());
        EXPECT_TRUE(handler.isClientAuthenticated());
        ASSERT_TRUE(handler.targetAddress().has_value());
        EXPECT_EQ(handler.targetAddress()->toString(), detour.toString());
    }

    // 场景 C: 非 TLS 明文流量 (直接回落到 fallback)
    {
        HandlerInboundShadowTls handler(ShadowTlsVersion::V3, pass, detour, fallback);
        handler.setOnRequest(
            [&](bool authed, const Address &target)
            {
                EXPECT_FALSE(authed);
                EXPECT_EQ(target.toString(), fallback.toString());
            });

        feed(handler, std::string_view("GET / HTTP/1.1\r\n\r\n"));
        handler.handle();
        EXPECT_TRUE(handler.isEstablished());
        EXPECT_FALSE(handler.isClientAuthenticated());
    }
}

// =============================================================================
// 10. Snell (HandlerInboundSnell) 测试
// =============================================================================

TEST(HandlerSnellTest, ConnectHandshake)
{
    HandlerInboundSnell handler(2, "psk123");
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, snell::kCmdConnect);
            EXPECT_EQ(target.host, "1.2.3.4");
            EXPECT_EQ(target.port, 80);
        });

    std::vector<uint8_t> req = {2, snell::kCmdConnect};
    Address::fromIPv4(htonl(0x01020304), 80).encodeSocks5(req);

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
}

// =============================================================================
// 11. Hysteria 2 (HandlerInboundHysteria2) 测试
// =============================================================================

TEST(HandlerHysteria2Test, AuthAndConnectSuccess)
{
    HandlerInboundHysteria2 handler("mypassword");
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, hysteria2::kCmdTcp);
            EXPECT_EQ(target.host, "example.com");
            EXPECT_EQ(target.port, 80);
        });

    // [AuthLen 1B][AuthStr "mypassword"][CMD 1B][SOCKS5 Addr]
    std::vector<uint8_t> req;
    std::string pass = "mypassword";
    req.push_back(static_cast<uint8_t>(pass.size()));
    req.insert(req.end(), pass.begin(), pass.end());
    req.push_back(hysteria2::kCmdTcp);
    Address::fromDomain("example.com", 80).encodeSocks5(req);

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    ASSERT_EQ(resp.size(), 1u);
    EXPECT_EQ(static_cast<uint8_t>(resp[0]), hysteria2::kStatusOk);
}

// =============================================================================
// 12. TUIC (HandlerInboundTuic) 测试
// =============================================================================

TEST(HandlerTuicTest, ConnectSuccess)
{
    std::string uuidStr = "12345678-1234-1234-1234-123456789abc";
    auto uuid = encoding::parseUuid(uuidStr);
    ASSERT_TRUE(uuid.has_value());

    HandlerInboundTuic handler(uuidStr);
    bool reqCalled = false;
    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            reqCalled = true;
            EXPECT_EQ(cmd, tuic::kCmdConnect);
            EXPECT_EQ(target.host, "10.0.0.1");
            EXPECT_EQ(target.port, 443);
        });

    std::vector<uint8_t> req;
    req.insert(req.end(), uuid->begin(), uuid->end());
    req.push_back(tuic::kCmdConnect);
    Address::fromIPv4(htonl(0x0A000001), 443).encodeSocks5(req);

    feed(handler, req);
    handler.handle();

    EXPECT_TRUE(reqCalled);
    EXPECT_TRUE(handler.isEstablished());
    ASSERT_TRUE(handler.hasResponse());
    std::string resp = handler.takeResponse();
    ASSERT_EQ(resp.size(), 1u);
    EXPECT_EQ(static_cast<uint8_t>(resp[0]), tuic::kRepSuccess);
}

// =============================================================================
// 13. Direct & Block 路由处理器测试
// =============================================================================

TEST(HandlerDirectBlockTest, DirectPassThrough)
{
    Address target = Address::fromHostPort("8.8.8.8", 53);
    HandlerInboundDirect direct(target);
    EXPECT_TRUE(direct.isEstablished());
    EXPECT_EQ(direct.target().toString(), "8.8.8.8:53");

    bool called = false;
    direct.setOnRequest(
        [&](const Address &addr)
        {
            called = true;
            EXPECT_EQ(addr.toString(), "8.8.8.8:53");
        });
    direct.handle();
    EXPECT_TRUE(called);
}

TEST(HandlerBlockTest, BlockRejects)
{
    HandlerInboundBlock block;
    EXPECT_FALSE(block.isEstablished());
    feed(block, std::string_view("GET / HTTP/1.1\r\n\r\n"));
    block.handle();
    EXPECT_TRUE(block.closeAfterResponse());
}

// =============================================================================
// 14. Transparent 代理测试 (Redirect / TProxy / DatagramTProxy & Sniffing)
// =============================================================================

class MockRedirectHandler : public HandlerInboundRedirect
{
public:
    Address mockDst = Address::fromHostPort("104.16.132.229", 443);
    std::optional<Address> fetchOriginalDst() override { return mockDst; }
};

class MockTProxyHandler : public HandlerInboundTProxy
{
public:
    Address mockDst = Address::fromHostPort("1.1.1.1", 80);
    std::optional<Address> fetchOriginalDst() override { return mockDst; }
};

static std::vector<uint8_t> makeTlsClientHello(std::string_view serverName)
{
    std::vector<uint8_t> extSni;
    extSni.push_back(0x00);
    extSni.push_back(0x00); // Extension Type: Server Name (0)
    const uint16_t sniExtLen = static_cast<uint16_t>(5 + serverName.size());
    extSni.push_back(static_cast<uint8_t>(sniExtLen >> 8));
    extSni.push_back(static_cast<uint8_t>(sniExtLen & 0xFF));

    const uint16_t sniListLen = static_cast<uint16_t>(3 + serverName.size());
    extSni.push_back(static_cast<uint8_t>(sniListLen >> 8));
    extSni.push_back(static_cast<uint8_t>(sniListLen & 0xFF));
    extSni.push_back(0x00); // HostName type
    const uint16_t nameLen = static_cast<uint16_t>(serverName.size());
    extSni.push_back(static_cast<uint8_t>(nameLen >> 8));
    extSni.push_back(static_cast<uint8_t>(nameLen & 0xFF));
    extSni.insert(extSni.end(), serverName.begin(), serverName.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01); // Handshake Type: ClientHello
    hs.push_back(0x00);
    hs.push_back(0x00);
    hs.push_back(0x00);

    hs.push_back(0x03);
    hs.push_back(0x03); // TLS 1.2 client version

    for (int i = 0; i < 32; ++i)
    {
        hs.push_back(0x11);
    }

    hs.push_back(0x00); // Session ID len 0

    hs.push_back(0x00);
    hs.push_back(0x02);
    hs.push_back(0x13);
    hs.push_back(0x01);

    hs.push_back(0x01);
    hs.push_back(0x00);

    const uint16_t extTotalLen = static_cast<uint16_t>(extSni.size());
    hs.push_back(static_cast<uint8_t>(extTotalLen >> 8));
    hs.push_back(static_cast<uint8_t>(extTotalLen & 0xFF));
    hs.insert(hs.end(), extSni.begin(), extSni.end());

    const uint32_t hsLen = static_cast<uint32_t>(hs.size() - 4);
    hs[1] = static_cast<uint8_t>((hsLen >> 16) & 0xFF);
    hs[2] = static_cast<uint8_t>((hsLen >> 8) & 0xFF);
    hs[3] = static_cast<uint8_t>(hsLen & 0xFF);

    std::vector<uint8_t> record;
    record.push_back(0x16);
    record.push_back(0x03);
    record.push_back(0x01);
    const uint16_t recLen = static_cast<uint16_t>(hs.size());
    record.push_back(static_cast<uint8_t>(recLen >> 8));
    record.push_back(static_cast<uint8_t>(recLen & 0xFF));
    record.insert(record.end(), hs.begin(), hs.end());

    return record;
}

TEST(HandlerTransparentTest, RedirectWithTlsSniSniffing)
{
    MockRedirectHandler handler;
    Address reportedTarget{};
    bool callbackInvoked = false;

    handler.setOnRequest(
        [&](uint8_t cmd, const Address &target)
        {
            EXPECT_EQ(cmd, 0x01);
            reportedTarget = target;
            callbackInvoked = true;
        });

    // 初始 resolve 原始目的
    handler.handle();
    EXPECT_EQ(handler.stage(), TransparentStage::SNIFFING);
    EXPECT_FALSE(callbackInvoked);

    auto tlsPkt = makeTlsClientHello("openai.com");
    feed(handler, std::string_view(reinterpret_cast<const char *>(tlsPkt.data()), tlsPkt.size()));
    handler.handle();

    EXPECT_EQ(handler.stage(), TransparentStage::STREAMING);
    EXPECT_TRUE(callbackInvoked);
    EXPECT_EQ(reportedTarget.type, AddressType::DOMAIN);
    EXPECT_EQ(reportedTarget.host, "openai.com");
    EXPECT_EQ(reportedTarget.port, 443);
}

TEST(HandlerTransparentTest, TProxyWithHttpHostSniffing)
{
    MockTProxyHandler handler;
    Address reportedTarget{};
    bool callbackInvoked = false;

    handler.setOnRequest(
        [&](uint8_t, const Address &target)
        {
            reportedTarget = target;
            callbackInvoked = true;
        });

    handler.handle();
    EXPECT_EQ(handler.stage(), TransparentStage::SNIFFING);

    std::string httpReq = "GET / HTTP/1.1\r\nHost: rust-lang.org:8080\r\n\r\n";
    feed(handler, httpReq);
    handler.handle();

    EXPECT_EQ(handler.stage(), TransparentStage::STREAMING);
    EXPECT_TRUE(callbackInvoked);
    EXPECT_EQ(reportedTarget.type, AddressType::DOMAIN);
    EXPECT_EQ(reportedTarget.host, "rust-lang.org");
    EXPECT_EQ(reportedTarget.port, 8080);
}

TEST(HandlerTransparentTest, FallbackToDnsReverseCache)
{
    // 向反向 DNS 缓存写入一条记录
    in_addr ip{};
    ::inet_pton(AF_INET, "104.16.132.229", &ip);
    dns::DnsReverseCache::instance().insert(ip, "cached-cdn.net", 300);

    MockRedirectHandler handler;
    Address reportedTarget{};
    bool callbackInvoked = false;

    handler.setOnRequest(
        [&](uint8_t, const Address &target)
        {
            reportedTarget = target;
            callbackInvoked = true;
        });

    handler.handle();
    // 注入非 TLS/HTTP 的私有协议数据
    std::string nonSniffablePayload(64, '\xAA');
    feed(handler, nonSniffablePayload);
    handler.handle();

    EXPECT_EQ(handler.stage(), TransparentStage::STREAMING);
    EXPECT_TRUE(callbackInvoked);
    // 应当成功降级命中反向 DNS 缓存并升级为域名
    EXPECT_EQ(reportedTarget.type, AddressType::DOMAIN);
    EXPECT_EQ(reportedTarget.host, "cached-cdn.net");
    EXPECT_EQ(reportedTarget.port, 443);
}

TEST(HandlerTransparentTest, DatagramTProxyPacketHandling)
{
    bool packetReceived = false;
    sockaddr_in clientPeer{};
    clientPeer.sin_family = AF_INET;
    clientPeer.sin_port = htons(12345);
    ::inet_pton(AF_INET, "192.168.1.100", &clientPeer.sin_addr);

    sockaddr_in origDst{};
    origDst.sin_family = AF_INET;
    origDst.sin_port = htons(53);
    ::inet_pton(AF_INET, "8.8.8.8", &origDst.sin_addr);

    HandlerInboundDatagramTProxy tproxy(
        [&](const sockaddr_in &client, const Address &target, const char *data, size_t n)
        {
            packetReceived = true;
            EXPECT_EQ(client.sin_port, htons(12345));
            EXPECT_EQ(target.type, AddressType::DOMAIN);
            EXPECT_EQ(target.host, "mytest.org");
            EXPECT_EQ(target.port, 53);
            EXPECT_GT(n, 0u);
            (void)data;
        });

    // 构造发往 8.8.8.8:53 的 DNS 查询包
    std::vector<uint8_t> dnsQuery = {0x33, 0x44, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                                     0x00, 0x00, 6,    'm',  'y',  't',  'e',  's',  't',  3,
                                     'o',  'r',  'g',  0x00, 0x00, 0x01, 0x00, 0x01};

    tproxy.onDatagramWithDst(clientPeer, origDst, reinterpret_cast<const char *>(dnsQuery.data()), dnsQuery.size());
    EXPECT_TRUE(packetReceived);
}

TEST(HandlerTransparentTest, AcceptorTransparentAcceptConnectionPropagatesFdAndSniffing)
{
    AcceptorTransparent acc("tproxy-test", "127.0.0.1", 0, false);
    int sp[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp), 0);

    Connection *conn = nullptr;
    EXPECT_EQ(acc.acceptConnection(sp[0], conn), HandshakeStatus::SUCCESS);
    ASSERT_NE(conn, nullptr);
    ASSERT_NE(conn->handler(), nullptr);
    EXPECT_EQ(conn->handler()->fd(), sp[0]);

    auto *tproxyH = dynamic_cast<handler::HandlerInboundTProxy *>(conn->handler());
    ASSERT_NE(tproxyH, nullptr);
    EXPECT_FALSE(tproxyH->isSniffingEnabled());

    // 直接触发 handle()：socketpair 非 netfilter IPv4 TPROXY 套接字，应干净转入 ERROR 状态并置 closeAfterResponse
    conn->handle();
    EXPECT_EQ(tproxyH->stage(), TransparentStage::ERROR);
    EXPECT_TRUE(tproxyH->closeAfterResponse());

    conn->close();
    delete conn;
    ::close(sp[1]);
}
