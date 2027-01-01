#include "acceptorManager.hpp"
#include "reactor.hpp"
#if defined(MYNET_ENABLE_URING)
#include "proactor.hpp"
#endif
#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace mynet;
using namespace mynet::handler;

// =============================================================================
// 1. 入站节点注册表与基础属性测试
// =============================================================================

TEST(InboundManagerTest, RegistryAndTypes)
{
    AcceptorManager mgr;
    EXPECT_EQ(mgr.size(), 0u);

    auto vless = std::make_shared<AcceptorVless>("vless-in", "127.0.0.1", 1080, "de04add9-5c1a-4b08-8e65-244e45cf5483");
    EXPECT_EQ(vless->tag(), "vless-in");
    EXPECT_EQ(vless->type(), "vless");
    EXPECT_EQ(vless->host(), "127.0.0.1");
    EXPECT_EQ(vless->port(), 1080);
    EXPECT_TRUE(vless->isSniffingEnabled());

    auto socks = std::make_shared<AcceptorSocks5>("socks-in", "127.0.0.1", 1081, "admin", "pass123");
    EXPECT_EQ(socks->tag(), "socks-in");
    EXPECT_EQ(socks->type(), "socks5");

    auto http = std::make_shared<AcceptorHttp>("http-in", "127.0.0.1", 8080);
    EXPECT_EQ(http->type(), "http");

    auto trojan = std::make_shared<AcceptorTrojan>("trojan-in", "0.0.0.0", 443, "trojan_secret");
    EXPECT_EQ(trojan->type(), "trojan");

    auto direct = std::make_shared<AcceptorDirect>("direct-in", "127.0.0.1", 9000);
    EXPECT_EQ(direct->type(), "direct");

    auto ss = std::make_shared<AcceptorShadowsocks>("ss-in", "127.0.0.1", 8388, "aes-128-gcm", "password");
    EXPECT_EQ(ss->tag(), "ss-in");
    EXPECT_EQ(ss->type(), "shadowsocks");

    mgr.registerAcceptor(vless);
    mgr.registerAcceptor(socks);
    mgr.registerAcceptor(http);
    mgr.registerAcceptor(trojan);
    mgr.registerAcceptor(direct);
    mgr.registerAcceptor(ss);

    EXPECT_EQ(mgr.size(), 6u);
    EXPECT_TRUE(mgr.has("vless-in"));
    EXPECT_TRUE(mgr.has("socks-in"));
    EXPECT_TRUE(mgr.has("http-in"));
    EXPECT_TRUE(mgr.has("trojan-in"));
    EXPECT_TRUE(mgr.has("direct-in"));
    EXPECT_TRUE(mgr.has("ss-in"));

    auto tags = mgr.listTags();
    EXPECT_EQ(tags.size(), 6u);

    mgr.remove("direct-in");
    EXPECT_FALSE(mgr.has("direct-in"));
    EXPECT_EQ(mgr.size(), 5u);
}

// =============================================================================
// 2. 状态机工厂产出正确性测试
// =============================================================================

TEST(InboundManagerTest, HandlerFactoryProduction)
{
    AcceptorSocks5 socks("s5", "127.0.0.1", 1080, "admin", "secret");
    auto hSocks = socks.createHandler();
    ASSERT_NE(hSocks, nullptr);
    EXPECT_EQ(hSocks->inboundStage(), InboundStage::HANDSHAKE);

    AcceptorVless vless("vless", "127.0.0.1", 1080, "de04add9-5c1a-4b08-8e65-244e45cf5483");
    auto hVless = vless.createHandler();
    ASSERT_NE(hVless, nullptr);

    AcceptorHttp http("http", "127.0.0.1", 8080);
    auto hHttp = http.createHandler();
    ASSERT_NE(hHttp, nullptr);

    AcceptorTrojan trojan("trojan", "127.0.0.1", 443, "pwd");
    auto hTrojan = trojan.createHandler();
    ASSERT_NE(hTrojan, nullptr);

    AcceptorDirect direct("direct", "127.0.0.1", 9000);
    auto hDirect = direct.createHandler();
    ASSERT_NE(hDirect, nullptr);
    EXPECT_EQ(hDirect->inboundStage(), InboundStage::STREAMING);

    AcceptorShadowsocks ssIn("ss", "127.0.0.1", 8388, "aes-128-gcm", "pass");
    auto hSs = ssIn.createHandler();
    ASSERT_NE(hSs, nullptr);
    EXPECT_EQ(hSs->inboundStage(), InboundStage::HANDSHAKE);
}

// =============================================================================
// 3. 监听生命周期与客户端连接接入测试 (Listen & Accept)
// =============================================================================

TEST(InboundManagerTest, ListenAndAcceptOne)
{
    // 监听在 127.0.0.1 端口 0 (动态空闲端口)
    AcceptorSocks5 inbound("socks-ephemeral", "127.0.0.1", 0);
    EXPECT_FALSE(inbound.isRunning());
    EXPECT_EQ(inbound.listenFd(), -1);

    auto res = inbound.listen();
    ASSERT_TRUE(res.has_value());
    EXPECT_TRUE(inbound.isRunning());
    EXPECT_GE(inbound.listenFd(), 0);
    EXPECT_GT(inbound.port(), 0);

    const uint16_t dynamicPort = inbound.port();

    // 客户端发起非阻塞 TCP 连接
    int clientFd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ASSERT_GE(clientFd, 0);

    sockaddr_in srvAddr{};
    srvAddr.sin_family = AF_INET;
    srvAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srvAddr.sin_port = htons(dynamicPort);

    int connRc = ::connect(clientFd, reinterpret_cast<sockaddr *>(&srvAddr), sizeof(srvAddr));
    if (connRc < 0)
    {
        ASSERT_EQ(errno, EINPROGRESS);
    }

    // Inbound 端进行非阻塞 acceptOne
    auto acceptRes = inbound.acceptOne();
    // 如果握手还在路上，稍作重试
    if (!acceptRes)
    {
        usleep(5000);
        acceptRes = inbound.acceptOne();
    }

    ASSERT_TRUE(acceptRes.has_value());
    EXPECT_GE(acceptRes->first, 0);

    ::close(acceptRes->first);
    ::close(clientFd);
    inbound.close();
    EXPECT_FALSE(inbound.isRunning());
    EXPECT_EQ(inbound.listenFd(), -1);
}

// =============================================================================
// 4. AcceptorManager 批量并发启停测试 (Batch StartAll / StopAll)
// =============================================================================

TEST(InboundManagerTest, BatchStartAllAndStopAll)
{
    AcceptorManager mgr;

    auto in1 = std::make_shared<AcceptorSocks5>("in-1", "127.0.0.1", 0);
    auto in2 = std::make_shared<AcceptorHttp>("in-2", "127.0.0.1", 0);

    mgr.registerAcceptor(in1);
    mgr.registerAcceptor(in2);

    auto res = mgr.startAll();
    ASSERT_TRUE(res.has_value());

    EXPECT_TRUE(in1->isRunning());
    EXPECT_TRUE(in2->isRunning());
    EXPECT_GE(in1->listenFd(), 0);
    EXPECT_GE(in2->listenFd(), 0);
    EXPECT_GT(in1->port(), 0);
    EXPECT_GT(in2->port(), 0);

    mgr.stopAll();

    EXPECT_FALSE(in1->isRunning());
    EXPECT_FALSE(in2->isRunning());
    EXPECT_EQ(in1->listenFd(), -1);
    EXPECT_EQ(in2->listenFd(), -1);
}

// =============================================================================
// 5. Reactor 多协议与单接收器统一驱动接入测试
// =============================================================================

TEST(InboundManagerTest, ReactorDrivesAcceptor)
{
    using Server = Reactor<AcceptorBase<Handler>>;
    Server reactor;

    auto listenRes = reactor.listenTcp("127.0.0.1", 0);
    ASSERT_TRUE(listenRes.has_value());
    EXPECT_GE(reactor.tcpFd(), 0);
    EXPECT_EQ(reactor.listenerCount(), 1u);

    sockaddr_in boundAddr{};
    socklen_t len = sizeof(boundAddr);
    ::getsockname(reactor.tcpFd(), reinterpret_cast<sockaddr *>(&boundAddr), &len);
    const uint16_t port = ntohs(boundAddr.sin_port);
    ASSERT_GT(port, 0);

    // 在后台线程运行 Reactor 事件循环
    std::thread serverThread(
        [&reactor]()
        {
            ServerConfig scfg{};
            ReactorConfig rcfg{};
            [[maybe_unused]] auto _ = reactor.serve(scfg, rcfg);
        });

    usleep(10000);
    int clientFd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ASSERT_GE(clientFd, 0);

    sockaddr_in srvAddr{};
    srvAddr.sin_family = AF_INET;
    srvAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srvAddr.sin_port = htons(port);
    ::connect(clientFd, reinterpret_cast<sockaddr *>(&srvAddr), sizeof(srvAddr));

    for (int i = 0; i < 50 && reactor.connections() == 0; ++i)
    {
        usleep(5000);
    }
    EXPECT_GE(reactor.connections(), 1u);

    ::close(clientFd);
    reactor.stop();
    if (serverThread.joinable())
    {
        serverThread.join();
    }
}

#if defined(MYNET_ENABLE_URING)
// =============================================================================
// 6. Proactor 统一监听与连接接入测试 (io_uring)
// =============================================================================

TEST(InboundManagerTest, ProactorDrivesAcceptor)
{
    using Server = Proactor<AcceptorBase<Handler>>;
    Server proactor;

    auto listenRes = proactor.listenTcp("127.0.0.1", 0);
    ASSERT_TRUE(listenRes.has_value());
    EXPECT_GE(proactor.tcpFd(), 0);
    EXPECT_EQ(proactor.listenerCount(), 1u);

    proactor.reset();
    EXPECT_EQ(proactor.tcpFd(), -1);
    EXPECT_EQ(proactor.listenerCount(), 0u);
}

TEST(InboundManagerTest, ProactorServeTcpAcceptAndStop)
{
    using Server = Proactor<AcceptorBase<Handler>>;
    Server proactor;

    ASSERT_TRUE(proactor.listenTcp("127.0.0.1", 0).has_value());
    const sockaddr_in listenAddr = proactor.tcpAddr();
    ASSERT_GT(ntohs(listenAddr.sin_port), 0);

    std::atomic<bool> serveFinished{false};
    Result<> serveRes{};
    std::thread serverThread(
        [&]()
        {
            ServerConfig srv{};
            srv.maxConnections = 128;
            ProactorConfig pc{};
            pc.sqEntries = 64;
            pc.cqEntries = 128;
            serveRes = proactor.serve(srv, pc);
            serveFinished.store(true, std::memory_order_release);
        });

    int clientFd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(clientFd, 0);
    if (::connect(clientFd, reinterpret_cast<const sockaddr *>(&listenAddr), sizeof(listenAddr)) == 0)
    {
        constexpr char kPayload[] = "proactor-uring-ok";
        [[maybe_unused]] auto _ = ::send(clientFd, kPayload, sizeof(kPayload) - 1, MSG_NOSIGNAL);
    }

    bool sawConn = false;
    for (int i = 0; i < 60; ++i)
    {
        if (proactor.connections() >= 1u)
        {
            sawConn = true;
            break;
        }
        if (serveFinished.load(std::memory_order_acquire))
        {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    ::close(clientFd);
    proactor.stop();
    if (serverThread.joinable())
    {
        serverThread.join();
    }
    proactor.reset();

    if (!serveRes && serveRes.error() == ERR::URING_QUEUE_FAILED)
    {
        GTEST_SKIP() << "io_uring_queue_init restricted in sandbox environment";
    }
    EXPECT_TRUE(serveRes.has_value());
    EXPECT_TRUE(sawConn);
}
#endif
