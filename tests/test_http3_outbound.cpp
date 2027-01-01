#include "http3/outbound_.hpp"
#include "http3/inbound_.hpp"
#include "reactor.hpp"
#include "test_config_support.hpp"

#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

TEST(Http3CustomOutbound, ExchangesRequestAndResponseWithCustomInbound)
{
    using Server = mynet::http3::HandlerInboundHttp3<>;
    Server serverHandler;
    mynet::Reactor<mynet::AcceptorBase<Server>> reactor;
    std::atomic<bool> serverStarted{false};
    const auto runtimeConfig = mynet::getMynetConfig();
    const auto listenResult = reactor.listenUdp("127.0.0.1", 0);
    ASSERT_TRUE(listenResult.has_value());
    std::thread serverThread(
        [&]
        { serverStarted.store(reactor.serve(runtimeConfig.server, runtimeConfig.reactor).has_value(),
                               std::memory_order_release); });

    uint16_t serverPort = 0;
    for (size_t i = 0; i < 200 && serverPort == 0; ++i)
    {
        const int fd = reactor.udpFd();
        if (fd >= 0)
        {
            sockaddr_in address{};
            socklen_t addressLength = sizeof(address);
            if (::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &addressLength) == 0)
            {
                serverPort = ntohs(address.sin_port);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    bool completed = false;
    std::string responseBody;
    const std::string payload(4096, 'x');
    int responseStatus = 0;
    int clientFd = -1;
    if (serverPort != 0)
    {
        clientFd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer.sin_port = htons(serverPort);
        if (clientFd >= 0 && ::connect(clientFd, reinterpret_cast<const sockaddr *>(&peer), sizeof(peer)) == 0)
        {
            mynet::http3::HandlerOutboundHttp3 channel(clientFd);
            mynet::http::RequestHead head;
            head.method = "POST";
            head.target = "/custom";
            head.authority = "example.test";
            auto opened = channel.openRequest(std::move(head));
            if (opened)
            {
                opened->response.setEvents({
                    .onHeaders = [&responseStatus](const mynet::http::ResponseHead &response)
                    { responseStatus = response.statusCode; },
                    .onBodyChunk = [&responseBody](std::string_view chunk)
                    { responseBody.append(chunk); },
                    .onComplete = [&completed] { completed = true; },
                });
                const auto writeStatus = opened->request.write(payload);
                const bool finished = opened->request.finish();
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (writeStatus == mynet::http::WriteStatus::OK && finished && !completed &&
                       std::chrono::steady_clock::now() < deadline)
                {
                    pollfd event{clientFd, POLLIN, 0};
                    (void)::poll(&event, 1, 20);
                    (void)channel.driveOnce();
                }
            }
        }
    }

    reactor.stop();
    serverThread.join();
    if (clientFd >= 0)
    {
        ::close(clientFd);
    }
    EXPECT_TRUE(serverStarted.load(std::memory_order_acquire));
    EXPECT_TRUE(completed);
    EXPECT_EQ(responseStatus, 200);
    EXPECT_EQ(responseBody, payload);
}
