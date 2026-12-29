#include "http3/dialer.hpp"
#include "http3/inbound.hpp"
#include "reactor.hpp"
#include "test_config_support.hpp"
#include "transportStack.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#ifndef MYNET_TEST_CERT_DIR
#error MYNET_TEST_CERT_DIR must point to the test certificates
#endif

TEST(Http3Client, ConnectsAndCarriesBidirectionalTunnelData)
{
    using namespace mynet;
    transport::TransportConfig tlsConfig{};
    tlsConfig.certFile = std::string(MYNET_TEST_CERT_DIR) + "/ser.crt";
    tlsConfig.keyFile = std::string(MYNET_TEST_CERT_DIR) + "/ser.key";
    auto contextResult = transport::createSharedServerSslContext(tlsConfig, TlsProtocolType::DatagramQuic);
    ASSERT_TRUE(contextResult);
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> tls(*contextResult, SSL_CTX_free);

    std::atomic<size_t> serverReadBytes{0};
    std::atomic<size_t> clientReadBytes{0};
    std::shared_ptr<Stream> echoChannel;
    http3::HandlerInboundHttp3 serverHandler(tls.get());
    serverHandler.setConnectHandler(
        [&serverReadBytes, &echoChannel](const http::Request &, std::shared_ptr<Stream> stream)
        {
            echoChannel = stream;
            std::weak_ptr<Stream> weakStream = stream;
            stream->setReadReadyCallback(
                [weakStream, &serverReadBytes]
                {
                    auto channel = weakStream.lock();
                    if (channel == nullptr)
                    {
                        return;
                    }
                    std::array<uint8_t, 4096> buffer{};
                    for (;;)
                    {
                        auto read = channel->readBytes(buffer);
                        if (!read || *read == 0)
                        {
                            return;
                        }
                        serverReadBytes.fetch_add(*read, std::memory_order_relaxed);
                        if (!channel->writeBytes(std::span<const uint8_t>(buffer.data(), *read)))
                        {
                            return;
                        }
                    }
                });
            return true;
        });

    Reactor<AcceptorBase<http3::HandlerInboundHttp3>> reactor;
    std::atomic<bool> serverStarted{false};
    std::thread serverThread(
        [&]
        { serverStarted.store(reactor.runUdp("127.0.0.1", 0, serverHandler).has_value(), std::memory_order_release); });

    uint16_t serverPort = 0;
    for (size_t i = 0; i < 200 && serverPort == 0; ++i)
    {
        const int fd = reactor.udpFd();
        if (fd >= 0)
        {
            sockaddr_in address{};
            socklen_t addressLen = sizeof(address);
            if (::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &addressLen) == 0)
            {
                serverPort = ntohs(address.sin_port);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    bool connected = false;
    bool echoed = false;
    bool requestCompleted = false;
    int requestStatus = 0;
    if (serverPort != 0)
    {
        DialerHttp3 dialer("test", "127.0.0.1", serverPort);
        transport::TransportConfig clientTls{};
        clientTls.caFile = tlsConfig.certFile;
        dialer.setTransportConfig(std::move(clientTls));
        auto dial = dialer.dialForwarder(Address::fromDomain("origin.example", 80));
        if (dial)
        {
            int clientSocket[2]{-1, -1};
            const bool socketsCreated = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, clientSocket) == 0;
            Handler inbound;
            if (socketsCreated)
            {
                inbound.onConnect(clientSocket[1]);
            }
            constexpr std::string_view message = "ngtcp2-nghttp3 tunnel";
            if (socketsCreated)
            {
                (void)inbound.appendRequest(message);
            }
            Forwarder forwarder;
            auto session = socketsCreated ? forwarder.bridgeDispatched(inbound, std::move(dial->handler),
                                                                       clientSocket[1], dial->fd, true, false, false,
                                                                       {}, Address::fromDomain("origin.example", 80),
                                                                       "http3", std::nullopt, std::move(dial->channel))
                                          : nullptr;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            std::array<uint8_t, 4096> buffer{};
            while (session != nullptr && !session->outbound()->isEstablished() &&
                   std::chrono::steady_clock::now() < deadline)
            {
                pollfd event{session->outboundFd(), POLLIN, 0};
                (void)::poll(&event, 1, 50);
                (void)session->pump();
            }
            connected = session != nullptr && session->outbound()->isEstablished();
            if (connected)
            {
                std::string echoedBytes;
                while (!echoed && std::chrono::steady_clock::now() < deadline)
                {
                    pollfd events[] = {{session->outboundFd(), POLLIN, 0}, {clientSocket[0], POLLIN, 0}};
                    (void)::poll(events, std::size(events), 50);
                    (void)session->pump();
                    const ssize_t read = ::recv(clientSocket[0], buffer.data(), buffer.size(), MSG_DONTWAIT);
                    if (read > 0)
                    {
                        clientReadBytes.fetch_add(static_cast<size_t>(read), std::memory_order_relaxed);
                        echoedBytes.append(reinterpret_cast<const char *>(buffer.data()), static_cast<size_t>(read));
                        if (echoedBytes == message)
                        {
                            echoed = true;
                        }
                    }
                }
            }
            if (session != nullptr)
            {
                session->close(true);
            }
            if (clientSocket[0] >= 0)
            {
                ::close(clientSocket[0]);
            }
            if (clientSocket[1] >= 0)
            {
                ::close(clientSocket[1]);
            }
            if (!socketsCreated && dial->fd >= 0)
            {
                ::close(dial->fd);
            }
        }

        auto requestFd = dialer.dialDatagram(Address::fromDomain("origin.example", 443));
        if (requestFd)
        {
            {
                auto requestChannel =
                    std::make_shared<http3::ClientChannel>(*requestFd, "127.0.0.1", tlsConfig.certFile);
                handler::HandlerOutboundHttp3 outbound;
                outbound.setRequestChannel(requestChannel);
                http::RequestHead head;
                head.method = "POST";
                head.target = "/upload";
                head.authority = "origin.example";
                auto opened = outbound.openRequest(std::move(head));
                if (opened)
                {
                    opened->response.setEvents({
                        .onHeaders = [&requestStatus](const http::ResponseHead &response)
                        { requestStatus = response.statusCode; },
                        .onComplete = [&requestCompleted] { requestCompleted = true; },
                    });
                    const auto write = opened->request.write("payload");
                    const bool finished = opened->request.finish();
                    if (write == http::WriteStatus::OK && finished)
                    {
                        const auto requestDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                        while (!requestCompleted && requestChannel->isOpen() &&
                               std::chrono::steady_clock::now() < requestDeadline)
                        {
                            pollfd event{*requestFd, POLLIN, 0};
                            (void)::poll(&event, 1, 20);
                            (void)requestChannel->driveOnce();
                        }
                    }
                }
            }
            ::close(*requestFd);
        }
    }

    reactor.stop();
    serverThread.join();
    echoChannel.reset();
    EXPECT_TRUE(serverStarted.load(std::memory_order_acquire));
    EXPECT_TRUE(connected);
    EXPECT_TRUE(echoed) << "server read " << serverReadBytes.load() << " bytes; client read " << clientReadBytes.load()
                        << " bytes";
    EXPECT_TRUE(requestCompleted);
    EXPECT_EQ(requestStatus, 501);
}
