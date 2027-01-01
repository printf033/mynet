#include "http3/acceptor.hpp"
#include <gtest/gtest.h>

TEST(Http3Acceptor, RequiresQuicCertificate)
{
    mynet::AcceptorHttp3 acceptor;
    mynet::transport::TransportConfig config{};
    config.type = mynet::transport::TransportType::QUIC;
    auto result = acceptor.setTransportConfig(std::move(config));
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error(), mynet::ERR::SSL_CONFIG_FAILED);
}

TEST(Http3Acceptor, DoesNotAttachStreamTransportPipeline)
{
    mynet::AcceptorHttp3 acceptor;
    mynet::transport::TransportConfig config{};
    config.type = mynet::transport::TransportType::QUIC;
    config.tlsConfigured = true;
    config.tls.certFile = std::string(MYNET_TEST_CERT_DIR) + "/ser.crt";
    config.tls.keyFile = std::string(MYNET_TEST_CERT_DIR) + "/ser.key";
    config.tls.minVersion = TLS1_3_VERSION;
    config.tls.maxVersion = TLS1_3_VERSION;
    config.tls.ciphers = "";
    config.tls.tls13CipherSuites = "";
    config.tls.alpnProtocols = "h3";
    config.tls.sessionTimeout = 3600;
    config.tls.enableSessionTickets = true;
    config.tls.numTickets = 2;
    config.tls.sessionIdContext = "test-http3-acceptor";
    ASSERT_TRUE(acceptor.setTransportConfig(std::move(config)));

    auto handler = acceptor.buildConfiguredHandler();
    ASSERT_NE(handler, nullptr);
    EXPECT_NE(dynamic_cast<mynet::http3::HandlerInboundHttp3 *>(handler.get()), nullptr);
    EXPECT_TRUE(handler->transportPipeline().empty());
}
