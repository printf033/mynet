#include "../src/http2/transport.hpp"
#include "../src/http/httpupgrade.hpp"
#include "../src/mux/singmux.hpp"
#include "../src/quic/transport.hpp"
#include "../src/shadowsocks/ss2022.hpp"
#include "../src/tls/acme.hpp"
#include "../src/tls/utls.hpp"
#include <gtest/gtest.h>
#include <string>
#include <vector>

using namespace mynet;

TEST(AllProtocolsTest, TransportsAndUtlsAcmeSingMux)
{
    // uTLS fingerprint parsing & SSL_CTX application
    EXPECT_EQ(tls::utls::parseFingerprint("chrome"), tls::utls::Fingerprint::CHROME);
    EXPECT_EQ(tls::utls::parseFingerprint("firefox"), tls::utls::Fingerprint::FIREFOX);
    EXPECT_EQ(tls::utls::parseFingerprint("safari"), tls::utls::Fingerprint::SAFARI);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    ASSERT_NE(ctx, nullptr);
    EXPECT_TRUE(tls::utls::applyToContext(ctx, tls::utls::Fingerprint::CHROME).has_value());
    SSL_CTX_free(ctx);

    // ACME AccountKey & ChallengeManager
    tls::acme::AccountKey key;
    ASSERT_TRUE(key.generateP256().has_value());
    EXPECT_TRUE(key.isValid());
    auto thumb = key.jwkThumbprint();
    ASSERT_TRUE(thumb.has_value());
    EXPECT_FALSE(thumb->empty());
    auto jws = key.signJws("{\"alg\":\"ES256\"}", "{\"status\":\"pending\"}");
    ASSERT_TRUE(jws.has_value());
    EXPECT_NE(jws->find("\"signature\""), std::string::npos);

    tls::acme::ChallengeManager cm;
    cm.setHttp01Token("tok123", "tok123.thumb");
    auto resolved = cm.resolveHttp01Path("/.well-known/acme-challenge/tok123");
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(*resolved, "tok123.thumb");

    // HTTPUpgrade roundtrip
    http::HttpUpgradeTransport huCli(false, "/ws", "example.com");
    http::HttpUpgradeTransport huSrv(true, "/ws", "example.com");
    auto hs = huCli.startHandshake();
    ASSERT_TRUE(hs.has_value());
    RequestBuffer srvApp, cliApp;
    ResponseQueue srvWire, cliWire;
    ASSERT_TRUE(srvWire.init(16).has_value());
    ASSERT_TRUE(cliWire.init(16).has_value());
    ASSERT_TRUE(huSrv.onWireInput(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(hs->data()), hs->size()), srvApp, srvWire).has_value());
    EXPECT_TRUE(huSrv.isReady());
    ASSERT_FALSE(srvWire.empty());
    std::string resp(srvWire.front());
    srvWire.pop();
    ASSERT_TRUE(huCli.onWireInput(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(resp.data()), resp.size()), cliApp, cliWire).has_value());
    EXPECT_TRUE(huCli.isReady());

    // HTTP/2 transport roundtrip
    http2::Http2Transport h2Cli(false, "/h2", "example.com");
    http2::Http2Transport h2Srv(true, "/h2", "example.com");
    auto h2Hs = h2Cli.startHandshake();
    ASSERT_TRUE(h2Hs.has_value());
    RequestBuffer h2SrvApp, h2CliApp;
    ResponseQueue h2SrvWire, h2CliWire;
    ASSERT_TRUE(h2SrvWire.init(16).has_value());
    ASSERT_TRUE(h2CliWire.init(16).has_value());
    ASSERT_TRUE(h2Srv.onWireInput(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(h2Hs->data()), h2Hs->size()), h2SrvApp, h2SrvWire).has_value());
    EXPECT_TRUE(h2Srv.isReady());

    // QUIC transport
    quic::QuicTransport qt(false, "example.com", "h3");
    EXPECT_FALSE(qt.startHandshake().has_value());
    EXPECT_TRUE(qt.isReady());

    // sing-mux session header & frame roundtrip
    mux::MuxSessionHeader sh{mux::kMuxVersion1, mux::MuxProtocol::H2MUX, true};
    auto encSh = mux::encodeSessionHeader(sh);
    auto decSh = mux::decodeSessionHeader(encSh);
    ASSERT_TRUE(decSh.has_value());
    EXPECT_EQ(decSh->version, mux::kMuxVersion1);
    EXPECT_EQ(decSh->protocol, mux::MuxProtocol::H2MUX);
    EXPECT_TRUE(decSh->padding);

    mux::MuxFrame mf{mux::kMuxVersion0, mux::FrameCmd::PSH, 5, 42, {'h', 'e', 'l', 'l', 'o'}};
    auto encMf = mux::encodeFrame(mf);
    auto decMf = mux::decodeFrame(encMf);
    ASSERT_TRUE(decMf.has_value());
    EXPECT_EQ(decMf->first.streamId, 42u);
    EXPECT_EQ(decMf->first.payload.size(), 5u);
}

TEST(AllProtocolsTest, Shadowsocks2022KdfAndCodec)
{
    EXPECT_TRUE(handler::ss2022::isSs2022Method("2022-blake3-aes-128-gcm"));
    EXPECT_TRUE(handler::ss2022::isSs2022Method("2022-blake3-aes-256-gcm"));
    EXPECT_TRUE(handler::ss2022::isSs2022Method("2022-blake3-chacha20-poly1305"));

    std::array<uint8_t, 32> psk{};
    psk.fill(0x42);
    std::array<uint8_t, 32> salt{};
    salt.fill(0x11);
    std::array<uint8_t, 32> sub1{}, sub2{};
    ASSERT_TRUE(handler::ss2022::deriveSessionSubkey(psk, salt, sub1));
    ASSERT_TRUE(handler::ss2022::deriveSessionSubkey(psk, salt, sub2));
    EXPECT_EQ(sub1, sub2);
}
