#include "../src/config/singbox.hpp"
#include "../src/core.hpp"
#include "../src/http/h2_transport.hpp"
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
    http::Http2Transport h2Cli(false, "/h2", "example.com");
    http::Http2Transport h2Srv(true, "/h2", "example.com");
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

TEST(AllProtocolsTest, SingBoxConfigAndCoreAllProtocols)
{
    const std::string cfgJson = R"({
      "inbounds": [
        {"type": "tuic", "tag": "in-tuic", "listen": "127.0.0.1", "listen_port": 24001, "users": [{"uuid": "12345678-1234-1234-1234-123456789012", "password": "pw"}]},
        {"type": "shadowtls", "tag": "in-stls", "listen": "127.0.0.1", "listen_port": 24002, "users": [{"password": "pw"}]},
        {"type": "snell", "tag": "in-snell", "listen": "127.0.0.1", "listen_port": 24003},
        {"type": "anytls", "tag": "in-anytls", "listen": "127.0.0.1", "listen_port": 24004, "users": [{"password": "pw"}]},
        {"type": "naive", "tag": "in-naive", "listen": "127.0.0.1", "listen_port": 24005, "users": [{"username": "u", "password": "p"}]},
        {"type": "hysteria", "tag": "in-hy1", "listen": "127.0.0.1", "listen_port": 24006, "users": [{"password": "pw"}]},
        {"type": "ssh", "tag": "in-ssh", "listen": "127.0.0.1", "listen_port": 24007},
        {"type": "wireguard", "tag": "in-wg", "listen": "127.0.0.1", "listen_port": 24008},
        {"type": "masque", "tag": "in-masque", "listen": "127.0.0.1", "listen_port": 24009},
        {"type": "openvpn", "tag": "in-ovpn", "listen": "127.0.0.1", "listen_port": 24010},
        {"type": "openconnect", "tag": "in-oc", "listen": "127.0.0.1", "listen_port": 24011},
        {"type": "tailscale", "tag": "in-ts", "listen": "127.0.0.1", "listen_port": 24012},
        {"type": "cloudflared", "tag": "in-cf", "listen": "127.0.0.1", "listen_port": 24013}
      ],
      "outbounds": [
        {"type": "vless", "tag": "out-vless", "server": "127.0.0.1", "server_port": 443, "uuid": "12345678-1234-1234-1234-123456789012", "flow": "xtls-rprx-vision",
         "tls": {"enabled": true, "server_name": "example.com", "utls": {"enabled": true, "fingerprint": "chrome"}, "reality": {"enabled": true, "public_key": "pub", "short_id": "01"}},
         "multiplex": {"enabled": true, "protocol": "h2mux", "padding": true}},
        {"type": "shadowsocks", "tag": "out-ss2022", "server": "127.0.0.1", "server_port": 8388, "method": "2022-blake3-aes-256-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "transport": {"type": "httpupgrade", "path": "/hu"}},
        {"type": "tuic", "tag": "out-tuic", "server": "127.0.0.1", "server_port": 443, "uuid": "12345678-1234-1234-1234-123456789012", "password": "pw"},
        {"type": "shadowtls", "tag": "out-stls", "server": "127.0.0.1", "server_port": 443, "password": "pw", "server_name": "www.bing.com"},
        {"type": "snell", "tag": "out-snell", "server": "127.0.0.1", "server_port": 6160},
        {"type": "anytls", "tag": "out-anytls", "server": "127.0.0.1", "server_port": 443, "password": "pw"},
        {"type": "naive", "tag": "out-naive", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p"},
        {"type": "hysteria", "tag": "out-hy1", "server": "127.0.0.1", "server_port": 443, "password": "pw"},
        {"type": "ssh", "tag": "out-ssh", "server": "127.0.0.1", "server_port": 22, "username": "root"},
        {"type": "wireguard", "tag": "out-wg", "server": "127.0.0.1", "server_port": 51820, "private_key": "priv", "peer_public_key": "pub"},
        {"type": "masque", "tag": "out-masque", "server": "127.0.0.1", "server_port": 443},
        {"type": "openvpn", "tag": "out-ovpn", "server": "127.0.0.1", "server_port": 1194},
        {"type": "openconnect", "tag": "out-oc", "server": "127.0.0.1", "server_port": 443},
        {"type": "tor", "tag": "out-tor", "server": "127.0.0.1", "server_port": 9050},
        {"type": "tailscale", "tag": "out-ts", "server": "127.0.0.1", "server_port": 41641}
      ],
      "route": {"final": "out-vless"}
    })";

    auto parsed = config::singbox::parseSingBoxConfig(cfgJson);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    EXPECT_EQ(parsed->inbounds.size(), 13u);
    EXPECT_EQ(parsed->outbounds.size(), 15u);
    EXPECT_EQ(parsed->outbounds[0].flow, "xtls-rprx-vision");
    EXPECT_TRUE(parsed->outbounds[0].transport.enableReality);
    EXPECT_EQ(parsed->outbounds[0].transport.utlsFingerprint, "chrome");
    EXPECT_TRUE(parsed->outbounds[0].multiplexEnabled);
    EXPECT_EQ(parsed->outbounds[1].transport.type, transport::TransportType::HTTPUPGRADE);

    Core core;
    core.applyConfig(*parsed);
    for (const auto &inb : parsed->inbounds)
    {
        EXPECT_NE(core.acceptors().get(inb.tag), nullptr) << "missing inbound: " << inb.tag << " (" << inb.protocol << ")";
    }
    for (const auto &outb : parsed->outbounds)
    {
        EXPECT_NE(core.dialers().get(outb.tag), nullptr) << "missing outbound: " << outb.tag << " (" << outb.type << ")";
    }
}
