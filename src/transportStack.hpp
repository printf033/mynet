#pragma once

/**
 * @file transportStack.hpp
 * @brief TransportConfig 到 Handler::TransportPipeline 的统一装配器
 *
 * 收拢 Acceptor 与 Dialer 的重复传输栈装配逻辑：
 *   Line <-> TLS (可选) <-> WebSocket / gRPC (可选) <-> Proxy Protocol Handler
 */

#include "connection.hpp"
#include "grpc/grpc.hpp"
#include "http/httpupgrade.hpp"
#include "http2/transport.hpp"
#include "quic/transport.hpp"
#include "tls/reality_transport.hpp"
#include "tls/transport.hpp"
#include "tls/utls.hpp"
#include "websocket/websocket.hpp"
#include <memory>
#include <string>

namespace mynet::transport
{

    /**
     * @brief 为开启服务端 TLS 的 TransportConfig 预构建可跨连接共享的 OpenSSL SSL_CTX
     */
    [[nodiscard]] inline Result<SSL_CTX *>
    createSharedServerSslContext(const TransportConfig &cfg, TlsProtocolType protocol = TlsProtocolType::StreamTcp)
    {
        if (cfg.tls.certFile.empty() || cfg.tls.keyFile.empty())
        {
            return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        transport::TlsConfig tls = cfg.tls;
        if (protocol == TlsProtocolType::DatagramQuic && tls.alpnProtocols != "h3")
        {
            return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        auto alpnList = mynet::detail::splitAlpnList(tls.alpnProtocols);
        return mynet::detail::createServerContext(cfg.tls.certFile.c_str(), cfg.tls.keyFile.c_str(), tls,
                                                  alpnList.empty() ? nullptr : &alpnList, protocol);
    }

    /**
     * @brief 按 TransportConfig 为协议 Handler 统一装配外层至内层可叠加传输栈
     */
    [[nodiscard]] inline Result<> attachConfiguredTransport(Handler &handler, const TransportConfig &cfg, bool isServer,
                                                            SSL_CTX *sharedServerCtx = nullptr)
    {
        const bool useTls = cfg.enableTls || cfg.type == TransportType::TLS;
        if (useTls)
        {
            if (!cfg.tlsConfigured)
            {
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
            }
            transport::TlsConfig tls = cfg.tls;

            if (isServer)
            {
                if (sharedServerCtx != nullptr)
                {
                    handler.addTransportLayer(mynet::tls::TlsTransport::fromServerContext(sharedServerCtx));
                }
                else
                {
                    if (cfg.tls.certFile.empty() || cfg.tls.keyFile.empty())
                    {
                        return std::unexpected(ERR::SSL_CONFIG_FAILED);
                    }
                    auto tlsRes =
                        mynet::tls::TlsTransport::createServer(cfg.tls.certFile.c_str(), cfg.tls.keyFile.c_str(), tls);
                    if (!tlsRes)
                    {
                        return std::unexpected(tlsRes.error());
                    }
                    handler.addTransportLayer(std::move(*tlsRes));
                }
            }
            else
            {
                std::string sni = !cfg.sni.empty() ? cfg.sni : cfg.host;
                if (cfg.enableReality && !cfg.realityPublicKey.empty())
                {
                    auto pubOpt = mynet::handler::vless::reality::decodeBase64RawUrl(cfg.realityPublicKey);
                    if (!pubOpt.has_value() || pubOpt->size() != 32)
                    {
                        return std::unexpected(ERR::SSL_CONFIG_FAILED);
                    }
                    mynet::handler::vless::reality::ClientConfig rCfg{};
                    rCfg.serverName = sni;
                    std::memcpy(rCfg.publicKey.data(), pubOpt->data(), 32);
                    if (!cfg.realityShortId.empty())
                    {
                        auto sidOpt = mynet::handler::vless::reality::parseShortId(cfg.realityShortId);
                        if (!sidOpt.has_value())
                        {
                            return std::unexpected(ERR::SSL_CONFIG_FAILED);
                        }
                        rCfg.shortId = *sidOpt;
                    }
                    handler.addTransportLayer(std::make_unique<mynet::tls::RealityTlsTransport>(
                        std::move(sni), std::move(rCfg), tls.alpnProtocols));
                }
                else
                {
                    auto tlsRes = mynet::tls::TlsTransport::createClient(std::move(sni), tls);
                    if (!tlsRes)
                    {
                        return std::unexpected(tlsRes.error());
                    }
                    handler.addTransportLayer(std::move(*tlsRes));
                }
            }
        }

        if (cfg.type == TransportType::WEBSOCKET)
        {
            std::string wsHost = !cfg.host.empty() ? cfg.host : cfg.sni;
            std::string wsPath = cfg.path.empty() ? "/" : cfg.path;
            handler.addTransportLayer(
                std::make_unique<mynet::websocket::WebSocketSession>(isServer, std::move(wsPath), std::move(wsHost)));
        }
        else if (cfg.type == TransportType::GRPC)
        {
            std::string svc = !cfg.serviceName.empty()
                                  ? cfg.serviceName
                                  : ((!cfg.path.empty() && cfg.path != "/") ? cfg.path : std::string("GunService"));
            std::string authority = !cfg.host.empty() ? cfg.host : cfg.sni;
            handler.addTransportLayer(
                std::make_unique<mynet::grpc::GrpcSession>(isServer, std::move(svc), std::move(authority)));
        }
        else if (cfg.type == TransportType::HTTPUPGRADE)
        {
            std::string huHost = !cfg.host.empty() ? cfg.host : cfg.sni;
            std::string huPath = cfg.path.empty() ? "/" : cfg.path;
            handler.addTransportLayer(
                std::make_unique<mynet::http::HttpUpgradeTransport>(isServer, std::move(huPath), std::move(huHost)));
        }
        else if (cfg.type == TransportType::HTTP2)
        {
            std::string h2Host = !cfg.host.empty() ? cfg.host : cfg.sni;
            std::string h2Path = cfg.path.empty() ? "/" : cfg.path;
            handler.addTransportLayer(
                std::make_unique<mynet::http2::Http2Transport>(isServer, std::move(h2Path), std::move(h2Host)));
        }
        else if (cfg.type == TransportType::QUIC)
        {
            std::string qSni = !cfg.sni.empty() ? cfg.sni : cfg.host;
            std::string qAlpn = cfg.tls.alpnProtocols.empty() ? "h3" : cfg.tls.alpnProtocols;
            handler.addTransportLayer(
                std::make_unique<mynet::quic::QuicTransport>(isServer, std::move(qSni), std::move(qAlpn)));
        }

        return {};
    }

} // namespace mynet::transport
