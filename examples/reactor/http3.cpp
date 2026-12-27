#include "common/endpoint.hpp"
#include "config/log.hpp"
#include "error.hpp"
#include "http3/inbound.hpp"
#include "reactor.hpp"
#include <csignal>

// 基于 ngtcp2/nghttp3 的 HTTP/3 服务端（Reactor 驱动）。用法：
//
//     ./reactor_http3              # 监听 0.0.0.0:4433
//     ./reactor_http3 0.0.0.0:4443
//
// 使用仓库 certs/ser.crt 和 certs/ser.key，可用 curl 验证 QUIC/H3 握手：
//     curl -v --http3 https://127.0.0.1:4433/ -k
//
// CONNECT 代理路由由核心代理回调接入；此示例对未配置的请求返回 501。

namespace
{
    mynet::Reactor<mynet::AcceptorBase<mynet::http3::HandlerNativeHttp3>> *g_reactor = nullptr;

    void handleSignal(int)
    {
        if (g_reactor != nullptr)
        {
            g_reactor->stop();
        }
    }
} // namespace

int main(int argc, char *argv[])
{
    // 在产生任何日志之前把 mylog 输出重定向到 stderr：
    // 本程序在 stdout 上流式传输的数据必须保持纯净且不受污染。
    mynet::log::init();

    mynet::example::Endpoint listen;
    if (!mynet::example::resolveEndpoint(argc > 1 ? argv[1] : nullptr, "0.0.0.0:4433", SOCK_DGRAM, listen))
    {
        LOG_ERROR("mynet: cannot resolve endpoint '{}' (expected host:port)", argc > 1 ? argv[1] : "0.0.0.0:4433");
        return EXIT_FAILURE;
    }
    LOG_INFO("listening on {} (http/3 over quic, reactor)", listen.text);

    using namespace mynet;
    transport::TransportConfig tlsConfig{};
    tlsConfig.certFile = "certs/ser.crt";
    tlsConfig.keyFile = "certs/ser.key";
    auto tlsContext = transport::createSharedServerSslContext(tlsConfig, TlsProtocolType::DatagramQuic);
    if (!tlsContext)
    {
        LOG_ERROR("mynet: cannot initialize QUIC TLS context: {}", toString(tlsContext.error()));
        return EXIT_FAILURE;
    }
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> tls(*tlsContext, SSL_CTX_free);

    http3::HandlerNativeHttp3 handler(tls.get());
    Reactor<AcceptorBase<http3::HandlerNativeHttp3>> reactor;
    g_reactor = &reactor;
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    if (auto res = reactor.runUdp(listen.ip, listen.port(), handler); !res)
    {
        LOG_ERROR("mynet: {}", toString(res.error()));
        return toExitCode(res.error());
    }
    return 0;
}
