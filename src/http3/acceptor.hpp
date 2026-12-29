#pragma once

#include "../acceptor.hpp"
#include "inbound.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{
/**
     * @brief HTTP/3 接收器 (AcceptorHttp3)
     */
    class AcceptorHttp3 : public Acceptor
    {
    private:
        std::string password_{};
        std::function<bool(const http::Request &, std::shared_ptr<Stream>)> connectHandler_{};
        // 与 AcceptorHttp2 对齐：暴露同名类型别名，服务端模式复用 http::IncomingRequest 签名。
        using RequestHandler = std::function<void(http::IncomingRequest)>;
        RequestHandler requestHandler_{};

    public:
        // 传输类型探测点：与 Reactor 的 ProtocolTransportDetector 萃取机制一致，
        // 声明本成员后框架将 http3 识别为 UDP 协议。
        static constexpr TransportType transport = TransportType::UDP;
        AcceptorHttp3(std::string tag = "http3", std::string host = "0.0.0.0", uint16_t port = 443,
                      std::string password = "", bool enableSniffing = true,
                      RequestHandler requestHandler = {})
            : Acceptor(std::move(tag), "http3", std::move(host), port, enableSniffing),
              password_(std::move(password)), requestHandler_(std::move(requestHandler))
        {
            setTransport(TransportType::UDP);
        }

        [[nodiscard]] inline std::string_view password() const noexcept { return password_; }

        void setConnectHandler(
            std::function<bool(const http::Request &, std::shared_ptr<Stream>)> handler)
        {
            connectHandler_ = std::move(handler);
        }

        /// @brief 服务端模式回调：与 AcceptorHttp2 对齐，签名 void(http::IncomingRequest)。
        void setRequestHandler(RequestHandler handler)
        {
            requestHandler_ = std::move(handler);
        }

        // 与 http/http2 接收器保持一致：不自行 listen，直接复用基类 Acceptor
        // 的统一监听逻辑（基类 listen 为 virtual，可直接继承复用）。

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (initialBytes.empty())
                return false;
            // QUIC 报文首字节分析 (RFC 9000):
            // Header Form (bit 7) = 1 为 Long Header (Initial / Handshake / Retry / 0-RTT)
            const uint8_t first = initialBytes[0];
            return (first & 0x80) != 0;
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            if (sslContext() == nullptr)
            {
                LOG_ERROR("AcceptorHttp3 '{}': QUIC TLS context is not configured", tag_);
                return nullptr;
            }
            auto handler = std::make_unique<http3::HandlerInboundHttp3>(sslContext());
            handler->setConnectHandler(connectHandler_);
            handler->setRequestHandler(requestHandler_);
            return handler;
        }
    };

} // namespace mynet
