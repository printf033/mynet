#pragma once

#include "../acceptor.hpp"
#include "native.hpp"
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
        std::function<bool(const http::Request &, std::shared_ptr<IStreamChannel>)> connectHandler_{};

    public:
        AcceptorHttp3(std::string tag = "http3", std::string host = "0.0.0.0", uint16_t port = 443,
                      std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "http3", std::move(host), port, enableSniffing),
              password_(std::move(password))
        {
        }

        [[nodiscard]] inline std::string_view password() const noexcept { return password_; }

        void setConnectHandler(
            std::function<bool(const http::Request &, std::shared_ptr<IStreamChannel>)> handler)
        {
            connectHandler_ = std::move(handler);
        }

        Result<> listen(int backlog = 128, bool reuseAddr = true, bool reusePort = true) noexcept override
        {
            (void)backlog;
            if (running_ && socket_.valid())
            {
                return {};
            }
            close();

            auto res = socket_.listenUdp(host_.c_str(), port_, reuseAddr, reusePort);
            if (!res)
            {
                LOG_ERROR("AcceptorHttp3 '{}': listenUdp {}:{} failed", tag_, host_, port_);
                return std::unexpected(res.error());
            }

            if (port_ == 0)
            {
                port_ = ntohs(socket_.addr().sin_port);
            }

            running_ = true;
            return {};
        }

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
            auto handler = std::make_unique<http3::HandlerNativeHttp3>(sslContext());
            handler->setConnectHandler(connectHandler_);
            return handler;
        }
    };

} // namespace mynet
