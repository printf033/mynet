#pragma once

#include "../connection.hpp"
#include "../dialer.hpp"
#include "outbound.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace mynet
{
/**
     * @brief HTTP/2 代理协议拨号器 (DialerHttp2)
     */
    class DialerHttp2 : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{8443};
        std::string username_{};
        std::string password_{};

    public:
        DialerHttp2(std::string tag, std::string host, uint16_t port, std::string username = "",
                    std::string password = "", DialerOptions options = {})
            : Dialer(std::move(tag), "http2", std::move(options)),
              serverHost_(std::move(host)),
              serverPort_(port),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }
        [[nodiscard]] std::string_view username() const noexcept { return username_; }
        [[nodiscard]] std::string_view password() const noexcept { return password_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundHttp2Proxy>(
                serverHost_, serverPort_, target, ctx, username_, password_);
        }

        Result<int> dialDatagram(const Address &) override
        {
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
