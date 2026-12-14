#pragma once

#include "../dialer.hpp"
#include "../socks/outbound.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerTor : public Dialer
    {
    private:
        std::string serverHost_{"127.0.0.1"};
        uint16_t serverPort_{9050};
        std::string username_{};
        std::string password_{};

    public:
        DialerTor(std::string tag, std::string serverHost = "127.0.0.1", uint16_t serverPort = 9050,
                  std::string username = "", std::string password = "", DialerOptions options = {})
            : Dialer(std::move(tag), "tor", std::move(options)),
              serverHost_(serverHost.empty() ? std::string("127.0.0.1") : std::move(serverHost)),
              serverPort_(serverPort == 0 ? 9050 : serverPort),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            (void)username_;
            (void)password_;
            return dialForwarderHelper<handler::HandlerOutboundSocks5>(serverHost_, serverPort_, target, ctx);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
