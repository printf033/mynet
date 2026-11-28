#pragma once

#include "../dialerManager.hpp"
#include "tailscale.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerTailscale : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{41641};

    public:
        DialerTailscale(std::string tag, std::string serverHost, uint16_t serverPort = 41641,
                        DialerOptions options = {})
            : Dialer(std::move(tag), "tailscale", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort == 0 ? 41641 : serverPort)
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundTailscale>(serverHost_, serverPort_, target, ctx);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
