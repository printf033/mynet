#pragma once

#include "../dialerManager.hpp"
#include "hysteria.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerHysteria : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string authStr_{};

    public:
        DialerHysteria(std::string tag, std::string serverHost, uint16_t serverPort, std::string authStr = "",
                       DialerOptions options = {})
            : Dialer(std::move(tag), "hysteria", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              authStr_(std::move(authStr))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundHysteria>(serverHost_, serverPort_, target, ctx,
                                                                         authStr_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
