#pragma once

#include "../dialerManager.hpp"
#include "anytls.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerAnyTls : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string password_{};

    public:
        DialerAnyTls(std::string tag, std::string serverHost, uint16_t serverPort, std::string password = "",
                     DialerOptions options = {})
            : Dialer(std::move(tag), "anytls", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundAnyTls>(serverHost_, serverPort_, target, ctx,
                                                                       password_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
