#pragma once

#include "../dialer.hpp"
#include "outbound.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::handler
{



} // namespace mynet::handler

namespace mynet
{

    class DialerSnell : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{6160};
        uint8_t version_{5};

    public:
        DialerSnell(std::string tag, std::string serverHost, uint16_t serverPort, uint8_t version = 5,
                    DialerOptions options = {})
            : Dialer(std::move(tag), "snell", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              version_(version)
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundSnell>(serverHost_, serverPort_, target, ctx, version_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
