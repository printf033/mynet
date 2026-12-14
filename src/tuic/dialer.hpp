#pragma once

#include "../dialer.hpp"
#include "outbound.hpp"
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::handler
{



} // namespace mynet::handler

namespace mynet
{

    class DialerTuic : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::array<uint8_t, 16> uuid_{};
        std::string password_{};

    public:
        DialerTuic(std::string tag, std::string serverHost, uint16_t serverPort, std::string_view uuidStr,
                   std::string password = "", DialerOptions options = {})
            : Dialer(std::move(tag), "tuic", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              password_(std::move(password))
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                uuid_ = *u;
            }
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundTuic>(serverHost_, serverPort_, target, ctx, uuid_,
                                                                     password_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
