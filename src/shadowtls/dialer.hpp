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

    class DialerShadowTls : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string password_{};
        std::string sni_{};

    public:
        DialerShadowTls(std::string tag, std::string serverHost, uint16_t serverPort, std::string password = "",
                        std::string sni = "", DialerOptions options = {})
            : Dialer(std::move(tag), "shadowtls", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              password_(std::move(password)),
              sni_(std::move(sni))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundShadowTls>(serverHost_, serverPort_, target, ctx,
                                                                          password_, sni_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
