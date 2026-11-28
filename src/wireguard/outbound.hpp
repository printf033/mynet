#pragma once

#include "../dialerManager.hpp"
#include "wireguard.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerWireGuard : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{51820};
        std::string privateKey_{};
        std::string peerPublicKey_{};

    public:
        DialerWireGuard(std::string tag, std::string serverHost, uint16_t serverPort, std::string privateKey = "",
                        std::string peerPublicKey = "", DialerOptions options = {})
            : Dialer(std::move(tag), "wireguard", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              privateKey_(std::move(privateKey)),
              peerPublicKey_(std::move(peerPublicKey))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundWireGuard>(serverHost_, serverPort_, target, ctx,
                                                                          privateKey_, peerPublicKey_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
