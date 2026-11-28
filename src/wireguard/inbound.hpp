#pragma once

#include "../acceptorManager.hpp"
#include "wireguard.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorWireGuard : public Acceptor
    {
    private:
        std::string privateKey_{};

    public:
        AcceptorWireGuard(std::string tag = "wireguard", std::string host = "0.0.0.0", uint16_t port = 51820,
                          std::string privateKey = "", bool enableSniffing = false)
            : Acceptor(std::move(tag), "wireguard", std::move(host), port, enableSniffing),
              privateKey_(std::move(privateKey))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundWireGuard>(privateKey_);
        }
    };

} // namespace mynet
