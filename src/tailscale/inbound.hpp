#pragma once

#include "../acceptorManager.hpp"
#include "tailscale.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorTailscale : public Acceptor
    {
    public:
        AcceptorTailscale(std::string tag = "tailscale", std::string host = "0.0.0.0", uint16_t port = 41641,
                          bool enableSniffing = false)
            : Acceptor(std::move(tag), "tailscale", std::move(host), port, enableSniffing)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundTailscale>();
        }
    };

} // namespace mynet
