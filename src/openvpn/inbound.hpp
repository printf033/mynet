#pragma once

#include "../acceptorManager.hpp"
#include "openvpn.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorOpenVpn : public Acceptor
    {
    public:
        AcceptorOpenVpn(std::string tag = "openvpn", std::string host = "0.0.0.0", uint16_t port = 1194,
                        bool enableSniffing = false)
            : Acceptor(std::move(tag), "openvpn", std::move(host), port, enableSniffing)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundOpenVpn>();
        }
    };

} // namespace mynet
