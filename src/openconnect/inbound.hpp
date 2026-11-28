#pragma once

#include "../acceptorManager.hpp"
#include "openconnect.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorOpenConnect : public Acceptor
    {
    public:
        AcceptorOpenConnect(std::string tag = "openconnect", std::string host = "0.0.0.0", uint16_t port = 443,
                            bool enableSniffing = false)
            : Acceptor(std::move(tag), "openconnect", std::move(host), port, enableSniffing)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundOpenConnect>();
        }
    };

} // namespace mynet
