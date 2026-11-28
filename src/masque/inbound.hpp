#pragma once

#include "../acceptorManager.hpp"
#include "masque.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorMasque : public Acceptor
    {
    public:
        AcceptorMasque(std::string tag = "masque", std::string host = "0.0.0.0", uint16_t port = 443,
                       bool enableSniffing = true)
            : Acceptor(std::move(tag), "masque", std::move(host), port, enableSniffing)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundMasque>();
        }
    };

} // namespace mynet
