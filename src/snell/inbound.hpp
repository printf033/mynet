#pragma once

#include "../acceptorManager.hpp"
#include "snell.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorSnell : public Acceptor
    {
    public:
        AcceptorSnell(std::string tag = "snell", std::string host = "0.0.0.0", uint16_t port = 6160,
                      bool enableSniffing = true)
            : Acceptor(std::move(tag), "snell", std::move(host), port, enableSniffing)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundSnell>();
        }
    };

} // namespace mynet
