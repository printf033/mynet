#pragma once

#include "../acceptorManager.hpp"
#include "hysteria.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorHysteria : public Acceptor
    {
    private:
        std::string authStr_{};

    public:
        AcceptorHysteria(std::string tag = "hysteria", std::string host = "0.0.0.0", uint16_t port = 443,
                         std::string authStr = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "hysteria", std::move(host), port, enableSniffing),
              authStr_(std::move(authStr))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundHysteria>(authStr_);
        }
    };

} // namespace mynet
