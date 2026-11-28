#pragma once

#include "../acceptorManager.hpp"
#include "anytls.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorAnyTls : public Acceptor
    {
    private:
        std::string password_{};

    public:
        AcceptorAnyTls(std::string tag = "anytls", std::string host = "0.0.0.0", uint16_t port = 443,
                       std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "anytls", std::move(host), port, enableSniffing),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundAnyTls>(password_);
        }
    };

} // namespace mynet
