#pragma once

#include "../acceptorManager.hpp"
#include "naive.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorNaive : public Acceptor
    {
    private:
        std::string username_{};
        std::string password_{};

    public:
        AcceptorNaive(std::string tag = "naive", std::string host = "0.0.0.0", uint16_t port = 443,
                      std::string username = "", std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "naive", std::move(host), port, enableSniffing),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundNaive>(username_, password_);
        }
    };

} // namespace mynet
