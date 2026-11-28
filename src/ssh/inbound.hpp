#pragma once

#include "../acceptorManager.hpp"
#include "ssh.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorSsh : public Acceptor
    {
    private:
        std::string username_{};

    public:
        AcceptorSsh(std::string tag = "ssh", std::string host = "0.0.0.0", uint16_t port = 22,
                    std::string username = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "ssh", std::move(host), port, enableSniffing),
              username_(std::move(username))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundSsh>(username_);
        }
    };

} // namespace mynet
