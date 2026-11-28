#pragma once

#include "../acceptorManager.hpp"
#include "cloudflared.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorCloudflared : public Acceptor
    {
    private:
        std::string token_{};

    public:
        AcceptorCloudflared(std::string tag = "cloudflared", std::string host = "127.0.0.1", uint16_t port = 0,
                            std::string token = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "cloudflared", std::move(host), port, enableSniffing),
              token_(std::move(token))
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundCloudflared>(token_);
        }
    };

} // namespace mynet
