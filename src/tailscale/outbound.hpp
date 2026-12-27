#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundTailscale : public Handler
    {
    private:
        Address target_{};

    public:
        explicit HandlerOutboundTailscale(const Address &target) : target_(target) {}

        void onConnect(int fd) noexcept override
        {
            Handler::onConnect(fd);
            setStage(OutboundStage::STREAMING);
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
