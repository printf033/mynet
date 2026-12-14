#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundTailscale : public HandlerOutbound
    {
    private:
        Address target_{};

    public:
        explicit HandlerOutboundTailscale(const Address &target) : target_(target) {}

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            setStage(OutboundStage::STREAMING);
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
