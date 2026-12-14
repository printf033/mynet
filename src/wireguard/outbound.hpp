#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundWireGuard : public HandlerOutbound
    {
    private:
        std::string privateKey_{};
        std::string peerPublicKey_{};
        Address target_{};

    public:
        HandlerOutboundWireGuard(std::string privateKey, std::string peerPublicKey, const Address &target)
            : privateKey_(std::move(privateKey)), peerPublicKey_(std::move(peerPublicKey)), target_(target)
        {
        }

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
