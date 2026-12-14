#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundShadowTls : public HandlerOutbound
    {
    private:
        std::string password_{};
        std::string sni_{};
        Address target_{};
        bool sent_{false};

    public:
        HandlerOutboundShadowTls(std::string password, std::string sni, const Address &target)
            : password_(std::move(password)), sni_(std::move(sni)), target_(target)
        {
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            sent_ = false;
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            if (!sent_)
            {
                sent_ = true;
                setStage(OutboundStage::STREAMING);
            }
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
