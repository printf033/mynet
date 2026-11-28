#pragma once

/**
 * @file tailscale/tailscale.hpp
 * @brief Tailscale (TS2021 Noise / DERP) 端点与协议适配器
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>

namespace mynet::handler
{

    class HandlerInboundTailscale : public HandlerInbound
    {
    public:
        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 5)
                return;
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(0x01, *targetAddress_);
        }
    };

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
