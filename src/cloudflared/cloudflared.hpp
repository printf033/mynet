#pragma once

/**
 * @file cloudflared/cloudflared.hpp
 * @brief Cloudflare Tunnel (cloudflared) 入站隧道协议适配器
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>

namespace mynet::handler
{

    class HandlerInboundCloudflared : public HandlerInbound
    {
    private:
        std::string token_{};

    public:
        explicit HandlerInboundCloudflared(std::string token = "") : token_(std::move(token)) {}

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 4)
                return;
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(0x01, *targetAddress_);
        }
    };

} // namespace mynet::handler
