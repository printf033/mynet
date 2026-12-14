#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundOpenVpn : public HandlerInbound
    {
    public:
        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 3)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            const uint8_t op = (data[2] >> 3) & 0x1f;
            if (op == 0)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(op, *targetAddress_);
        }
    };
} // namespace mynet::handler
