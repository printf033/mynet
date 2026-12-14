#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundWireGuard : public HandlerInbound
    {
    private:
        std::string privateKey_{};

    public:
        explicit HandlerInboundWireGuard(std::string privateKey = "") : privateKey_(std::move(privateKey)) {}

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 4)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] < wireguard::kMsgInitiation || data[0] > wireguard::kMsgTransportData)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(data[0], *targetAddress_);
        }
    };
} // namespace mynet::handler
