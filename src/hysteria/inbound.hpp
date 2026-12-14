#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundHysteria : public HandlerInbound
    {
    private:
        std::string authStr_{};

    public:
        explicit HandlerInboundHysteria(std::string authStr = "") : authStr_(std::move(authStr)) {}

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING || inboundStage() == InboundStage::ERROR)
                return;

            const size_t avail = requestBytes();
            if (avail < 4)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (avail < 3)
                return;
            const uint16_t hostLen = (static_cast<uint16_t>(data[1]) << 8) | data[2];
            if (avail < 3 + static_cast<size_t>(hostLen) + 2)
                return;

            std::string host(reinterpret_cast<const char *>(data + 3), hostLen);
            const uint16_t port = (static_cast<uint16_t>(data[3 + hostLen]) << 8) | data[3 + hostLen + 1];
            targetAddress_ = Address::fromHostPort(host, port);
            requestConsume(3 + static_cast<size_t>(hostLen) + 2);
            static constexpr uint8_t kOkResp[2]{0x01, 0x00};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reinterpret_cast<const char *>(kOkResp), 2));
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(data[0], *targetAddress_);
        }
    };
} // namespace mynet::handler
