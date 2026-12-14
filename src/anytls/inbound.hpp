#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundAnyTls : public HandlerInbound
    {
    private:
        std::array<uint8_t, 32> passwordHash_{};
        bool authenticated_{false};

    public:
        explicit HandlerInboundAnyTls(std::string_view password = "")
        {
            if (auto h = digest::sha256(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t *>(password.data()), password.size()));
                h.has_value())
            {
                passwordHash_ = *h;
            }
        }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            authenticated_ = false;
        }

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (inboundStage() == InboundStage::ERROR)
                return;

            const size_t avail = requestBytes();
            if (!authenticated_)
            {
                if (avail < 34)
                    return;
                const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
                if (std::memcmp(data, passwordHash_.data(), 32) != 0)
                {
                    setStage(InboundStage::ERROR);
                    return;
                }
                const uint16_t padLen = (static_cast<uint16_t>(data[32]) << 8) | data[33];
                if (avail < 34 + static_cast<size_t>(padLen))
                    return;
                requestConsume(34 + static_cast<size_t>(padLen));
                authenticated_ = true;
            }

            if (requestBytes() < 7)
                return;
            const auto *f = reinterpret_cast<const uint8_t *>(requestBegin());
            const uint8_t cmd = f[0];
            size_t addrConsumed = 0;
            if (cmd == anytls::kCmdSyn && requestBytes() > 7)
            {
                auto target = Address::decodeSocks5(
                    std::span<const uint8_t>(f + 7, requestBytes() - 7), addrConsumed);
                if (target.has_value())
                {
                    targetAddress_ = std::move(target);
                    requestConsume(7 + addrConsumed);
                    setStage(InboundStage::STREAMING);
                    onMessageComplete();
                    if (requestCallback_)
                        requestCallback_(cmd, *targetAddress_);
                    return;
                }
            }
        }
    };
} // namespace mynet::handler
