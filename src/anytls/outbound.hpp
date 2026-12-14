#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundAnyTls : public HandlerOutbound
    {
    private:
        std::array<uint8_t, 32> passwordHash_{};
        Address target_{};
        bool sentHeader_{false};

    public:
        HandlerOutboundAnyTls(std::string_view password, const Address &target) : target_(target)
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
            HandlerOutbound::reset();
            sentHeader_ = false;
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            if (!sentHeader_)
            {
                sentHeader_ = true;
                std::string pkt;
                pkt.append(reinterpret_cast<const char *>(passwordHash_.data()), 32);
                pkt.push_back(0x00);
                pkt.push_back(0x00); // padding len = 0
                std::vector<uint8_t> addr;
                target_.encodeSocks5(addr);
                const uint32_t sid = 1;
                const uint16_t dlen = static_cast<uint16_t>(addr.size());
                pkt.push_back(static_cast<char>(anytls::kCmdSyn));
                pkt.push_back(static_cast<char>((sid >> 24) & 0xff));
                pkt.push_back(static_cast<char>((sid >> 16) & 0xff));
                pkt.push_back(static_cast<char>((sid >> 8) & 0xff));
                pkt.push_back(static_cast<char>(sid & 0xff));
                pkt.push_back(static_cast<char>((dlen >> 8) & 0xff));
                pkt.push_back(static_cast<char>(dlen & 0xff));
                pkt.append(reinterpret_cast<const char *>(addr.data()), addr.size());
                [[maybe_unused]] auto _ = pushResponse(pkt);
                setStage(OutboundStage::STREAMING);
            }
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
