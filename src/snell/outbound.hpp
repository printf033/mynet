#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundSnell : public HandlerOutbound
    {
    private:
        uint8_t version_{5};
        Address target_{};
        bool sentHeader_{false};

    public:
        HandlerOutboundSnell(uint8_t version, const Address &target)
            : version_(version), target_(target)
        {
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
                std::string req;
                req.push_back(static_cast<char>(version_));
                req.push_back(static_cast<char>(snell::kCmdConnect));
                std::vector<uint8_t> addr;
                target_.encodeSocks5(addr);
                req.append(reinterpret_cast<const char *>(addr.data()), addr.size());
                [[maybe_unused]] auto _ = pushResponse(req);
                setStage(OutboundStage::STREAMING);
            }
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
