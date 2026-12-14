#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundHysteria : public HandlerOutbound
    {
    private:
        std::string authStr_{};
        Address target_{};
        bool sent_{false};

    public:
        HandlerOutboundHysteria(std::string authStr, const Address &target)
            : authStr_(std::move(authStr)), target_(target)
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
                std::string host = target_.toString();
                if (const size_t colon = host.rfind(':'); colon != std::string::npos)
                    host.resize(colon);
                const uint16_t port = target_.port;
                const uint16_t hlen = static_cast<uint16_t>(host.size());
                std::string req;
                req.push_back(0x00); // TCP
                req.push_back(static_cast<char>((hlen >> 8) & 0xff));
                req.push_back(static_cast<char>(hlen & 0xff));
                req.append(host);
                req.push_back(static_cast<char>((port >> 8) & 0xff));
                req.push_back(static_cast<char>(port & 0xff));
                [[maybe_unused]] auto _ = pushResponse(req);
            }
        }

        void handle() override
        {
            if (outboundStage() == OutboundStage::STREAMING)
                return;
            if (requestBytes() < 2)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != 0x01)
            {
                setStage(OutboundStage::ERROR);
                return;
            }
            requestConsume(2);
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
