#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundMasque : public HandlerOutbound
    {
    private:
        Address target_{};
        bool sent_{false};

    public:
        explicit HandlerOutboundMasque(const Address &target) : target_(target) {}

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
                std::string req = "CONNECT " + target_.toString() +
                                  " HTTP/1.1\r\nHost: " + target_.toString() +
                                  "\r\nCapsule-Protocol: ?1\r\n\r\n";
                [[maybe_unused]] auto _ = pushResponse(req);
            }
        }

        void handle() override
        {
            if (outboundStage() == OutboundStage::STREAMING)
                return;
            std::string_view view(requestBegin(), requestBytes());
            const size_t hdrEnd = view.find("\r\n\r\n");
            if (hdrEnd == std::string_view::npos)
                return;
            if (view.find("200") == std::string_view::npos)
            {
                setStage(OutboundStage::ERROR);
                return;
            }
            requestConsume(hdrEnd + 4);
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
