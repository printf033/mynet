#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundNaive : public HandlerInbound
    {
    private:
        std::string username_{};
        std::string password_{};

    public:
        HandlerInboundNaive(std::string username = "", std::string password = "")
            : username_(std::move(username)), password_(std::move(password))
        {
        }

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING || inboundStage() == InboundStage::ERROR)
                return;

            std::string_view view(requestBegin(), requestBytes());
            const size_t hdrEnd = view.find("\r\n\r\n");
            if (hdrEnd == std::string_view::npos)
                return;

            if (!view.starts_with("CONNECT "))
            {
                setStage(InboundStage::ERROR);
                return;
            }
            const size_t sp2 = view.find(' ', 8);
            if (sp2 == std::string_view::npos || sp2 > hdrEnd)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            std::string_view hp = view.substr(8, sp2 - 8);
            const size_t colon = hp.rfind(':');
            if (colon == std::string_view::npos)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            uint16_t port = 443;
            std::from_chars(hp.data() + colon + 1, hp.data() + hp.size(), port);
            targetAddress_ = Address::fromHostPort(hp.substr(0, colon), port);
            requestConsume(hdrEnd + 4);
            static constexpr std::string_view kResp =
                "HTTP/1.1 200 Connection Established\r\n"
                "padding: 0000000000000000\r\n\r\n";
            [[maybe_unused]] auto _ = pushResponse(kResp);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(0x01, *targetAddress_);
        }
    };
} // namespace mynet::handler
