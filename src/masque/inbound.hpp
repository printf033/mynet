#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundMasque : public HandlerInbound
    {
    public:
        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            std::string_view view(requestBegin(), requestBytes());
            const size_t hdrEnd = view.find("\r\n\r\n");
            if (hdrEnd == std::string_view::npos)
                return;
            if (view.find("CONNECT-UDP") == std::string_view::npos &&
                view.find("CONNECT ") == std::string_view::npos &&
                view.find("masque") == std::string_view::npos)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 443);
            requestConsume(hdrEnd + 4);
            static constexpr std::string_view kOk = "HTTP/1.1 200 OK\r\nCapsule-Protocol: ?1\r\n\r\n";
            [[maybe_unused]] auto _ = pushResponse(kOk);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(0x01, *targetAddress_);
        }
    };
} // namespace mynet::handler
