#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerInboundSsh : public HandlerInbound
    {
    private:
        std::string username_{};
        bool bannerDone_{false};

    public:
        explicit HandlerInboundSsh(std::string username = "") : username_(std::move(username)) {}

        void reset() noexcept override
        {
            HandlerInbound::reset();
            bannerDone_ = false;
        }

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            std::string_view view(requestBegin(), requestBytes());
            if (!bannerDone_)
            {
                const size_t nl = view.find('\n');
                if (nl == std::string_view::npos)
                    return;
                if (!view.starts_with("SSH-2.0-"))
                {
                    setStage(InboundStage::ERROR);
                    return;
                }
                requestConsume(nl + 1);
                bannerDone_ = true;
                static constexpr std::string_view kBanner = "SSH-2.0-mynet_1.0\r\n";
                [[maybe_unused]] auto _ = pushResponse(kBanner);
                return;
            }
            if (requestBytes() < 6)
                return;
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(0x01, *targetAddress_);
        }
    };
} // namespace mynet::handler
