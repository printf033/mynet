#pragma once

/**
 * @file masque/masque.hpp
 * @brief MASQUE (RFC 9298 CONNECT-UDP / RFC 9484 CONNECT-IP over HTTP/3) 协议状态机
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>
#include <string_view>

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
