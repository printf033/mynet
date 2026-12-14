#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

class HandlerOutboundNaive : public HandlerOutbound
    {
    private:
        std::string username_{};
        std::string password_{};
        Address target_{};
        bool sent_{false};

    public:
        HandlerOutboundNaive(std::string username, std::string password, const Address &target)
            : username_(std::move(username)), password_(std::move(password)), target_(target)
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
                std::string dest = target_.toString();
                std::string req = "CONNECT " + dest + " HTTP/1.1\r\nHost: " + dest + "\r\n";
                if (!username_.empty() || !password_.empty())
                {
                    std::string cred = username_ + ":" + password_;
                    req += "Proxy-Authorization: Basic " +
                           encoding::base64Encode(std::span<const uint8_t>(
                               reinterpret_cast<const uint8_t *>(cred.data()), cred.size())) +
                           "\r\n";
                }
                req += "padding: 0000000000000000\r\n\r\n";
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
