#pragma once

/**
 * @file naive/naive.hpp
 * @brief NaiveProxy (HTTP/2 CONNECT + Padding) 协议状态机处理器
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../encoding.hpp"
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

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
