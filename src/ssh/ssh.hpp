#pragma once

/**
 * @file ssh/ssh.hpp
 * @brief SSH-2.0 (RFC 4253 / RFC 4254) 隧道代理协议状态机
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>
#include <string_view>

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

    class HandlerOutboundSsh : public HandlerOutbound
    {
    private:
        std::string username_{};
        std::string password_{};
        Address target_{};
        bool sentBanner_{false};
        bool peerBannerDone_{false};

    public:
        HandlerOutboundSsh(std::string username, std::string password, const Address &target)
            : username_(std::move(username)), password_(std::move(password)), target_(target)
        {
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            sentBanner_ = false;
            peerBannerDone_ = false;
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            if (!sentBanner_)
            {
                sentBanner_ = true;
                static constexpr std::string_view kBanner = "SSH-2.0-mynet_1.0\r\n";
                [[maybe_unused]] auto _ = pushResponse(kBanner);
            }
        }

        void handle() override
        {
            if (outboundStage() == OutboundStage::STREAMING)
                return;
            if (!peerBannerDone_)
            {
                std::string_view view(requestBegin(), requestBytes());
                const size_t nl = view.find('\n');
                if (nl == std::string_view::npos)
                    return;
                if (!view.starts_with("SSH-2.0-"))
                {
                    setStage(OutboundStage::ERROR);
                    return;
                }
                requestConsume(nl + 1);
                peerBannerDone_ = true;
                setStage(OutboundStage::STREAMING);
            }
        }
    };

} // namespace mynet::handler
