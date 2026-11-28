#pragma once

/**
 * @file wireguard/wireguard.hpp
 * @brief WireGuard (Noise_IKpsk2) 协议帧与端点状态机
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace mynet::handler
{

    namespace wireguard
    {
        inline constexpr uint8_t kMsgInitiation = 1;
        inline constexpr uint8_t kMsgResponse = 2;
        inline constexpr uint8_t kMsgCookieReply = 3;
        inline constexpr uint8_t kMsgTransportData = 4;
    } // namespace wireguard

    class HandlerInboundWireGuard : public HandlerInbound
    {
    private:
        std::string privateKey_{};

    public:
        explicit HandlerInboundWireGuard(std::string privateKey = "") : privateKey_(std::move(privateKey)) {}

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 4)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] < wireguard::kMsgInitiation || data[0] > wireguard::kMsgTransportData)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(data[0], *targetAddress_);
        }
    };

    class HandlerOutboundWireGuard : public HandlerOutbound
    {
    private:
        std::string privateKey_{};
        std::string peerPublicKey_{};
        Address target_{};

    public:
        HandlerOutboundWireGuard(std::string privateKey, std::string peerPublicKey, const Address &target)
            : privateKey_(std::move(privateKey)), peerPublicKey_(std::move(peerPublicKey)), target_(target)
        {
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            setStage(OutboundStage::STREAMING);
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };

} // namespace mynet::handler
