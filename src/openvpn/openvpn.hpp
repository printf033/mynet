#pragma once

/**
 * @file openvpn/openvpn.hpp
 * @brief OpenVPN TCP/UDP 控制与数据帧状态机 (P_CONTROL_HARD_RESET_V2 / P_DATA_V2)
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>

namespace mynet::handler
{

    namespace openvpn
    {
        inline constexpr uint8_t kOpControlHardResetClientV2 = 0x07;
        inline constexpr uint8_t kOpControlHardResetServerV2 = 0x08;
        inline constexpr uint8_t kOpDataV2 = 0x09;
    } // namespace openvpn

    class HandlerInboundOpenVpn : public HandlerInbound
    {
    public:
        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (requestBytes() < 3)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            const uint8_t op = (data[2] >> 3) & 0x1f;
            if (op == 0)
            {
                setStage(InboundStage::ERROR);
                return;
            }
            targetAddress_ = Address::fromIPv4(htonl(INADDR_LOOPBACK), 0);
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(op, *targetAddress_);
        }
    };

    class HandlerOutboundOpenVpn : public HandlerOutbound
    {
    private:
        Address target_{};

    public:
        explicit HandlerOutboundOpenVpn(const Address &target) : target_(target) {}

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
