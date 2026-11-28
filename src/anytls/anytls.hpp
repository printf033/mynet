#pragma once

/**
 * @file anytls/anytls.hpp
 * @brief AnyTLS 协议状态机与帧编解码器 (基于 TLS 的抗特征填充复用协议)
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../digest.hpp"
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace mynet::handler
{

    namespace anytls
    {
        inline constexpr uint8_t kCmdWaste = 0x00;
        inline constexpr uint8_t kCmdSyn = 0x01;
        inline constexpr uint8_t kCmdPsh = 0x02;
        inline constexpr uint8_t kCmdFin = 0x03;
        inline constexpr uint8_t kCmdSettings = 0x04;
        inline constexpr uint8_t kCmdAlert = 0x05;
        inline constexpr uint8_t kCmdUpdatePaddingScheme = 0x06;
    } // namespace anytls

    class HandlerInboundAnyTls : public HandlerInbound
    {
    private:
        std::array<uint8_t, 32> passwordHash_{};
        bool authenticated_{false};

    public:
        explicit HandlerInboundAnyTls(std::string_view password = "")
        {
            if (auto h = digest::sha256(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t *>(password.data()), password.size()));
                h.has_value())
            {
                passwordHash_ = *h;
            }
        }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            authenticated_ = false;
        }

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING)
                return;
            if (inboundStage() == InboundStage::ERROR)
                return;

            const size_t avail = requestBytes();
            if (!authenticated_)
            {
                if (avail < 34)
                    return;
                const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
                if (std::memcmp(data, passwordHash_.data(), 32) != 0)
                {
                    setStage(InboundStage::ERROR);
                    return;
                }
                const uint16_t padLen = (static_cast<uint16_t>(data[32]) << 8) | data[33];
                if (avail < 34 + static_cast<size_t>(padLen))
                    return;
                requestConsume(34 + static_cast<size_t>(padLen));
                authenticated_ = true;
            }

            if (requestBytes() < 7)
                return;
            const auto *f = reinterpret_cast<const uint8_t *>(requestBegin());
            const uint8_t cmd = f[0];
            size_t addrConsumed = 0;
            if (cmd == anytls::kCmdSyn && requestBytes() > 7)
            {
                auto target = Address::decodeSocks5(
                    std::span<const uint8_t>(f + 7, requestBytes() - 7), addrConsumed);
                if (target.has_value())
                {
                    targetAddress_ = std::move(target);
                    requestConsume(7 + addrConsumed);
                    setStage(InboundStage::STREAMING);
                    onMessageComplete();
                    if (requestCallback_)
                        requestCallback_(cmd, *targetAddress_);
                    return;
                }
            }
        }
    };

    class HandlerOutboundAnyTls : public HandlerOutbound
    {
    private:
        std::array<uint8_t, 32> passwordHash_{};
        Address target_{};
        bool sentHeader_{false};

    public:
        HandlerOutboundAnyTls(std::string_view password, const Address &target) : target_(target)
        {
            if (auto h = digest::sha256(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t *>(password.data()), password.size()));
                h.has_value())
            {
                passwordHash_ = *h;
            }
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            sentHeader_ = false;
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            if (!sentHeader_)
            {
                sentHeader_ = true;
                std::string pkt;
                pkt.append(reinterpret_cast<const char *>(passwordHash_.data()), 32);
                pkt.push_back(0x00);
                pkt.push_back(0x00); // padding len = 0
                std::vector<uint8_t> addr;
                target_.encodeSocks5(addr);
                const uint32_t sid = 1;
                const uint16_t dlen = static_cast<uint16_t>(addr.size());
                pkt.push_back(static_cast<char>(anytls::kCmdSyn));
                pkt.push_back(static_cast<char>((sid >> 24) & 0xff));
                pkt.push_back(static_cast<char>((sid >> 16) & 0xff));
                pkt.push_back(static_cast<char>((sid >> 8) & 0xff));
                pkt.push_back(static_cast<char>(sid & 0xff));
                pkt.push_back(static_cast<char>((dlen >> 8) & 0xff));
                pkt.push_back(static_cast<char>(dlen & 0xff));
                pkt.append(reinterpret_cast<const char *>(addr.data()), addr.size());
                [[maybe_unused]] auto _ = pushResponse(pkt);
                setStage(OutboundStage::STREAMING);
            }
        }

        void handle() override
        {
            setStage(OutboundStage::STREAMING);
        }
    };

} // namespace mynet::handler
