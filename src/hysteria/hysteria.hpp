#pragma once

/**
 * @file hysteria/hysteria.hpp
 * @brief Hysteria v1 协议状态机与帧编解码器 (TCP/QUIC 流式适配)
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../uvarint.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace mynet::handler
{

    class HandlerInboundHysteria : public HandlerInbound
    {
    private:
        std::string authStr_{};

    public:
        explicit HandlerInboundHysteria(std::string authStr = "") : authStr_(std::move(authStr)) {}

        void handle() override
        {
            if (inboundStage() == InboundStage::STREAMING || inboundStage() == InboundStage::ERROR)
                return;

            const size_t avail = requestBytes();
            if (avail < 4)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (avail < 3)
                return;
            const uint16_t hostLen = (static_cast<uint16_t>(data[1]) << 8) | data[2];
            if (avail < 3 + static_cast<size_t>(hostLen) + 2)
                return;

            std::string host(reinterpret_cast<const char *>(data + 3), hostLen);
            const uint16_t port = (static_cast<uint16_t>(data[3 + hostLen]) << 8) | data[3 + hostLen + 1];
            targetAddress_ = Address::fromHostPort(host, port);
            requestConsume(3 + static_cast<size_t>(hostLen) + 2);
            static constexpr uint8_t kOkResp[2]{0x01, 0x00};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reinterpret_cast<const char *>(kOkResp), 2));
            setStage(InboundStage::STREAMING);
            onMessageComplete();
            if (requestCallback_)
                requestCallback_(data[0], *targetAddress_);
        }
    };

    class HandlerOutboundHysteria : public HandlerOutbound
    {
    private:
        std::string authStr_{};
        Address target_{};
        bool sent_{false};

    public:
        HandlerOutboundHysteria(std::string authStr, const Address &target)
            : authStr_(std::move(authStr)), target_(target)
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
                std::string host = target_.toString();
                if (const size_t colon = host.rfind(':'); colon != std::string::npos)
                    host.resize(colon);
                const uint16_t port = target_.port;
                const uint16_t hlen = static_cast<uint16_t>(host.size());
                std::string req;
                req.push_back(0x00); // TCP
                req.push_back(static_cast<char>((hlen >> 8) & 0xff));
                req.push_back(static_cast<char>(hlen & 0xff));
                req.append(host);
                req.push_back(static_cast<char>((port >> 8) & 0xff));
                req.push_back(static_cast<char>(port & 0xff));
                [[maybe_unused]] auto _ = pushResponse(req);
            }
        }

        void handle() override
        {
            if (outboundStage() == OutboundStage::STREAMING)
                return;
            if (requestBytes() < 2)
                return;
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != 0x01)
            {
                setStage(OutboundStage::ERROR);
                return;
            }
            requestConsume(2);
            setStage(OutboundStage::STREAMING);
        }
    };

} // namespace mynet::handler
