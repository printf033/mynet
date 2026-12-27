#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief Hysteria 2 协议出站客户端处理器 (Hysteria 2 Outbound)
     *
     * 自动向上游发送 [AuthLen 1B][AuthStr][CMD 0x01][Target Address]，并等待 1 字节状态码 0x00。
     */
    class HandlerOutboundHysteria2 : public Handler
    {
    private:
        std::string password_{};
        bool headerSent_{false};

    public:
        HandlerOutboundHysteria2() noexcept = default;
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }
        HandlerOutboundHysteria2(std::string_view password, const Address &target)
            : Handler(target),
              password_(password)
        {
        }

        void setPassword(std::string_view password) { password_ = std::string(password); }

        void reset() noexcept override
        {
            Handler::reset();
            headerSent_ = false;
        }

        void handle() override
        {
            if (!headerSent_)
            {
                sendHandshakeHeader();
            }

            if (outboundStage() == OutboundStage::CONNECTING)
            {
                if (requestBytes() >= 1)
                {
                    const auto *resp = reinterpret_cast<const uint8_t *>(requestBegin());
                    if (resp[0] != hysteria2::kStatusOk)
                    {
                        onParseError("HandlerOutboundHysteria2: Server rejected handshake");
                        return;
                    }
                    requestConsume(1);
                    setStage(OutboundStage::STREAMING);
                }
            }
        }

    private:
        void sendHandshakeHeader()
        {
            std::vector<uint8_t> header;
            header.reserve(1 + password_.size() + 1 + 64);

            header.push_back(static_cast<uint8_t>(password_.size() > 255 ? 255 : password_.size()));
            header.insert(header.end(), password_.begin(),
                          password_.begin() + (password_.size() > 255 ? 255 : password_.size()));

            header.push_back(hysteria2::kCmdTcp);

            target().encodeSocks5(header);

            [[maybe_unused]] auto _ =
                pushResponse(std::string_view(reinterpret_cast<const char *>(header.data()), header.size()));
            headerSent_ = true;
            setStage(OutboundStage::CONNECTING);
        }
    };
} // namespace mynet::handler
