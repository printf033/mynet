#pragma once

#include "../handler.hpp"
#include "socks4_protocol.hpp"
#include "socks5_protocol.hpp"
#include "socks_protocol.hpp"

namespace mynet::handler
{

/**
     * @brief SOCKS5 出站协议客户端处理器 (SOCKS5 Outbound)
     *
     * 自动处理与上游 SOCKS5 代理服务器的握手与 CONNECT 建连指令。
     */
    class HandlerOutboundSocks5 : public Handler
    {
    private:
        enum class Step : uint8_t
        {
            SEND_GREETING,
            RECV_GREETING,
            RECV_CONNECT,
            DONE
        };
        Step step_{Step::SEND_GREETING};

    public:
        HandlerOutboundSocks5() noexcept = default;
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }
        explicit HandlerOutboundSocks5(const Address &target) noexcept
            : Handler(target)
        {
        }

        [[nodiscard]] bool canSplice() const noexcept override
        {
            return outboundStage() == OutboundStage::STREAMING;
        }

        [[nodiscard]] bool requiresHandshakeBeforePayload() const noexcept override
        {
            return outboundStage() != OutboundStage::STREAMING;
        }

        void reset() noexcept override
        {
            Handler::reset();
            step_ = Step::SEND_GREETING;
        }

        void handle() override
        {
            switch (step_)
            {
            case Step::SEND_GREETING:
            {
                // 发送 [VER 0x05, NMETHODS 0x01, METHOD 0x00 (NO AUTH)]
                static constexpr char kGreeting[] = {0x05, 0x01, 0x00};
                [[maybe_unused]] auto _ = pushResponse(std::string_view(kGreeting, 3));
                step_ = Step::RECV_GREETING;
                setStage(OutboundStage::CONNECTING);
                break;
            }
            case Step::RECV_GREETING:
            {
                if (requestBytes() < 2)
                {
                    return;
                }
                const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
                if (data[0] != 0x05 || data[1] != 0x00)
                {
                    onParseError("HandlerOutboundSocks5: Server rejected authentication");
                    return;
                }
                requestConsume(2);

                // 发送 CONNECT 请求
                std::vector<uint8_t> req = {0x05, 0x01, 0x00};
                target().encodeSocks5(req);
                [[maybe_unused]] auto _ =
                    pushResponse(std::string_view(reinterpret_cast<const char *>(req.data()), req.size()));

                step_ = Step::RECV_CONNECT;
                break;
            }
            case Step::RECV_CONNECT:
            {
                // SOCKS5 响应头部至少 4 字节: VER, REP, RSV, ATYP
                if (requestBytes() < 4)
                {
                    return;
                }
                const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
                if (data[1] != 0x00) // REP != 0x00
                {
                    onParseError("HandlerOutboundSocks5: CONNECT failed");
                    return;
                }

                size_t consumed = 0;
                auto boundAddr =
                    Address::decodeSocks5(std::span<const uint8_t>(data + 3, requestBytes() - 3), consumed);
                if (!boundAddr.has_value())
                {
                    return; // 数据尚不足
                }
                requestConsume(3 + consumed);
                step_ = Step::DONE;
                setStage(OutboundStage::STREAMING);
                break;
            }
            case Step::DONE:
                break;
            }
        }
    };
} // namespace mynet::handler
