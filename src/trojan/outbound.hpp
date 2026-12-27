#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief Trojan 出站协议处理器 (Trojan Outbound)
     *
     * 建立四元组连接后，在流首部自动填充并推送 Trojan 鉴权报文头：
     * [SHA-224 Hex Key (56B)][CRLF][CMD (0x01)][SOCKS5 Target Address][CRLF]
     */
    class HandlerOutboundTrojan : public Handler
    {
    private:
        std::string hexKey_{};
        bool headerSent_{false};

    public:
        HandlerOutboundTrojan() noexcept = default;
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }
        HandlerOutboundTrojan(std::string_view password, const Address &target)
            : Handler(target),
              hexKey_(digest::sha224Hex(password))
        {
        }

        void setPassword(std::string_view password) { hexKey_ = digest::sha224Hex(password); }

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
        }

    private:
        void sendHandshakeHeader()
        {
            if (hexKey_.empty())
            {
                onParseError("HandlerOutboundTrojan: Missing password");
                return;
            }

            std::string header;
            header.reserve(56 + 2 + 1 + 64 + 2);

            // 1. 56 字节 SHA-224 十六进制密钥 + CRLF
            header.append(hexKey_);
            header.append("\r\n");

            // 2. CMD (0x01 TCP CONNECT)
            header.push_back(0x01);

            // 3. SOCKS5 目标网络地址
            std::vector<uint8_t> encodedAddr;
            target().encodeSocks5(encodedAddr);
            header.append(reinterpret_cast<const char *>(encodedAddr.data()), encodedAddr.size());

            // 4. 结尾 CRLF
            header.append("\r\n");

            [[maybe_unused]] auto _ = pushResponse(std::move(header));
            headerSent_ = true;
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
