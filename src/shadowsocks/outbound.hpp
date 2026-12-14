#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief Shadowsocks AEAD 客户端出站状态机处理器
     */
    class HandlerOutboundShadowsocks : public HandlerOutbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        ShadowsocksCodecCore codec_{};
        bool handshakeSent_{false};

    public:
        HandlerOutboundShadowsocks() noexcept { setMethod("aes-128-gcm", "password"); }
        HandlerOutboundShadowsocks(std::string_view method, std::string_view password, const Address &target)
            : HandlerOutbound(target)
        {
            setMethod(method, password);
        }

        void setMethod(std::string_view method, std::string_view password)
        {
            codec_.setMethod(method, password);
            codec_.reset();
            setCodecMode(codec_.cipherType != ShadowsocksCipher::NONE);
        }

        [[nodiscard]] bool isEstablished() const noexcept override { return handshakeSent_; }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            handshakeSent_ = false;
            codec_.reset();
            setCodecMode(codec_.cipherType != ShadowsocksCipher::NONE);
        }

        void onParseError([[maybe_unused]] const char *reason) noexcept override
        {
            setStage(OutboundStage::ERROR);
            codec_.rxStage = ShadowsocksStage::ERROR;
        }

        void handle() override
        {
            if (!handshakeSent_)
            {
                sendHandshake();
            }
        }

        [[nodiscard]] Result<> onWireDecode(RequestBuffer &wireIn, RequestBuffer &appOut) noexcept override
        {
            if (codec_.cipherType == ShadowsocksCipher::NONE)
            {
                if (wireIn.readableBytes() > 0)
                {
                    auto r = appOut.append(wireIn.readableBegin(), wireIn.readableBytes());
                    wireIn.retrieve(wireIn.readableBytes());
                    return r;
                }
                return {};
            }

            const bool ok = codec_.decodeChunks(
                wireIn,
                [&](const std::vector<uint8_t> &plainPayload) -> bool
                {
                    if (!plainPayload.empty())
                    {
                        const char *p = reinterpret_cast<const char *>(plainPayload.data());
                        [[maybe_unused]] auto _ = appOut.append(p, plainPayload.size());
                    }
                    return true;
                },
                [&](const char *err) { onParseError(err); });
            return ok ? Result<>{} : std::unexpected(ERR::CONNECT_FAILED);
        }

        [[nodiscard]] Result<> onEncodePayload(std::string_view plain, ResponseQueue &encodedOut) noexcept override
        {
            if (plain.empty())
            {
                return {};
            }
            if (!handshakeSent_)
            {
                sendHandshake();
            }
            if (codec_.cipherType == ShadowsocksCipher::NONE)
            {
                return encodedOut.emplace(plain);
            }
            std::string packet;
            while (!plain.empty())
            {
                const size_t chunkLen = std::min(plain.size(), static_cast<size_t>(0x3FFF));
                std::span<const uint8_t> chunkSpan(reinterpret_cast<const uint8_t *>(plain.data()), chunkLen);
                if (!codec_.encryptChunk(chunkSpan, packet))
                {
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                plain.remove_prefix(chunkLen);
            }
            return encodedOut.push(std::move(packet));
        }

    private:
        void sendHandshake()
        {
            if (handshakeSent_)
            {
                return;
            }
            handshakeSent_ = true;
            std::vector<uint8_t> encodedTarget;
            target().encodeSocks5(encodedTarget);
            if (encodedTarget.empty())
            {
                onParseError("HandlerOutboundShadowsocks: Failed to encode target address");
                return;
            }

            if (codec_.cipherType == ShadowsocksCipher::NONE)
            {
                [[maybe_unused]] auto _ = emitEncodedToWire(
                    std::string_view(reinterpret_cast<const char *>(encodedTarget.data()), encodedTarget.size()));
                setStage(OutboundStage::STREAMING);
                return;
            }

            std::string packet;
            if (!codec_.initTxHeader(packet))
            {
                onParseError("HandlerOutboundShadowsocks: Failed to init TX cipher");
                return;
            }
            if (!codec_.encryptChunk(encodedTarget, packet))
            {
                onParseError("HandlerOutboundShadowsocks: Encrypt target payload failed");
                return;
            }

            [[maybe_unused]] auto _ = emitEncodedToWire(packet);
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
