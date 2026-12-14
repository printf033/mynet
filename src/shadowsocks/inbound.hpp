#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief Shadowsocks AEAD 协议入站状态机处理器
     */
    class HandlerInboundShadowsocks : public HandlerInbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        ShadowsocksCodecCore codec_{};
        bool targetResolved_{false};

    public:
        HandlerInboundShadowsocks() noexcept { setMethod("aes-128-gcm", "password"); }

        HandlerInboundShadowsocks(std::string_view method, std::string_view password) { setMethod(method, password); }

        ~HandlerInboundShadowsocks() noexcept override = default;

        HandlerInboundShadowsocks(const HandlerInboundShadowsocks &) = delete;
        HandlerInboundShadowsocks &operator=(const HandlerInboundShadowsocks &) = delete;
        HandlerInboundShadowsocks(HandlerInboundShadowsocks &&) = delete;
        HandlerInboundShadowsocks &operator=(HandlerInboundShadowsocks &&) = delete;

        void setMethod(std::string_view method, std::string_view password)
        {
            codec_.setMethod(method, password);
            codec_.reset();
            setCodecMode(codec_.cipherType != ShadowsocksCipher::NONE);
        }

        void setOnRequest(RequestCallback cb) noexcept { requestCallback_ = std::move(cb); }

        [[nodiscard]] ShadowsocksStage stage() const noexcept { return codec_.rxStage; }
        [[nodiscard]] bool isEstablished() const noexcept override { return targetResolved_; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            codec_.reset();
            setCodecMode(codec_.cipherType != ShadowsocksCipher::NONE);
            targetResolved_ = false;
        }

        void onParseError(const char *reason) noexcept override
        {
            (void)reason;
            codec_.rxStage = ShadowsocksStage::ERROR;
            setStage(InboundStage::ERROR);
            setCloseAfterResponse(true);
        }

        [[nodiscard]] Result<> onWireDecode(RequestBuffer &wireIn, RequestBuffer &appOut) noexcept override
        {
            if (codec_.cipherType == ShadowsocksCipher::NONE)
            {
                return decodeNoneFrom(wireIn, appOut);
            }

            const bool ok = codec_.decodeChunks(
                wireIn,
                [&](const std::vector<uint8_t> &plainPayload) -> bool
                {
                    if (!targetResolved_)
                    {
                        size_t addrConsumed = 0;
                        auto target = Address::decodeSocks5(plainPayload, addrConsumed);
                        if (!target.has_value())
                        {
                            onParseError("Shadowsocks: Failed to decode initial destination address");
                            return false;
                        }
                        targetAddress_ = std::move(target);
                        targetResolved_ = true;
                        codec_.rxStage = ShadowsocksStage::STREAMING;
                        setStage(InboundStage::STREAMING);
                        onMessageComplete();

                        if (plainPayload.size() > addrConsumed)
                        {
                            const char *extra = reinterpret_cast<const char *>(plainPayload.data() + addrConsumed);
                            [[maybe_unused]] auto _ = appOut.append(extra, plainPayload.size() - addrConsumed);
                        }
                        if (requestCallback_)
                        {
                            requestCallback_(0x01, *targetAddress_);
                        }
                        return true;
                    }
                    if (!plainPayload.empty())
                    {
                        const char *p = reinterpret_cast<const char *>(plainPayload.data());
                        [[maybe_unused]] auto _ = appOut.append(p, plainPayload.size());
                    }
                    codec_.rxStage = ShadowsocksStage::STREAMING;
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
            if (codec_.cipherType == ShadowsocksCipher::NONE)
            {
                return encodedOut.emplace(plain);
            }
            std::string packet;
            if (!codec_.txInitialized)
            {
                if (!codec_.initTxHeader(packet))
                {
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
            }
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

        void handle() override
        {
            if (codec_.cipherType == ShadowsocksCipher::NONE && !targetResolved_)
            {
                [[maybe_unused]] auto _ = decodeNoneFrom(requestBuffer_, requestBuffer_);
            }
        }

    private:
        Result<> decodeNoneFrom(RequestBuffer &src, RequestBuffer &dst) noexcept
        {
            if (!targetResolved_)
            {
                const size_t avail = src.readableBytes();
                if (avail < 7)
                {
                    return {};
                }
                const auto *data = reinterpret_cast<const uint8_t *>(src.readableBegin());
                size_t consumed = 0;
                auto target = Address::decodeSocks5(std::span<const uint8_t>(data, avail), consumed);
                if (!target.has_value())
                {
                    return {};
                }
                targetAddress_ = std::move(target);
                targetResolved_ = true;
                src.retrieve(consumed);
                codec_.rxStage = ShadowsocksStage::STREAMING;
                setStage(InboundStage::STREAMING);
                onMessageComplete();
                if (requestCallback_)
                {
                    requestCallback_(0x01, *targetAddress_);
                }
            }
            if (&src != &dst && src.readableBytes() > 0)
            {
                auto r = dst.append(src.readableBegin(), src.readableBytes());
                src.retrieve(src.readableBytes());
                return r;
            }
            return {};
        }
    };
} // namespace mynet::handler
