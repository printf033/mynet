#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief VMess 客户端出站协议处理器 (VMess Outbound)
     */
    class HandlerOutboundVmess : public HandlerOutbound
    {
    private:
        std::array<uint8_t, 16> uuid_{};
        std::string security_{"auto"};
        bool headerSent_{false};
        std::array<uint8_t, 16> reqIv_{};
        std::array<uint8_t, 16> reqKey_{};
        std::array<uint8_t, 16> respIv_{};
        std::array<uint8_t, 16> respKey_{};
        uint8_t respAuth_{0};
        uint16_t txCount_{0};
        uint16_t rxCount_{0};
        bool rxRespHeaderDone_{false};
        std::optional<size_t> rxChunkLen_{};

    public:
        HandlerOutboundVmess() noexcept = default;
        HandlerOutboundVmess(std::string_view uuidStr, std::string_view security, const Address &target)
            : HandlerOutbound(target),
              security_(security)
        {
            setUuid(uuidStr);
            setCodecMode(true);
        }
        HandlerOutboundVmess(const std::array<uint8_t, 16> &uuid, std::string_view security, const Address &target)
            : HandlerOutbound(target),
              uuid_(uuid),
              security_(security)
        {
            setCodecMode(true);
        }

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

        void setUuid(std::string_view uuidStr)
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                uuid_ = *u;
            }
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            headerSent_ = false;
            txCount_ = 0;
            rxCount_ = 0;
            rxRespHeaderDone_ = false;
            rxChunkLen_.reset();
        }

        void handle() override
        {
            if (!headerSent_)
            {
                sendVmessHeader();
            }
        }

        [[nodiscard]] Result<> onEncodePayload(std::string_view plain, ResponseQueue &encodedOut) noexcept override
        {
            if (plain.empty())
                return {};
            if (!headerSent_)
                sendVmessHeader();

            std::string packet;
            while (!plain.empty())
            {
                const size_t chunkLen = std::min(plain.size(), static_cast<size_t>(16384));
                const uint16_t wireLen = static_cast<uint16_t>(chunkLen + 16);
                packet.push_back(static_cast<char>((wireLen >> 8) & 0xff));
                packet.push_back(static_cast<char>(wireLen & 0xff));

                std::array<uint8_t, 12> nonce{};
                nonce[0] = static_cast<uint8_t>((txCount_ >> 8) & 0xff);
                nonce[1] = static_cast<uint8_t>(txCount_ & 0xff);
                std::memcpy(nonce.data() + 2, reqIv_.data() + 2, 10);
                ++txCount_;

                std::vector<uint8_t> ct;
                if (!vmess::aes128GcmSeal(
                        reqKey_, nonce, {},
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(plain.data()), chunkLen), ct))
                {
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                packet.append(reinterpret_cast<const char *>(ct.data()), ct.size());
                plain.remove_prefix(chunkLen);
            }
            return encodedOut.push(std::move(packet));
        }

        [[nodiscard]] Result<> onWireDecode(RequestBuffer &wireIn, RequestBuffer &appOut) noexcept override
        {
            if (!rxRespHeaderDone_)
            {
                if (wireIn.readableBytes() < 18)
                    return {};
                const auto *d = reinterpret_cast<const uint8_t *>(wireIn.readableBegin());
                static constexpr uint8_t kRespLenKeySalt[] = "AEAD Resp Header Len Key";
                static constexpr uint8_t kRespLenNonceSalt[] = "AEAD Resp Header Len IV";
                auto rLenKey = vmess::kdf(respKey_, {std::span<const uint8_t>(kRespLenKeySalt, 24)});
                auto rLenNonce = vmess::kdf(respIv_, {std::span<const uint8_t>(kRespLenNonceSalt, 23)});
                std::vector<uint8_t> plainLen;
                if (!vmess::aes128GcmOpen(rLenKey, rLenNonce, {}, std::span<const uint8_t>(d, 18), plainLen) ||
                    plainLen.size() != 2)
                {
                    setStage(OutboundStage::ERROR);
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                const uint16_t hdrLen = (static_cast<uint16_t>(plainLen[0]) << 8) | plainLen[1];
                if (wireIn.readableBytes() < 18 + static_cast<size_t>(hdrLen) + 16)
                    return {};

                static constexpr uint8_t kRespHdrKeySalt[] = "AEAD Resp Header Key";
                static constexpr uint8_t kRespHdrNonceSalt[] = "AEAD Resp Header IV";
                auto rHdrKey = vmess::kdf(respKey_, {std::span<const uint8_t>(kRespHdrKeySalt, 20)});
                auto rHdrNonce = vmess::kdf(respIv_, {std::span<const uint8_t>(kRespHdrNonceSalt, 19)});
                std::vector<uint8_t> plainHdr;
                if (!vmess::aes128GcmOpen(rHdrKey, rHdrNonce, {},
                                          std::span<const uint8_t>(d + 18, static_cast<size_t>(hdrLen) + 16),
                                          plainHdr) ||
                    plainHdr.size() < 4 || plainHdr[0] != respAuth_)
                {
                    setStage(OutboundStage::ERROR);
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                wireIn.retrieve(18 + static_cast<size_t>(hdrLen) + 16);
                rxRespHeaderDone_ = true;
            }

            while (true)
            {
                if (!rxChunkLen_.has_value())
                {
                    if (wireIn.readableBytes() < 2)
                        return {};
                    const auto *d = reinterpret_cast<const uint8_t *>(wireIn.readableBegin());
                    const uint16_t wireLen = (static_cast<uint16_t>(d[0]) << 8) | d[1];
                    wireIn.retrieve(2);
                    if (wireLen == 0 || wireLen == 16)
                    {
                        return {};
                    }
                    rxChunkLen_ = wireLen;
                }
                if (wireIn.readableBytes() < *rxChunkLen_)
                    return {};
                const auto *d = reinterpret_cast<const uint8_t *>(wireIn.readableBegin());
                std::array<uint8_t, 12> nonce{};
                nonce[0] = static_cast<uint8_t>((rxCount_ >> 8) & 0xff);
                nonce[1] = static_cast<uint8_t>(rxCount_ & 0xff);
                std::memcpy(nonce.data() + 2, respIv_.data() + 2, 10);
                ++rxCount_;

                std::vector<uint8_t> plain;
                if (!vmess::aes128GcmOpen(respKey_, nonce, {}, std::span<const uint8_t>(d, *rxChunkLen_), plain))
                {
                    setStage(OutboundStage::ERROR);
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                wireIn.retrieve(*rxChunkLen_);
                rxChunkLen_.reset();
                if (!plain.empty())
                {
                    if (auto r = appOut.append(reinterpret_cast<const char *>(plain.data()), plain.size()); !r)
                        return r;
                }
            }
        }

    private:
        void sendVmessHeader()
        {
            const auto cmdKey = vmess::deriveCmdKey(uuid_);
            const auto authId = vmess::createAuthId(cmdKey);
            std::array<uint8_t, 8> connNonce{};
            RAND_bytes(connNonce.data(), 8);
            RAND_bytes(reqIv_.data(), 16);
            RAND_bytes(reqKey_.data(), 16);
            RAND_bytes(&respAuth_, 1);

            auto rk = digest::sha256(reqKey_);
            auto ri = digest::sha256(reqIv_);
            if (rk)
                std::memcpy(respKey_.data(), rk->data(), 16);
            if (ri)
                std::memcpy(respIv_.data(), ri->data(), 16);

            std::vector<uint8_t> header;
            header.reserve(96);
            header.push_back(vmess::kVersion); // 0x01
            header.insert(header.end(), reqIv_.begin(), reqIv_.end());
            header.insert(header.end(), reqKey_.begin(), reqKey_.end());
            header.push_back(respAuth_);
            header.push_back(0x01);                 // Option: Standard format (chunk stream)
            header.push_back(vmess::kSecAes128Gcm); // P=0 (upper 4 bits), Sec=AES-128-GCM (0x03)
            header.push_back(0x00);                 // Reserved
            header.push_back(vmess::kCmdTcp);       // CMD: 0x01 TCP
            target().encodeVless(header);           // Port(2BE) + ATYP(1) + Addr
            const uint32_t fnv = vmess::fnv1a32(header);
            header.push_back(static_cast<uint8_t>((fnv >> 24) & 0xff));
            header.push_back(static_cast<uint8_t>((fnv >> 16) & 0xff));
            header.push_back(static_cast<uint8_t>((fnv >> 8) & 0xff));
            header.push_back(static_cast<uint8_t>(fnv & 0xff));

            static constexpr uint8_t kLenKeySalt[] = "VMess Header AEAD Key_Length";
            static constexpr uint8_t kLenNonceSalt[] = "VMess Header AEAD Nonce_Length";
            static constexpr uint8_t kHdrKeySalt[] = "VMess Header AEAD Key";
            static constexpr uint8_t kHdrNonceSalt[] = "VMess Header AEAD Nonce";

            auto lenKey = vmess::kdf(cmdKey, {std::span<const uint8_t>(kLenKeySalt, 28), authId, connNonce});
            auto lenNonce = vmess::kdf(cmdKey, {std::span<const uint8_t>(kLenNonceSalt, 30), authId, connNonce});
            auto hdrKey = vmess::kdf(cmdKey, {std::span<const uint8_t>(kHdrKeySalt, 21), authId, connNonce});
            auto hdrNonce = vmess::kdf(cmdKey, {std::span<const uint8_t>(kHdrNonceSalt, 23), authId, connNonce});

            std::array<uint8_t, 2> lenPlain{
                static_cast<uint8_t>((header.size() >> 8) & 0xff),
                static_cast<uint8_t>(header.size() & 0xff)};

            std::vector<uint8_t> wire;
            wire.reserve(16 + 18 + 8 + header.size() + 16);
            wire.insert(wire.end(), authId.begin(), authId.end());
            (void)vmess::aes128GcmSeal(lenKey, lenNonce, authId, lenPlain, wire);
            wire.insert(wire.end(), connNonce.begin(), connNonce.end());
            (void)vmess::aes128GcmSeal(hdrKey, hdrNonce, authId, header, wire);

            [[maybe_unused]] auto _ =
                emitEncodedToWire(std::string_view(reinterpret_cast<const char *>(wire.data()), wire.size()));
            headerSent_ = true;
            setStage(OutboundStage::STREAMING);
        }
    };
} // namespace mynet::handler
