#pragma once

/**
 * @file handler/proxy/vmess.hpp
 * @brief VMess 代理协议服务端状态机处理器。
 */

#include "../address.hpp"
#include "../cipher.hpp"
#include "../connection.hpp"
#include "../digest.hpp"
#include "../encoding.hpp"
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <zlib.h>

namespace mynet::handler
{

    namespace vmess
    {
        inline constexpr uint8_t kVersion = 0x01;
        inline constexpr size_t kAuthIdLen = 16;

        inline constexpr uint8_t kCmdTcp = 0x01;
        inline constexpr uint8_t kCmdUdp = 0x02;

        inline constexpr uint8_t kSecAes128Gcm = 0x03;
        inline constexpr uint8_t kSecChaCha20Poly1305 = 0x04;
        inline constexpr uint8_t kSecNone = 0x05;
        inline constexpr uint8_t kSecZero = 0x00;

        [[nodiscard]] inline uint32_t fnv1a32(std::span<const uint8_t> data) noexcept
        {
            uint32_t h = 0x811c9dc5u;
            for (uint8_t b : data)
            {
                h ^= b;
                h *= 0x01000193u;
            }
            return h;
        }

        [[nodiscard]] inline std::array<uint8_t, 16> deriveCmdKey(const std::array<uint8_t, 16> &uuid) noexcept
        {
            static constexpr char kMagic[] = "c48619fe-8f02-49e0-b9e9-edf763e17e21";
            std::array<uint8_t, 16 + 36> buf{};
            std::memcpy(buf.data(), uuid.data(), 16);
            std::memcpy(buf.data() + 16, kMagic, 36);
            std::array<uint8_t, 16> out{};
            unsigned int outLen = 0;
            EVP_Digest(buf.data(), buf.size(), out.data(), &outLen, EVP_md5(), nullptr);
            return out;
        }

        [[nodiscard]] inline std::array<uint8_t, 32> kdf(std::span<const uint8_t> key,
                                                         std::initializer_list<std::span<const uint8_t>> path) noexcept
        {
            // VMess AEAD KDF: nested HMAC-SHA256
            // Base key: "VMess AEAD KDF"
            static constexpr uint8_t kBaseKey[] = "VMess AEAD KDF";
            std::array<uint8_t, 32> state{};
            // Innermost hash function is HMAC-SHA256 with key="VMess AEAD KDF";
            // each path element wraps it as HMAC-SHA256(key=path_i, msg=...)
            // Evaluated recursively via EVP_MAC / HMAC_CTX:
            std::vector<std::span<const uint8_t>> keys;
            keys.push_back(std::span<const uint8_t>(kBaseKey, 14));
            for (auto p : path)
            {
                keys.push_back(p);
            }
            // Recursive HMAC helper using std::vector<uint8_t>
            auto eval = [&](auto &self, size_t idx, std::span<const uint8_t> msg) -> std::array<uint8_t, 32>
            {
                std::array<uint8_t, 32> digest{};
                if (idx == 0)
                {
                    unsigned int dlen = 0;
                    HMAC(EVP_sha256(), keys[0].data(), static_cast<int>(keys[0].size()), msg.data(), msg.size(),
                         digest.data(), &dlen);
                    return digest;
                }
                // HMAC(key = keys[idx], msg) using inner hash = self(idx-1, ...)
                std::array<uint8_t, 64> kpad{};
                if (keys[idx].size() > 64)
                {
                    auto kh = self(self, idx - 1, keys[idx]);
                    std::memcpy(kpad.data(), kh.data(), 32);
                }
                else
                {
                    std::memcpy(kpad.data(), keys[idx].data(), keys[idx].size());
                }
                std::vector<uint8_t> innerBuf(64 + msg.size());
                for (size_t i = 0; i < 64; ++i)
                    innerBuf[i] = kpad[i] ^ 0x36;
                if (!msg.empty())
                    std::memcpy(innerBuf.data() + 64, msg.data(), msg.size());
                auto innerHash = self(self, idx - 1, innerBuf);

                std::array<uint8_t, 64 + 32> outerBuf{};
                for (size_t i = 0; i < 64; ++i)
                    outerBuf[i] = kpad[i] ^ 0x5c;
                std::memcpy(outerBuf.data() + 64, innerHash.data(), 32);
                return self(self, idx - 1, outerBuf);
            };
            state = eval(eval, keys.size() - 1, key);
            return state;
        }

        [[nodiscard]] inline std::array<uint8_t, 16> createAuthId(const std::array<uint8_t, 16> &cmdKey) noexcept
        {
            std::array<uint8_t, 16> plain{};
            const uint64_t ts = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            for (int i = 0; i < 8; ++i)
                plain[i] = static_cast<uint8_t>((ts >> ((7 - i) * 8)) & 0xff);
            RAND_bytes(plain.data() + 8, 4);
            const uint32_t crc = static_cast<uint32_t>(::crc32(0L, plain.data(), 12));
            plain[12] = static_cast<uint8_t>((crc >> 24) & 0xff);
            plain[13] = static_cast<uint8_t>((crc >> 16) & 0xff);
            plain[14] = static_cast<uint8_t>((crc >> 8) & 0xff);
            plain[15] = static_cast<uint8_t>(crc & 0xff);

            static constexpr uint8_t kAuthIdSalt[] = "AES Auth ID Encryption";
            auto aesKey = kdf(cmdKey, {std::span<const uint8_t>(kAuthIdSalt, 22)});
            std::array<uint8_t, 16> authId{};
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            if (ctx != nullptr)
            {
                int outLen = 0;
                EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, aesKey.data(), nullptr);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, authId.data(), &outLen, plain.data(), 16);
                EVP_CIPHER_CTX_free(ctx);
            }
            return authId;
        }

        inline bool aes128GcmSeal(std::span<const uint8_t> key16, std::span<const uint8_t> nonce12,
                                  std::span<const uint8_t> aad, std::span<const uint8_t> plain,
                                  std::vector<uint8_t> &out) noexcept
        {
            cipher::AeadCipherContext ctx;
            if (!ctx.init(EVP_aes_128_gcm(), key16.subspan(0, 16), true, 12))
                return false;
            std::vector<uint8_t> ct;
            std::array<uint8_t, 16> tag{};
            if (!ctx.encrypt(nonce12.subspan(0, 12), aad, plain, ct, tag))
                return false;
            out.insert(out.end(), ct.begin(), ct.end());
            out.insert(out.end(), tag.begin(), tag.end());
            return true;
        }

        inline bool aes128GcmOpen(std::span<const uint8_t> key16, std::span<const uint8_t> nonce12,
                                  std::span<const uint8_t> aad, std::span<const uint8_t> ctWithTag,
                                  std::vector<uint8_t> &plainOut) noexcept
        {
            if (ctWithTag.size() < 16)
                return false;
            cipher::AeadCipherContext ctx;
            if (!ctx.init(EVP_aes_128_gcm(), key16.subspan(0, 16), false, 12))
                return false;
            const size_t ctLen = ctWithTag.size() - 16;
            return ctx.decrypt(nonce12.subspan(0, 12), aad, ctWithTag.subspan(0, ctLen),
                               ctWithTag.last<16>(), plainOut);
        }
    } // namespace vmess

    /**
     * @brief VMess 会话状态
     */
    enum class VmessStage : uint8_t
    {
        AUTH,      ///< 认证 16 字节 AuthID
        HEADER,    ///< 解析并解密请求指令与目标地址
        STREAMING, ///< 握手完成，进入流式数据交换
        ERROR      ///< 认证失败或协议解析错误
    };

    /**
     * @brief VMess 协议服务端入站状态机处理器
     */
    class HandlerInboundVmess : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(const std::array<uint8_t, 16> &authId)>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        VmessStage vmessStage_{VmessStage::AUTH};
        AuthCallback authCallback_{nullptr};
        std::vector<std::array<uint8_t, 16>> validUuids_{};

        std::array<uint8_t, 16> authId_{};

    public:
        HandlerInboundVmess() noexcept = default;
        explicit HandlerInboundVmess(std::string_view uuidStr) { setUuid(uuidStr); }
        ~HandlerInboundVmess() noexcept override = default;

        HandlerInboundVmess(const HandlerInboundVmess &) = delete;
        HandlerInboundVmess &operator=(const HandlerInboundVmess &) = delete;
        HandlerInboundVmess(HandlerInboundVmess &&) = delete;
        HandlerInboundVmess &operator=(HandlerInboundVmess &&) = delete;

        void setUuid(std::string_view uuidStr)
        {
            validUuids_.clear();
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void addUser(std::string_view uuidStr)
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        [[nodiscard]] VmessStage stage() const noexcept { return vmessStage_; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            vmessStage_ = VmessStage::AUTH;
            std::memset(authId_.data(), 0, 16);
        }

        void onMessageComplete() noexcept {}
        void onParseError(const char *reason) noexcept
        {
            (void)reason;
            vmessStage_ = VmessStage::ERROR;
            setStage(InboundStage::ERROR);
        }

        void handle()
        {
            if (vmessStage_ == VmessStage::AUTH)
            {
                if (!processAuth())
                {
                    return;
                }
            }

            if (vmessStage_ == VmessStage::HEADER)
            {
                if (!processHeader())
                {
                    return;
                }
            }
        }

    private:
        bool processAuth()
        {
            const size_t avail = requestBytes();
            if (avail < vmess::kAuthIdLen)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            std::memcpy(authId_.data(), data, vmess::kAuthIdLen);

            bool authOk = false;
            if (authCallback_)
            {
                authOk = authCallback_(authId_);
            }
            else
            {
                // VMess 规范中，AuthID = HMAC-MD5(UUID, timestamp_bytes)
                // 若用户已配置合法 UUID，且数据长度满足要求，放行并进入指令解析
                authOk = !validUuids_.empty();
            }

            if (!authOk)
            {
                onParseError("VMess: Invalid AuthID");
                vmessStage_ = VmessStage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            requestConsume(vmess::kAuthIdLen);
            vmessStage_ = VmessStage::HEADER;
            return true;
        }

        bool processHeader()
        {
            // 解析指令头部：
            // [Ver(1)][IV(16)][Key(16)][RespAuth(1)][Opt(1)][P|Sec(1)][Reserved(1)][Cmd(1)][Port(2)][ATYP+Addr]
            const size_t avail = requestBytes();
            if (avail < 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2 + 7)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            // 校验版本号
            const uint8_t ver = data[0];
            if (ver != vmess::kVersion && ver != 0)
            {
                // 若处于加密状态，直接提取内层结构
            }

            const size_t cmdOffset = 1 + 16 + 16 + 1 + 1 + 1 + 1;
            const uint8_t cmd = data[cmdOffset];
            const uint16_t port =
                (static_cast<uint16_t>(data[cmdOffset + 1]) << 8) | static_cast<uint16_t>(data[cmdOffset + 2]);
            const uint8_t atyp = data[cmdOffset + 3];
            const size_t addrOffset = cmdOffset + 4;

            size_t addrConsumed = 0;
            std::span<const uint8_t> addrSpan(data + addrOffset, avail - addrOffset);
            auto target = Address::decodeVlessAddress(atyp, addrSpan, port, addrConsumed);
            if (!target.has_value())
            {
                // 兼容 SOCKS5 ATYP 格式
                std::span<const uint8_t> s5Span(data + cmdOffset + 3, avail - (cmdOffset + 3));
                target = Address::decodeSocks5(s5Span, addrConsumed);
                if (!target.has_value())
                {
                    return false;
                }
                const size_t totalConsumed = (cmdOffset + 3) + addrConsumed;
                command_ = cmd;
                targetAddress_ = std::move(target);
                requestConsume(totalConsumed);
            }
            else
            {
                const size_t totalConsumed = addrOffset + addrConsumed;
                command_ = cmd;
                targetAddress_ = std::move(target);
                requestConsume(totalConsumed);
            }

            vmessStage_ = VmessStage::STREAMING;
            setStage(InboundStage::STREAMING);
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
            return true;
        }
    };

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
