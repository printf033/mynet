#pragma once

/**
 * @file tls/reality_transport.hpp
 * @brief VLESS REALITY 客户端 TLS 1.3 + X25519 SessionID 认证传输层 (ITransport)
 *
 * 解决标准 OpenSSL SSL_do_handshake() 无法导出未发出 ClientHello 临时 X25519 私钥的问题：
 * 在内存状态机中直接构造标准 TLS 1.3 ClientHello、调用 vless::reality::sealClientHello()
 * 注入 32 字节 REALITY 认证 SessionID，并完整执行 RFC 8446 TLS 1.3 密钥派生与 AEAD 记录层加解密。
 */

#include "../cipher.hpp"
#include "../kdf.hpp"
#include "../transport.hpp"
#include "../vless/reality.hpp"
#include "../x25519.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::tls
{

    class RealityTlsTransport final : public mynet::transport::ITransport
    {
    private:
        std::string sni_{};
        mynet::handler::vless::reality::ClientConfig realityCfg_{};
        std::string alpn_{};
        mynet::transport::TransportState state_{mynet::transport::TransportState::INITIAL};

        x25519::X25519KeyPair clientKp_{};
        std::vector<uint8_t> transcript_{};
        std::vector<uint8_t> rxBuf_{};
        std::vector<uint8_t> hsInnerBuf_{};
        std::vector<uint8_t> pendingAppOut_{};

        uint16_t cipherSuite_{0x1301};
        const EVP_MD *md_{EVP_sha256()};
        const EVP_CIPHER *aead_{EVP_aes_128_gcm()};
        size_t hashLen_{32};
        size_t keyLen_{16};

        bool serverHelloDone_{false};
        std::vector<uint8_t> handshakeSecret_{};
        std::vector<uint8_t> cHsTraffic_{};
        std::vector<uint8_t> sHsTraffic_{};
        std::vector<uint8_t> cHsKey_{};
        std::array<uint8_t, 12> cHsIv_{};
        std::vector<uint8_t> sHsKey_{};
        std::array<uint8_t, 12> sHsIv_{};
        uint64_t sHsSeq_{0};

        std::vector<uint8_t> cApKey_{};
        std::array<uint8_t, 12> cApIv_{};
        std::vector<uint8_t> sApKey_{};
        std::array<uint8_t, 12> sApIv_{};
        uint64_t cApSeq_{0};
        uint64_t sApSeq_{0};

        cipher::AeadCipherContext cApCtx_{};
        cipher::AeadCipherContext sApCtx_{};
        bool directRx_{false};
        bool directTx_{false};

        static void appendU16(std::vector<uint8_t> &v, uint16_t val)
        {
            v.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
            v.push_back(static_cast<uint8_t>(val & 0xff));
        }

        static void appendU24(std::vector<uint8_t> &v, uint32_t val)
        {
            v.push_back(static_cast<uint8_t>((val >> 16) & 0xff));
            v.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
            v.push_back(static_cast<uint8_t>(val & 0xff));
        }

        [[nodiscard]] std::vector<uint8_t> hashTranscript(std::span<const uint8_t> data) const
        {
            std::vector<uint8_t> out(hashLen_);
            unsigned int len = 0;
            EVP_Digest(data.data(), data.size(), out.data(), &len, md_, nullptr);
            out.resize(len);
            return out;
        }

        [[nodiscard]] std::vector<uint8_t> hmacHash(std::span<const uint8_t> key,
                                                    std::span<const uint8_t> msg) const
        {
            std::vector<uint8_t> out(hashLen_);
            unsigned int len = 0;
            HMAC(md_, key.data(), static_cast<int>(key.size()), msg.data(), msg.size(), out.data(), &len);
            out.resize(len);
            return out;
        }

        [[nodiscard]] std::vector<uint8_t> hkdfExtract(std::span<const uint8_t> salt,
                                                       std::span<const uint8_t> ikm) const
        {
            std::vector<uint8_t> zeroSalt(hashLen_, 0);
            std::span<const uint8_t> s = salt.empty() ? std::span<const uint8_t>(zeroSalt) : salt;
            return hmacHash(s, ikm);
        }

        [[nodiscard]] std::vector<uint8_t> hkdfExpandLabel(std::span<const uint8_t> secret, std::string_view label,
                                                           std::span<const uint8_t> context, size_t outLen) const
        {
            std::vector<uint8_t> info;
            info.reserve(2 + 1 + 6 + label.size() + 1 + context.size());
            appendU16(info, static_cast<uint16_t>(outLen));
            info.push_back(static_cast<uint8_t>(6 + label.size()));
            info.insert(info.end(), {'t', 'l', 's', '1', '3', ' '});
            info.insert(info.end(), label.begin(), label.end());
            info.push_back(static_cast<uint8_t>(context.size()));
            info.insert(info.end(), context.begin(), context.end());

            std::vector<uint8_t> out;
            out.reserve(outLen);
            std::vector<uint8_t> prev;
            uint8_t counter = 1;
            while (out.size() < outLen)
            {
                std::vector<uint8_t> step = prev;
                step.insert(step.end(), info.begin(), info.end());
                step.push_back(counter++);
                prev = hmacHash(secret, step);
                const size_t take = std::min(outLen - out.size(), prev.size());
                out.insert(out.end(), prev.begin(), prev.begin() + static_cast<ptrdiff_t>(take));
            }
            return out;
        }

        [[nodiscard]] std::vector<uint8_t> deriveSecret(std::span<const uint8_t> secret, std::string_view label,
                                                        std::span<const uint8_t> msgs) const
        {
            auto h = hashTranscript(msgs);
            return hkdfExpandLabel(secret, label, h, hashLen_);
        }

        static std::array<uint8_t, 12> makeNonce(const std::array<uint8_t, 12> &iv, uint64_t seq) noexcept
        {
            std::array<uint8_t, 12> nonce = iv;
            for (int i = 0; i < 8; ++i)
            {
                nonce[11 - i] ^= static_cast<uint8_t>((seq >> (i * 8)) & 0xff);
            }
            return nonce;
        }

        [[nodiscard]] bool decryptRecord(cipher::AeadCipherContext &ctx, std::span<const uint8_t> key,
                                         const std::array<uint8_t, 12> &iv, uint64_t seq,
                                         std::span<const uint8_t> recHdr, std::span<const uint8_t> ctWithTag,
                                         uint8_t &innerTypeOut, std::vector<uint8_t> &plainOut) const
        {
            if (ctWithTag.size() < 17)
                return false;
            if (!ctx.valid())
            {
                if (!ctx.init(aead_, key, false, 12))
                    return false;
            }
            const auto nonce = makeNonce(iv, seq);
            const size_t ctLen = ctWithTag.size() - 16;
            if (!ctx.decrypt(nonce, recHdr, ctWithTag.subspan(0, ctLen), ctWithTag.last<16>(), plainOut))
            {
                return false;
            }
            while (!plainOut.empty() && plainOut.back() == 0)
            {
                plainOut.pop_back();
            }
            if (plainOut.empty())
                return false;
            innerTypeOut = plainOut.back();
            plainOut.pop_back();
            return true;
        }

        [[nodiscard]] bool encryptRecord(cipher::AeadCipherContext &ctx, std::span<const uint8_t> key,
                                         const std::array<uint8_t, 12> &iv, uint64_t seq, uint8_t innerType,
                                         std::span<const uint8_t> payload, std::string &wireOut) const
        {
            if (!ctx.valid())
            {
                if (!ctx.init(aead_, key, true, 12))
                    return false;
            }
            std::vector<uint8_t> inner;
            inner.reserve(payload.size() + 1);
            inner.insert(inner.end(), payload.begin(), payload.end());
            inner.push_back(innerType);

            const uint16_t recLen = static_cast<uint16_t>(inner.size() + 16);
            std::array<uint8_t, 5> recHdr{
                0x17, 0x03, 0x03, static_cast<uint8_t>((recLen >> 8) & 0xff), static_cast<uint8_t>(recLen & 0xff)};
            const auto nonce = makeNonce(iv, seq);
            std::vector<uint8_t> ct;
            std::array<uint8_t, 16> tag{};
            if (!ctx.encrypt(nonce, recHdr, inner, ct, tag))
                return false;
            wireOut.append(reinterpret_cast<const char *>(recHdr.data()), recHdr.size());
            wireOut.append(reinterpret_cast<const char *>(ct.data()), ct.size());
            wireOut.append(reinterpret_cast<const char *>(tag.data()), tag.size());
            return true;
        }

        bool parseServerHello(std::span<const uint8_t> hsMsg)
        {
            if (hsMsg.size() < 38 || hsMsg[0] != 0x02)
                return false;
            size_t pos = 4; // skip type(1) + len(3)
            pos += 2;       // legacy_version
            pos += 32;      // random
            if (pos >= hsMsg.size())
                return false;
            const uint8_t sidLen = hsMsg[pos++];
            pos += sidLen;
            if (pos + 3 > hsMsg.size())
                return false;
            cipherSuite_ = (static_cast<uint16_t>(hsMsg[pos]) << 8) | hsMsg[pos + 1];
            pos += 2;
            pos += 1; // compression_method

            if (cipherSuite_ == 0x1302)
            {
                md_ = EVP_sha384();
                aead_ = EVP_aes_256_gcm();
                hashLen_ = 48;
                keyLen_ = 32;
            }
            else if (cipherSuite_ == 0x1303)
            {
                md_ = EVP_sha256();
                aead_ = EVP_chacha20_poly1305();
                hashLen_ = 32;
                keyLen_ = 32;
            }
            else
            {
                md_ = EVP_sha256();
                aead_ = EVP_aes_128_gcm();
                hashLen_ = 32;
                keyLen_ = 16;
            }

            if (pos + 2 > hsMsg.size())
                return false;
            const uint16_t extTotal = (static_cast<uint16_t>(hsMsg[pos]) << 8) | hsMsg[pos + 1];
            pos += 2;
            const size_t extEnd = std::min(hsMsg.size(), pos + extTotal);
            std::array<uint8_t, 32> serverPub{};
            bool hasKeyShare = false;
            while (pos + 4 <= extEnd)
            {
                const uint16_t extType = (static_cast<uint16_t>(hsMsg[pos]) << 8) | hsMsg[pos + 1];
                const uint16_t extLen = (static_cast<uint16_t>(hsMsg[pos + 2]) << 8) | hsMsg[pos + 3];
                pos += 4;
                if (pos + extLen > extEnd)
                    break;
                if (extType == 0x0033 && extLen >= 36)
                {
                    const uint16_t group = (static_cast<uint16_t>(hsMsg[pos]) << 8) | hsMsg[pos + 1];
                    const uint16_t klen = (static_cast<uint16_t>(hsMsg[pos + 2]) << 8) | hsMsg[pos + 3];
                    if (group == 0x001d && klen == 32 && 4 + 32 <= extLen)
                    {
                        std::memcpy(serverPub.data(), hsMsg.data() + pos + 4, 32);
                        hasKeyShare = true;
                    }
                }
                pos += extLen;
            }
            if (!hasKeyShare)
                return false;

            auto shared = x25519::computeSharedSecret(clientKp_.privKey, serverPub);
            if (!shared.has_value())
                return false;

            transcript_.insert(transcript_.end(), hsMsg.begin(), hsMsg.end());

            std::vector<uint8_t> zeros(hashLen_, 0);
            auto earlySecret = hkdfExtract({}, zeros);
            auto derived = deriveSecret(earlySecret, "derived", {});
            handshakeSecret_ = hkdfExtract(derived, *shared);

            cHsTraffic_ = deriveSecret(handshakeSecret_, "c hs traffic", transcript_);
            sHsTraffic_ = deriveSecret(handshakeSecret_, "s hs traffic", transcript_);
            cHsKey_ = hkdfExpandLabel(cHsTraffic_, "key", {}, keyLen_);
            auto cIv = hkdfExpandLabel(cHsTraffic_, "iv", {}, 12);
            std::memcpy(cHsIv_.data(), cIv.data(), 12);
            sHsKey_ = hkdfExpandLabel(sHsTraffic_, "key", {}, keyLen_);
            auto sIv = hkdfExpandLabel(sHsTraffic_, "iv", {}, 12);
            std::memcpy(sHsIv_.data(), sIv.data(), 12);

            serverHelloDone_ = true;
            return true;
        }

    public:
        RealityTlsTransport(std::string sni, mynet::handler::vless::reality::ClientConfig realityCfg,
                            std::string alpn = "")
            : sni_(std::move(sni)), realityCfg_(std::move(realityCfg)), alpn_(std::move(alpn))
        {
        }

        [[nodiscard]] mynet::transport::TransportType type() const noexcept override
        {
            return mynet::transport::TransportType::TLS;
        }
        [[nodiscard]] mynet::transport::TransportState state() const noexcept override { return state_; }
        [[nodiscard]] bool isReady() const noexcept override
        {
            return state_ == mynet::transport::TransportState::STREAMING;
        }

        void setDirectRxPassthrough(bool enabled) noexcept override { directRx_ = enabled; }
        void setDirectTxPassthrough(bool enabled) noexcept override { directTx_ = enabled; }

        [[nodiscard]] Result<> flushBufferedRx(RequestBuffer &appOut, ResponseQueue &) override
        {
            if (directRx_ && !rxBuf_.empty())
            {
                auto r = appOut.append(reinterpret_cast<const char *>(rxBuf_.data()), rxBuf_.size());
                rxBuf_.clear();
                return r;
            }
            return {};
        }

        void reset() noexcept override
        {
            state_ = mynet::transport::TransportState::INITIAL;
            transcript_.clear();
            rxBuf_.clear();
            hsInnerBuf_.clear();
            pendingAppOut_.clear();
            serverHelloDone_ = false;
            directRx_ = false;
            directTx_ = false;
            sHsSeq_ = 0;
            cApSeq_ = 0;
            sApSeq_ = 0;
            cApCtx_.reset();
            sApCtx_.reset();
        }

        [[nodiscard]] std::optional<std::string> startHandshake() override
        {
            if (state_ != mynet::transport::TransportState::INITIAL)
                return std::nullopt;
            auto kpOpt = x25519::generateKeyPair();
            if (!kpOpt.has_value())
            {
                state_ = mynet::transport::TransportState::FAILED;
                return std::nullopt;
            }
            clientKp_ = *kpOpt;

            std::vector<uint8_t> exts;
            // 1. server_name (0x0000)
            if (!sni_.empty())
            {
                appendU16(exts, 0x0000);
                appendU16(exts, static_cast<uint16_t>(5 + sni_.size()));
                appendU16(exts, static_cast<uint16_t>(3 + sni_.size()));
                exts.push_back(0x00);
                appendU16(exts, static_cast<uint16_t>(sni_.size()));
                exts.insert(exts.end(), sni_.begin(), sni_.end());
            }
            // 2. ec_point_formats (0x000b)
            exts.insert(exts.end(), {0x00, 0x0b, 0x00, 0x02, 0x01, 0x00});
            // 3. supported_groups (0x000a): X25519
            exts.insert(exts.end(), {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d});
            // 4. signature_algorithms (0x000d)
            exts.insert(exts.end(), {0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05,
                                     0x03, 0x08, 0x07});
            // 5. supported_versions (0x002b): TLS 1.3
            exts.insert(exts.end(), {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04});
            // 6. psk_key_exchange_modes (0x002d)
            exts.insert(exts.end(), {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01});
            // 7. key_share (0x0033): X25519
            appendU16(exts, 0x0033);
            appendU16(exts, 38);
            appendU16(exts, 36);
            appendU16(exts, 0x001d);
            appendU16(exts, 32);
            exts.insert(exts.end(), clientKp_.pubKey.begin(), clientKp_.pubKey.end());

            std::vector<uint8_t> body;
            body.push_back(0x03);
            body.push_back(0x03); // legacy_version TLS 1.2
            std::array<uint8_t, 32> rnd{};
            RAND_bytes(rnd.data(), 32);
            body.insert(body.end(), rnd.begin(), rnd.end());
            body.push_back(32); // session_id len = 32
            body.insert(body.end(), 32, 0x00);
            // cipher suites
            body.insert(body.end(), {0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03});
            // compression
            body.insert(body.end(), {0x01, 0x00});
            appendU16(body, static_cast<uint16_t>(exts.size()));
            body.insert(body.end(), exts.begin(), exts.end());

            std::vector<uint8_t> rec;
            rec.push_back(0x16);
            rec.push_back(0x03);
            rec.push_back(0x01);
            const uint16_t hsLen = static_cast<uint16_t>(4 + body.size());
            appendU16(rec, hsLen);
            rec.push_back(0x01); // ClientHello
            appendU24(rec, static_cast<uint32_t>(body.size()));
            rec.insert(rec.end(), body.begin(), body.end());

            if (!mynet::handler::vless::reality::sealClientHello(rec, realityCfg_, clientKp_.privKey))
            {
                state_ = mynet::transport::TransportState::FAILED;
                return std::nullopt;
            }

            transcript_.assign(rec.begin() + 5, rec.end());
            state_ = mynet::transport::TransportState::HANDSHAKING;
            return std::string(reinterpret_cast<const char *>(rec.data()), rec.size());
        }

        [[nodiscard]] Result<> onWireInput(std::span<const uint8_t> wireIn, RequestBuffer &appOut,
                                           ResponseQueue &wireOut) override
        {
            if (directRx_)
            {
                if (!rxBuf_.empty())
                {
                    if (auto r = appOut.append(reinterpret_cast<const char *>(rxBuf_.data()), rxBuf_.size()); !r)
                        return r;
                    rxBuf_.clear();
                }
                if (!wireIn.empty())
                {
                    return appOut.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size());
                }
                return {};
            }

            if (!wireIn.empty())
            {
                rxBuf_.insert(rxBuf_.end(), wireIn.begin(), wireIn.end());
            }

            bool appendedAppOut = false;

            while (rxBuf_.size() >= 5)
            {
                const uint8_t rtype = rxBuf_[0];
                const uint16_t rlen = (static_cast<uint16_t>(rxBuf_[3]) << 8) | rxBuf_[4];
                if (rxBuf_.size() < 5 + static_cast<size_t>(rlen))
                {
                    break;
                }
                std::span<const uint8_t> recHdr(rxBuf_.data(), 5);
                std::span<const uint8_t> recBody(rxBuf_.data() + 5, rlen);

                if (rtype == 0x14) // ChangeCipherSpec
                {
                    rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + 5 + static_cast<ptrdiff_t>(rlen));
                    continue;
                }
                if (rtype == 0x15) // Plaintext Alert
                {
                    state_ = mynet::transport::TransportState::FAILED;
                    return std::unexpected(ERR::CONNECT_FAILED);
                }

                if (!serverHelloDone_)
                {
                    if (rtype != 0x16 || !parseServerHello(recBody))
                    {
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + 5 + static_cast<ptrdiff_t>(rlen));
                    continue;
                }

                if (state_ == mynet::transport::TransportState::HANDSHAKING)
                {
                    if (rtype != 0x17)
                    {
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    cipher::AeadCipherContext hsCtx;
                    uint8_t innerType = 0;
                    std::vector<uint8_t> plain;
                    if (!decryptRecord(hsCtx, sHsKey_, sHsIv_, sHsSeq_++, recHdr, recBody, innerType, plain))
                    {
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    if (innerType == 0x15)
                    {
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    if (innerType == 0x16)
                    {
                        hsInnerBuf_.insert(hsInnerBuf_.end(), plain.begin(), plain.end());
                        while (hsInnerBuf_.size() >= 4)
                        {
                            const uint8_t mtype = hsInnerBuf_[0];
                            const uint32_t mlen = (static_cast<uint32_t>(hsInnerBuf_[1]) << 16) |
                                                  (static_cast<uint32_t>(hsInnerBuf_[2]) << 8) |
                                                  static_cast<uint32_t>(hsInnerBuf_[3]);
                            if (hsInnerBuf_.size() < 4 + mlen)
                                break;
                            std::span<const uint8_t> msg(hsInnerBuf_.data(), 4 + mlen);
                            transcript_.insert(transcript_.end(), msg.begin(), msg.end());
                            hsInnerBuf_.erase(hsInnerBuf_.begin(),
                                              hsInnerBuf_.begin() + 4 + static_cast<ptrdiff_t>(mlen));

                            if (mtype == 0x14) // Server Finished
                            {
                                std::vector<uint8_t> zeros(hashLen_, 0);
                                auto derived2 = deriveSecret(handshakeSecret_, "derived", {});
                                auto masterSecret = hkdfExtract(derived2, zeros);
                                auto cApTraffic = deriveSecret(masterSecret, "c ap traffic", transcript_);
                                auto sApTraffic = deriveSecret(masterSecret, "s ap traffic", transcript_);
                                cApKey_ = hkdfExpandLabel(cApTraffic, "key", {}, keyLen_);
                                auto cApIv = hkdfExpandLabel(cApTraffic, "iv", {}, 12);
                                std::memcpy(cApIv_.data(), cApIv.data(), 12);
                                sApKey_ = hkdfExpandLabel(sApTraffic, "key", {}, keyLen_);
                                auto sApIv = hkdfExpandLabel(sApTraffic, "iv", {}, 12);
                                std::memcpy(sApIv_.data(), sApIv.data(), 12);

                                // Send Client CCS + Finished
                                auto finKey = hkdfExpandLabel(cHsTraffic_, "finished", {}, hashLen_);
                                auto tHash = hashTranscript(transcript_);
                                auto verifyData = hmacHash(finKey, tHash);
                                std::vector<uint8_t> cFin;
                                cFin.push_back(0x14);
                                appendU24(cFin, static_cast<uint32_t>(verifyData.size()));
                                cFin.insert(cFin.end(), verifyData.begin(), verifyData.end());

                                std::string wireFin;
                                static constexpr char kCcs[] = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
                                wireFin.append(kCcs, 6);
                                cipher::AeadCipherContext cHsCtx;
                                if (!encryptRecord(cHsCtx, cHsKey_, cHsIv_, 0, 0x16, cFin, wireFin))
                                {
                                    state_ = mynet::transport::TransportState::FAILED;
                                    return std::unexpected(ERR::CONNECT_FAILED);
                                }
                                if (auto r = wireOut.push(std::move(wireFin)); !r)
                                    return r;
                                state_ = mynet::transport::TransportState::STREAMING;
                                if (!pendingAppOut_.empty())
                                {
                                    auto r = onAppOutput(pendingAppOut_, wireOut);
                                    pendingAppOut_.clear();
                                    if (!r)
                                        return r;
                                }
                            }
                        }
                    }
                    rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + 5 + static_cast<ptrdiff_t>(rlen));
                    continue;
                }

                // STREAMING
                if (rtype == 0x17)
                {
                    uint8_t innerType = 0;
                    std::vector<uint8_t> plain;
                    if (!decryptRecord(sApCtx_, sApKey_, sApIv_, sApSeq_++, recHdr, recBody, innerType, plain))
                    {
                        if (appendedAppOut)
                        {
                            --sApSeq_;
                            return {};
                        }
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    if (innerType == 0x17 && !plain.empty())
                    {
                        appendedAppOut = true;
                        if (auto r = appOut.append(reinterpret_cast<const char *>(plain.data()), plain.size()); !r)
                            return r;
                    }
                    else if (innerType == 0x15 && plain.size() >= 2 && plain[0] == 0x02)
                    {
                        state_ = mynet::transport::TransportState::FAILED;
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                }
                rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + 5 + static_cast<ptrdiff_t>(rlen));
            }
            return {};
        }

        [[nodiscard]] Result<> onAppOutput(std::span<const uint8_t> appIn, ResponseQueue &wireOut) override
        {
            if (directTx_)
            {
                if (!appIn.empty())
                {
                    return wireOut.emplace(reinterpret_cast<const char *>(appIn.data()), appIn.size());
                }
                return {};
            }
            if (state_ == mynet::transport::TransportState::FAILED ||
                state_ == mynet::transport::TransportState::CLOSED)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            if (state_ != mynet::transport::TransportState::STREAMING)
            {
                pendingAppOut_.insert(pendingAppOut_.end(), appIn.begin(), appIn.end());
                return {};
            }
            std::string wire;
            while (!appIn.empty())
            {
                const size_t chunk = std::min(appIn.size(), static_cast<size_t>(16384));
                if (!encryptRecord(cApCtx_, cApKey_, cApIv_, cApSeq_++, 0x17, appIn.subspan(0, chunk), wire))
                {
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                appIn = appIn.subspan(chunk);
            }
            if (!wire.empty())
            {
                return wireOut.push(std::move(wire));
            }
            return {};
        }
    };

} // namespace mynet::tls
