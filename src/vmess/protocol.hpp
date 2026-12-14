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





} // namespace mynet::handler
