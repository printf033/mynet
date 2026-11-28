#pragma once

/**
 * @file shadowsocks/ss2022.hpp
 * @brief Shadowsocks 2022 (SIP022) BLAKE3 KDF 与协议头编解码器
 *
 * 支持：
 * - `2022-blake3-aes-128-gcm` (16-byte PSK / Salt)
 * - `2022-blake3-aes-256-gcm` (32-byte PSK / Salt)
 * - `2022-blake3-chacha20-poly1305` (32-byte PSK / Salt)
 */

#include "../cipher.hpp"
#include "../encoding.hpp"
#include "../error.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler::ss2022
{

    inline constexpr std::string_view kSubkeyContext = "shadowsocks 2022 session subkey";
    inline constexpr uint8_t kHeaderTypeClientStream = 0x00;
    inline constexpr uint8_t kHeaderTypeServerStream = 0x01;
    inline constexpr uint64_t kMaxTimestampDriftSecs = 30;

    namespace blake3
    {
        inline constexpr uint32_t kBlockLen = 64;
        inline constexpr uint32_t kChunkLen = 1024;
        inline constexpr uint8_t kChunkStart = 1 << 0;
        inline constexpr uint8_t kChunkEnd = 1 << 1;
        inline constexpr uint8_t kParent = 1 << 2;
        inline constexpr uint8_t kRoot = 1 << 3;
        inline constexpr uint8_t kDeriveKeyContext = 1 << 5;
        inline constexpr uint8_t kDeriveKeyMaterial = 1 << 6;

        inline constexpr std::array<uint32_t, 8> kIv = {
            0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
            0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};

        inline constexpr std::array<uint8_t, 16> kMsgPerm = {
            2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

        [[nodiscard]] constexpr uint32_t rotr32(uint32_t x, uint32_t n) noexcept
        {
            return (x >> n) | (x << (32 - n));
        }

        constexpr void g(std::array<uint32_t, 16> &s, size_t a, size_t b, size_t c, size_t d,
                         uint32_t mx, uint32_t my) noexcept
        {
            s[a] = s[a] + s[b] + mx;
            s[d] = rotr32(s[d] ^ s[a], 16);
            s[c] = s[c] + s[d];
            s[b] = rotr32(s[b] ^ s[c], 12);
            s[a] = s[a] + s[b] + my;
            s[d] = rotr32(s[d] ^ s[a], 8);
            s[c] = s[c] + s[d];
            s[b] = rotr32(s[b] ^ s[c], 7);
        }

        inline std::array<uint32_t, 16> compress(const std::array<uint32_t, 8> &cv,
                                                 const std::array<uint8_t, 64> &block,
                                                 uint8_t blockLen, uint64_t counter, uint8_t flags) noexcept
        {
            std::array<uint32_t, 16> m{};
            for (size_t i = 0; i < 16; ++i)
            {
                m[i] = static_cast<uint32_t>(block[i * 4]) |
                       (static_cast<uint32_t>(block[i * 4 + 1]) << 8) |
                       (static_cast<uint32_t>(block[i * 4 + 2]) << 16) |
                       (static_cast<uint32_t>(block[i * 4 + 3]) << 24);
            }
            std::array<uint32_t, 16> s = {
                cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                kIv[0], kIv[1], kIv[2], kIv[3],
                static_cast<uint32_t>(counter & 0xffffffffu),
                static_cast<uint32_t>(counter >> 32),
                static_cast<uint32_t>(blockLen),
                static_cast<uint32_t>(flags)};

            for (int r = 0; r < 7; ++r)
            {
                g(s, 0, 4, 8, 12, m[0], m[1]);
                g(s, 1, 5, 9, 13, m[2], m[3]);
                g(s, 2, 6, 10, 14, m[4], m[5]);
                g(s, 3, 7, 11, 15, m[6], m[7]);
                g(s, 0, 5, 10, 15, m[8], m[9]);
                g(s, 1, 6, 11, 12, m[10], m[11]);
                g(s, 2, 7, 8, 13, m[12], m[13]);
                g(s, 3, 4, 9, 14, m[14], m[15]);
                if (r < 6)
                {
                    std::array<uint32_t, 16> perm{};
                    for (size_t i = 0; i < 16; ++i)
                        perm[i] = m[kMsgPerm[i]];
                    m = perm;
                }
            }
            for (size_t i = 0; i < 8; ++i)
            {
                s[i] ^= s[i + 8];
                s[i + 8] ^= cv[i];
            }
            return s;
        }

        inline std::array<uint32_t, 8> hashSingleChunk(const std::array<uint32_t, 8> &keyWords,
                                                       std::span<const uint8_t> input,
                                                       uint8_t baseFlags) noexcept
        {
            std::array<uint32_t, 8> cv = keyWords;
            size_t offset = 0;
            size_t blocks = (input.size() + kBlockLen - 1) / kBlockLen;
            if (blocks == 0)
                blocks = 1;
            for (size_t b = 0; b < blocks; ++b)
            {
                std::array<uint8_t, 64> blk{};
                const size_t take = std::min(static_cast<size_t>(kBlockLen), input.size() - offset);
                if (take > 0)
                {
                    std::memcpy(blk.data(), input.data() + offset, take);
                }
                offset += take;
                uint8_t flags = baseFlags;
                if (b == 0)
                    flags |= kChunkStart;
                if (b + 1 == blocks)
                    flags |= kChunkEnd | kRoot;
                auto out = compress(cv, blk, static_cast<uint8_t>(take), 0, flags);
                for (size_t i = 0; i < 8; ++i)
                    cv[i] = out[i];
            }
            return cv;
        }

        /**
         * @brief BLAKE3 derive_key(context, keyMaterial) -> outKey (最多 64 字节)
         */
        inline bool deriveKey(std::string_view context, std::span<const uint8_t> keyMaterial,
                              std::span<uint8_t> outKey) noexcept
        {
            if (context.size() > kChunkLen || keyMaterial.size() > kChunkLen || outKey.size() > 64)
            {
                return false;
            }
            auto ctxCv = hashSingleChunk(
                kIv,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(context.data()), context.size()),
                kDeriveKeyContext);

            std::array<uint8_t, 64> blk{};
            const size_t take = std::min(static_cast<size_t>(kBlockLen), keyMaterial.size());
            if (take > 0)
                std::memcpy(blk.data(), keyMaterial.data(), take);
            auto words = compress(ctxCv, blk, static_cast<uint8_t>(take), 0,
                                  kDeriveKeyMaterial | kChunkStart | kChunkEnd | kRoot);
            for (size_t i = 0; i < outKey.size(); ++i)
            {
                outKey[i] = static_cast<uint8_t>((words[i / 4] >> ((i % 4) * 8)) & 0xffu);
            }
            return true;
        }
    } // namespace blake3

    [[nodiscard]] inline bool isSs2022Method(std::string_view method) noexcept
    {
        return method == "2022-blake3-aes-128-gcm" ||
               method == "2022-blake3-aes-256-gcm" ||
               method == "2022-blake3-chacha20-poly1305";
    }

    [[nodiscard]] inline cipher::AeadAlgorithm parseSs2022Cipher(std::string_view method) noexcept
    {
        if (method == "2022-blake3-aes-128-gcm")
            return cipher::AeadAlgorithm::AES_128_GCM;
        if (method == "2022-blake3-chacha20-poly1305")
            return cipher::AeadAlgorithm::CHACHA20_POLY1305;
        return cipher::AeadAlgorithm::AES_256_GCM;
    }

    /**
     * @brief 从 SIP022 Base64 PSK 派生会话子密钥: BLAKE3_derive_key("shadowsocks 2022 session subkey", psk || salt)
     */
    [[nodiscard]] inline bool deriveSessionSubkey(std::span<const uint8_t> psk, std::span<const uint8_t> salt,
                                                  std::span<uint8_t> subkeyOut)
    {
        std::vector<uint8_t> ikm;
        ikm.reserve(psk.size() + salt.size());
        ikm.insert(ikm.end(), psk.begin(), psk.end());
        ikm.insert(ikm.end(), salt.begin(), salt.end());
        return blake3::deriveKey(kSubkeyContext, ikm, subkeyOut);
    }

    [[nodiscard]] inline uint64_t currentUnixSeconds() noexcept
    {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
    }

    [[nodiscard]] inline bool validateTimestamp(uint64_t ts) noexcept
    {
        const uint64_t now = currentUnixSeconds();
        const uint64_t diff = (now >= ts) ? (now - ts) : (ts - now);
        return diff <= kMaxTimestampDriftSecs;
    }

} // namespace mynet::handler::ss2022
