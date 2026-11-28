#pragma once

/**
 * @file tls/utls.hpp
 * @brief uTLS 客户端 TLS 指纹模拟配置与 OpenSSL 调优器
 *
 * 支持主流浏览器与客户端指纹配置（chrome, firefox, safari, ios, edge, android, random），
 * 通过 OpenSSL SSL_CTX / SSL 接口精准配置密码套件顺序、TLS 1.3 套件、椭圆曲线组、
 * 签名算法与 ALPN 偏好，提升抗指纹识别能力。
 */

#include "../error.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::tls::utls
{

    enum class Fingerprint : uint8_t
    {
        NONE = 0,
        CHROME = 1,
        FIREFOX = 2,
        SAFARI = 3,
        IOS = 4,
        EDGE = 5,
        ANDROID = 6,
        RANDOM = 7
    };

    struct FingerprintProfile
    {
        Fingerprint id{Fingerprint::CHROME};
        std::string_view name{"chrome"};
        std::string_view tls13Ciphersuites{};
        std::string_view tls12Ciphers{};
        std::string_view groups{};
        std::string_view sigalgs{};
        std::string_view defaultAlpn{"h2,http/1.1"};
        bool grease{true};
    };

    inline constexpr FingerprintProfile kChromeProfile{
        Fingerprint::CHROME,
        "chrome",
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        "X25519:P-256:P-384",
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:"
        "rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        "h2,http/1.1",
        true};

    inline constexpr FingerprintProfile kFirefoxProfile{
        Fingerprint::FIREFOX,
        "firefox",
        "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
        "X25519:P-256:P-384:P-521",
        "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:"
        "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
        "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
        "h2,http/1.1",
        false};

    inline constexpr FingerprintProfile kSafariProfile{
        Fingerprint::SAFARI,
        "safari",
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305",
        "X25519:P-256:P-384:P-521",
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:"
        "rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        "h2,http/1.1",
        true};

    [[nodiscard]] inline Fingerprint parseFingerprint(std::string_view name) noexcept
    {
        if (name.empty())
            return Fingerprint::NONE;
        std::string lower;
        lower.reserve(name.size());
        for (char c : name)
            lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));

        if (lower == "chrome" || lower == "chrome_auto")
            return Fingerprint::CHROME;
        if (lower == "firefox" || lower == "firefox_auto")
            return Fingerprint::FIREFOX;
        if (lower == "safari" || lower == "safari_auto")
            return Fingerprint::SAFARI;
        if (lower == "ios")
            return Fingerprint::IOS;
        if (lower == "edge")
            return Fingerprint::EDGE;
        if (lower == "android")
            return Fingerprint::ANDROID;
        if (lower == "random" || lower == "randomized")
            return Fingerprint::RANDOM;
        return Fingerprint::CHROME;
    }

    [[nodiscard]] inline const FingerprintProfile &getProfile(Fingerprint fp) noexcept
    {
        if (fp == Fingerprint::RANDOM)
        {
            uint8_t rnd = 0;
            if (RAND_bytes(&rnd, 1) == 1)
            {
                constexpr std::array<Fingerprint, 3> kChoices{
                    Fingerprint::CHROME, Fingerprint::FIREFOX, Fingerprint::SAFARI};
                fp = kChoices[rnd % kChoices.size()];
            }
            else
            {
                fp = Fingerprint::CHROME;
            }
        }
        switch (fp)
        {
        case Fingerprint::FIREFOX:
            return kFirefoxProfile;
        case Fingerprint::SAFARI:
        case Fingerprint::IOS:
            return kSafariProfile;
        case Fingerprint::CHROME:
        case Fingerprint::EDGE:
        case Fingerprint::ANDROID:
        default:
            return kChromeProfile;
        }
    }

    /**
     * @brief 将 uTLS 指纹配置应用到 OpenSSL SSL_CTX
     */
    [[nodiscard]] inline Result<> applyToContext(SSL_CTX *ctx, Fingerprint fp) noexcept
    {
        if (ctx == nullptr)
            return std::unexpected(ERR::SSL_CONFIG_FAILED);
        if (fp == Fingerprint::NONE)
            return {};

        const auto &prof = getProfile(fp);
        if (!prof.tls13Ciphersuites.empty())
        {
            std::string s(prof.tls13Ciphersuites);
            if (SSL_CTX_set_ciphersuites(ctx, s.c_str()) != 1)
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        if (!prof.tls12Ciphers.empty())
        {
            std::string s(prof.tls12Ciphers);
            if (SSL_CTX_set_cipher_list(ctx, s.c_str()) != 1)
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        if (!prof.groups.empty())
        {
            std::string s(prof.groups);
            if (SSL_CTX_set1_groups_list(ctx, s.c_str()) != 1)
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        if (!prof.sigalgs.empty())
        {
            std::string s(prof.sigalgs);
            if (SSL_CTX_set1_sigalgs_list(ctx, s.c_str()) != 1)
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
        }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        return {};
    }

} // namespace mynet::tls::utls
