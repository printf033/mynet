#pragma once

/**
 * @file tls/acme.hpp
 * @brief ACME v2 (RFC 8555) 自动化证书申请与质询响应器
 *
 * 提供 JWS (ES256 / P-256) 签名、Directory/Order 状态机、HTTP-01 密钥授权响应
 * 以及 TLS-ALPN-01 (`acme-tls/1`) 质询扩展与临时自签证书生成。
 */

#include "../digest.hpp"
#include "../encoding.hpp"
#include "../error.hpp"
#include <array>
#include <cstdint>
#include <mutex>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace mynet::tls::acme
{

    inline constexpr std::string_view kLetsEncryptDirectory =
        "https://acme-v02.api.letsencrypt.org/directory";
    inline constexpr std::string_view kLetsEncryptStagingDirectory =
        "https://acme-staging-v02.api.letsencrypt.org/directory";
    inline constexpr std::string_view kZeroSslDirectory =
        "https://acme.zerossl.com/v2/DV90";
    inline constexpr std::string_view kAcmeTlsAlpn = "acme-tls/1";

    struct AcmeConfig
    {
        bool enabled{false};
        std::vector<std::string> domains{};
        std::string email{};
        std::string directoryUrl{std::string(kLetsEncryptDirectory)};
        std::string dataDirectory{"/var/lib/mynet/acme"};
        std::string challengeType{"http-01"}; ///< "http-01" or "tls-alpn-01"
        uint16_t http01Port{80};
        uint16_t tlsAlpn01Port{443};
    };

    /**
     * @brief Base64url 无填充编码 (RFC 7515 / RFC 8555)
     */
    [[nodiscard]] inline std::string base64UrlEncode(std::span<const uint8_t> data)
    {
        std::string b64 = mynet::encoding::base64Encode(data);
        for (char &c : b64)
        {
            if (c == '+')
                c = '-';
            else if (c == '/')
                c = '_';
        }
        while (!b64.empty() && b64.back() == '=')
            b64.pop_back();
        return b64;
    }

    [[nodiscard]] inline std::string base64UrlEncode(std::string_view s)
    {
        return base64UrlEncode(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(s.data()), s.size()));
    }

    /**
     * @brief ACME 账户密钥对与 JWS ES256 签名器
     */
    class AccountKey
    {
    private:
        EVP_PKEY *pkey_{nullptr};

    public:
        AccountKey() = default;
        ~AccountKey() noexcept { reset(); }

        AccountKey(const AccountKey &) = delete;
        AccountKey &operator=(const AccountKey &) = delete;
        AccountKey(AccountKey &&other) noexcept : pkey_(other.pkey_) { other.pkey_ = nullptr; }
        AccountKey &operator=(AccountKey &&other) noexcept
        {
            if (this != &other)
            {
                reset();
                pkey_ = other.pkey_;
                other.pkey_ = nullptr;
            }
            return *this;
        }

        void reset() noexcept
        {
            if (pkey_ != nullptr)
            {
                EVP_PKEY_free(pkey_);
                pkey_ = nullptr;
            }
        }

        [[nodiscard]] Result<> generateP256() noexcept
        {
            reset();
            EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
            if (pctx == nullptr)
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
            if (EVP_PKEY_keygen_init(pctx) <= 0 ||
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
                EVP_PKEY_keygen(pctx, &pkey_) <= 0)
            {
                EVP_PKEY_CTX_free(pctx);
                reset();
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
            }
            EVP_PKEY_CTX_free(pctx);
            return {};
        }

        [[nodiscard]] bool isValid() const noexcept { return pkey_ != nullptr; }

        /**
         * @brief 计算 RFC 7638 JWK 指纹 (thumbprint = base64url(sha256(canonical_jwk)))
         */
        [[nodiscard]] std::optional<std::string> jwkThumbprint() const
        {
            auto jwkOpt = exportPublicJwk();
            if (!jwkOpt)
                return std::nullopt;
            auto hash = mynet::digest::sha256(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(jwkOpt->data()), jwkOpt->size()));
            if (!hash)
                return std::nullopt;
            return base64UrlEncode(*hash);
        }

        /**
         * @brief 导出规范顺序的 EC P-256 JWK JSON（可直接用于 JWK 指纹计算）
         */
        [[nodiscard]] std::optional<std::string> exportPublicJwk() const
        {
            if (pkey_ == nullptr)
                return std::nullopt;
            BIGNUM *x = nullptr;
            BIGNUM *y = nullptr;
            if (EVP_PKEY_get_bn_param(pkey_, "qx", &x) != 1 ||
                EVP_PKEY_get_bn_param(pkey_, "qy", &y) != 1)
            {
                if (x)
                    BN_free(x);
                if (y)
                    BN_free(y);
                return std::nullopt;
            }
            std::array<uint8_t, 32> xb{};
            std::array<uint8_t, 32> yb{};
            BN_bn2binpad(x, xb.data(), 32);
            BN_bn2binpad(y, yb.data(), 32);
            BN_free(x);
            BN_free(y);

            std::string jwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"";
            jwk += base64UrlEncode(xb);
            jwk += "\",\"y\":\"";
            jwk += base64UrlEncode(yb);
            jwk += "\"}";
            return jwk;
        }

        /**
         * @brief 使用 ES256 签名 JWS (protected_b64.payload_b64)
         */
        [[nodiscard]] std::optional<std::string> signJws(std::string_view protectedJson,
                                                         std::string_view payloadJson) const
        {
            if (pkey_ == nullptr)
                return std::nullopt;
            std::string protB64 = base64UrlEncode(protectedJson);
            std::string payB64 = payloadJson.empty() ? std::string{} : base64UrlEncode(payloadJson);
            std::string signingInput = protB64 + "." + payB64;

            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            if (mctx == nullptr)
                return std::nullopt;
            std::vector<uint8_t> derSig(128);
            size_t sigLen = derSig.size();
            bool ok = EVP_DigestSignInit(mctx, nullptr, EVP_sha256(), nullptr, pkey_) == 1 &&
                      EVP_DigestSign(mctx, derSig.data(), &sigLen,
                                     reinterpret_cast<const uint8_t *>(signingInput.data()),
                                     signingInput.size()) == 1;
            EVP_MD_CTX_free(mctx);
            if (!ok)
                return std::nullopt;
            derSig.resize(sigLen);

            const uint8_t *p = derSig.data();
            ECDSA_SIG *ecdsaSig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(derSig.size()));
            if (ecdsaSig == nullptr)
                return std::nullopt;
            const BIGNUM *r = nullptr;
            const BIGNUM *s = nullptr;
            ECDSA_SIG_get0(ecdsaSig, &r, &s);
            std::array<uint8_t, 64> rawSig{};
            BN_bn2binpad(r, rawSig.data(), 32);
            BN_bn2binpad(s, rawSig.data() + 32, 32);
            ECDSA_SIG_free(ecdsaSig);

            std::string jws = "{\"protected\":\"";
            jws += protB64;
            jws += "\",\"payload\":\"";
            jws += payB64;
            jws += "\",\"signature\":\"";
            jws += base64UrlEncode(rawSig);
            jws += "\"}";
            return jws;
        }
    };

    /**
     * @brief ACME HTTP-01 / TLS-ALPN-01 质询令牌管理器
     */
    class ChallengeManager
    {
    private:
        mutable std::mutex mutex_{};
        std::unordered_map<std::string, std::string> http01Tokens_{};
        std::unordered_map<std::string, std::string> tlsAlpn01Digests_{};

    public:
        void setHttp01Token(std::string token, std::string keyAuth)
        {
            std::lock_guard<std::mutex> lock(mutex_);
            http01Tokens_[std::move(token)] = std::move(keyAuth);
        }

        void removeHttp01Token(std::string_view token)
        {
            std::lock_guard<std::mutex> lock(mutex_);
            http01Tokens_.erase(std::string(token));
        }

        [[nodiscard]] std::optional<std::string> resolveHttp01Path(std::string_view requestPath) const
        {
            static constexpr std::string_view kPrefix = "/.well-known/acme-challenge/";
            if (!requestPath.starts_with(kPrefix))
                return std::nullopt;
            std::string token(requestPath.substr(kPrefix.size()));
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = http01Tokens_.find(token);
            if (it == http01Tokens_.end())
                return std::nullopt;
            return it->second;
        }

        void setTlsAlpn01KeyAuth(std::string domain, std::string_view keyAuth)
        {
            auto hash = mynet::digest::sha256(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(keyAuth.data()), keyAuth.size()));
            if (!hash)
                return;
            std::string hex;
            hex.reserve(64);
            static constexpr char kHex[] = "0123456789abcdef";
            for (uint8_t b : *hash)
            {
                hex.push_back(kHex[b >> 4]);
                hex.push_back(kHex[b & 0x0f]);
            }
            std::lock_guard<std::mutex> lock(mutex_);
            tlsAlpn01Digests_[std::move(domain)] = std::move(hex);
        }

        [[nodiscard]] std::optional<std::string> getTlsAlpn01Digest(std::string_view domain) const
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = tlsAlpn01Digests_.find(std::string(domain));
            if (it == tlsAlpn01Digests_.end())
                return std::nullopt;
            return it->second;
        }
    };

} // namespace mynet::tls::acme
