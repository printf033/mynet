#pragma once

/**
 * @file handler/proxy/shadowtls.hpp
 * @brief ShadowTLS (v1/v2/v3) 协议服务端状态机处理器。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../digest.hpp"
#include "../tls/fragmenter.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    enum class ShadowTlsVersion : uint8_t
    {
        V1 = 1,
        V2 = 2,
        V3 = 3
    };

    enum class ShadowTlsStage : uint8_t
    {
        INSPECT_CLIENT_HELLO, ///< 嗅探 TLS 握手 ClientHello 并校验 HMAC
        STREAMING,            ///< 判定完成，已进入 detour 或 fallback 零拷贝隧道
        ERROR                 ///< 协议格式畸变
    };



} // namespace mynet::handler
