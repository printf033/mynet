#pragma once

/**
 * @file handler/socks/socks5.hpp
 * @brief SOCKS5 代理协议入站状态机处理器 (HandlerInboundSocks5) 与出站协议处理器 (HandlerOutboundSocks5)（RFC 1928 /
 * RFC 1929）。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    /**
     * @brief SOCKS5 协议常量定义（RFC 1928 / RFC 1929）
     */
    namespace socks5
    {
        inline constexpr uint8_t kVersion = 0x05;
        inline constexpr uint8_t kSubnegotiationVersion = 0x01;

        // 认证方式 (Methods)
        inline constexpr uint8_t kMethodNoAuth = 0x00;
        inline constexpr uint8_t kMethodGssApi = 0x01;
        inline constexpr uint8_t kMethodUserPass = 0x02;
        inline constexpr uint8_t kMethodNoAcceptable = 0xFF;

        // 命令代码 (Commands)
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdBind = 0x02;
        inline constexpr uint8_t kCmdUdpAssociate = 0x03;

        // 响应状态码 (Reply Codes)
        inline constexpr uint8_t kRepSuccess = 0x00;
        inline constexpr uint8_t kRepGeneralFailure = 0x01;
        inline constexpr uint8_t kRepConnectionNotAllowed = 0x02;
        inline constexpr uint8_t kRepNetworkUnreachable = 0x03;
        inline constexpr uint8_t kRepHostUnreachable = 0x04;
        inline constexpr uint8_t kRepConnectionRefused = 0x05;
        inline constexpr uint8_t kRepTtlExpired = 0x06;
        inline constexpr uint8_t kRepCommandNotSupported = 0x07;
        inline constexpr uint8_t kRepAddressTypeNotSupported = 0x08;
    } // namespace socks5

    /**
     * @brief SOCKS5 会话状态
     */
    enum class Socks5Stage : uint8_t
    {
        METHOD_SELECT, ///< 等待客户端初始协商（方法列表）
        AUTH,          ///< 等待用户名密码认证 (RFC 1929)
        REQUEST,       ///< 等待客户端请求（目标地址与命令）
        STREAMING,     ///< 握手完成，处于数据透传/隧道转发中
        ERROR          ///< 协议解析错误或认证失败
    };





} // namespace mynet::handler
