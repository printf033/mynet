#pragma once

/**
 * @file handler/socks/socks4.hpp
 * @brief SOCKS4 / SOCKS4a 代理协议服务端状态机处理器。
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

    namespace socks4
    {
        inline constexpr uint8_t kVersion = 0x04;
        inline constexpr uint8_t kReplyVersion = 0x00;

        // 命令代码 (Commands)
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdBind = 0x02;

        // 响应状态码 (Reply Codes)
        inline constexpr uint8_t kRepSuccess = 0x5A;       ///< 90: 请求已允许
        inline constexpr uint8_t kRepRejected = 0x5B;      ///< 91: 请求被拒绝或失败
        inline constexpr uint8_t kRepIdentdFailed = 0x5C;  ///< 92: 连接 identd 失败
        inline constexpr uint8_t kRepIdentdDiffers = 0x5D; ///< 93: identd 用户名不匹配
    } // namespace socks4

    /**
     * @brief SOCKS4 会话状态
     */
    enum class Socks4Stage : uint8_t
    {
        REQUEST,   ///< 等待解析 SOCKS4/SOCKS4a 连接请求包
        STREAMING, ///< 握手完成，处于数据透传/隧道转发中
        ERROR      ///< 协议解析错误或认证失败
    };



} // namespace mynet::handler
