#pragma once

/**
 * @file handler/proxy/trojan.hpp
 * @brief Trojan 代理协议入站状态机处理器 (HandlerInboundTrojan) 与出站协议处理器 (HandlerOutboundTrojan)。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../digest.hpp"
#include "../encoding.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    namespace trojan
    {
        inline constexpr size_t kKeyLength = 56; ///< SHA-224 十六进制文本长度
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdUdp = 0x03;
        inline constexpr uint8_t kCmdMux = 0x7F;
    } // namespace trojan





} // namespace mynet::handler
