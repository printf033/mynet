#pragma once

/**
 * @file handler/proxy/snell.hpp
 * @brief Snell 代理协议入站状态机处理器 (HandlerInboundSnell)。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace mynet::handler
{

    namespace snell
    {
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdPing = 0x00;
    } // namespace snell



} // namespace mynet::handler
