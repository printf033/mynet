#pragma once

/**
 * @file handler/proxy/vless.hpp
 * @brief VLESS (v0) 代理协议入站状态机处理器 (HandlerInboundVless) 与出站协议处理器 (HandlerOutboundVless)。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../encoding.hpp"
#include "reality.hpp"
#include "vision.hpp"
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    namespace vless
    {
        inline constexpr uint8_t kVersion = 0x00;

        inline constexpr uint8_t kCmdTcp = 0x01;
        inline constexpr uint8_t kCmdUdp = 0x02;
        inline constexpr uint8_t kCmdMux = 0x03;
    } // namespace vless





} // namespace mynet::handler
