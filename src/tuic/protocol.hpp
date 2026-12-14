#pragma once

/**
 * @file handler/proxy/tuic.hpp
 * @brief TUIC (v5) 代理协议入站状态机处理器 (HandlerInboundTuic)。
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../encoding.hpp"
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

    namespace tuic
    {
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdPacket = 0x02;
        inline constexpr uint8_t kCmdHeartbeat = 0x03;

        inline constexpr uint8_t kRepSuccess = 0x00;
        inline constexpr uint8_t kRepAuthFailure = 0x01;
    } // namespace tuic



} // namespace mynet::handler
