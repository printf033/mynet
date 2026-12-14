#pragma once

/**
 * @file handler/proxy/hysteria2.hpp
 * @brief Hysteria 2 代理协议入站状态机处理器 (HandlerInboundHysteria2) 与出站协议处理器 (HandlerOutboundHysteria2)。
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

    namespace hysteria2
    {
        inline constexpr uint8_t kCmdTcp = 0x01;
        inline constexpr uint8_t kCmdUdp = 0x02;

        inline constexpr uint8_t kStatusOk = 0x00;
        inline constexpr uint8_t kStatusAuthFailed = 0x01;
    } // namespace hysteria2





} // namespace mynet::handler
