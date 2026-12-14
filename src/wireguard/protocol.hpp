#pragma once

/**
 * @file wireguard/wireguard.hpp
 * @brief WireGuard (Noise_IKpsk2) 协议帧与端点状态机
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace mynet::handler
{

    namespace wireguard
    {
        inline constexpr uint8_t kMsgInitiation = 1;
        inline constexpr uint8_t kMsgResponse = 2;
        inline constexpr uint8_t kMsgCookieReply = 3;
        inline constexpr uint8_t kMsgTransportData = 4;
    } // namespace wireguard





} // namespace mynet::handler
