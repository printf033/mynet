#pragma once

/**
 * @file openvpn/openvpn.hpp
 * @brief OpenVPN TCP/UDP 控制与数据帧状态机 (P_CONTROL_HARD_RESET_V2 / P_DATA_V2)
 */

#include "../address.hpp"
#include "../connection.hpp"
#include <cstdint>
#include <string>

namespace mynet::handler
{

    namespace openvpn
    {
        inline constexpr uint8_t kOpControlHardResetClientV2 = 0x07;
        inline constexpr uint8_t kOpControlHardResetServerV2 = 0x08;
        inline constexpr uint8_t kOpDataV2 = 0x09;
    } // namespace openvpn





} // namespace mynet::handler
