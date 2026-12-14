#pragma once

/**
 * @file anytls/anytls.hpp
 * @brief AnyTLS 协议状态机与帧编解码器 (基于 TLS 的抗特征填充复用协议)
 */

#include "../address.hpp"
#include "../connection.hpp"
#include "../digest.hpp"
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace mynet::handler
{

    namespace anytls
    {
        inline constexpr uint8_t kCmdWaste = 0x00;
        inline constexpr uint8_t kCmdSyn = 0x01;
        inline constexpr uint8_t kCmdPsh = 0x02;
        inline constexpr uint8_t kCmdFin = 0x03;
        inline constexpr uint8_t kCmdSettings = 0x04;
        inline constexpr uint8_t kCmdAlert = 0x05;
        inline constexpr uint8_t kCmdUpdatePaddingScheme = 0x06;
    } // namespace anytls





} // namespace mynet::handler
