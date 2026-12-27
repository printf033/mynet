#pragma once

#include "../quic/varint.hpp"
#include "protocol.hpp"
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

namespace mynet::http3
{
    /**
     * @brief RFC 9114 Section 7.2.4 HTTP/3 SETTINGS 帧参数实体
     */
    struct Settings
    {
        uint64_t maxFieldSectionSize = 65536; // 默认 64 KiB
        uint64_t qpackMaxTableCapacity = 0;   // 默认关闭动态表
        uint64_t qpackBlockedStreams = 0;

        /**
         * @brief 将设置项编码为 SETTINGS 帧载荷。
         */
        void encode(std::string &out) const
        {
            quic::appendVarint(out, settings::kMaxFieldSectionSize);
            quic::appendVarint(out, maxFieldSectionSize);
            quic::appendVarint(out, settings::kQpackMaxTableCapacity);
            quic::appendVarint(out, qpackMaxTableCapacity);
            quic::appendVarint(out, settings::kQpackBlockedStreams);
            quic::appendVarint(out, qpackBlockedStreams);
        }

        /**
         * @brief 从 SETTINGS 帧载荷解析设置项；未知设置项按 RFC 9114 忽略。
         */
        [[nodiscard]] static std::expected<Settings, H3_ERROR> decode(std::string_view payload)
        {
            Settings result;
            const auto *ptr = reinterpret_cast<const uint8_t *>(payload.data());
            size_t rem = payload.size();

            while (rem > 0)
            {
                auto id = quic::readVarint(ptr, rem);
                if (!id)
                {
                    return std::unexpected(H3_ERROR::H3_SETTINGS_ERROR);
                }
                auto value = quic::readVarint(ptr, rem);
                if (!value)
                {
                    return std::unexpected(H3_ERROR::H3_SETTINGS_ERROR);
                }

                switch (*id)
                {
                case settings::kMaxFieldSectionSize:
                    result.maxFieldSectionSize = *value;
                    break;
                case settings::kQpackMaxTableCapacity:
                    result.qpackMaxTableCapacity = *value;
                    break;
                case settings::kQpackBlockedStreams:
                    result.qpackBlockedStreams = *value;
                    break;
                default:
                    break;
                }
            }
            return result;
        }
    };
} // namespace mynet::http3
