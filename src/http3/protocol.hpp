#pragma once

#include <cstdint>
#include <string_view>

namespace mynet::http3
{
    /**
     * @brief RFC 9114 Section 7.2 HTTP/3 协议帧类型
     */
    enum class FRAME_TYPE : uint64_t
    {
        DATA = 0x00,
        HEADERS = 0x01,
        CANCEL_PUSH = 0x03,
        SETTINGS = 0x04,
        PUSH_PROMISE = 0x05,
        GOAWAY = 0x07,
        MAX_PUSH_ID = 0x0d
    };

    /**
     * @brief RFC 9114 Section 8.1 HTTP/3 协议错误码
     */
    enum class H3_ERROR : uint64_t
    {
        H3_NO_ERROR = 0x0100,
        H3_GENERAL_PROTOCOL_ERROR = 0x0101,
        H3_INTERNAL_ERROR = 0x0102,
        H3_STREAM_CREATION_ERROR = 0x0103,
        H3_CLOSED_CRITICAL_STREAM = 0x0104,
        H3_FRAME_UNEXPECTED = 0x0105,
        H3_FRAME_ERROR = 0x0106,
        H3_EXCESSIVE_LOAD = 0x0107,
        H3_ID_ERROR = 0x0108,
        H3_SETTINGS_ERROR = 0x0109,
        H3_MISSING_SETTINGS = 0x010a,
        H3_REQUEST_REJECTED = 0x010b,
        H3_REQUEST_CANCELLED = 0x010c,
        H3_REQUEST_INCOMPLETE = 0x010d,
        H3_MESSAGE_ERROR = 0x010e,
        H3_CONNECT_ERROR = 0x010f,
        H3_VERSION_FALLBACK = 0x0110
    };

    [[nodiscard]] constexpr std::string_view toString(H3_ERROR err) noexcept
    {
        switch (err)
        {
        case H3_ERROR::H3_NO_ERROR:
            return "no error";
        case H3_ERROR::H3_GENERAL_PROTOCOL_ERROR:
            return "general protocol error";
        case H3_ERROR::H3_INTERNAL_ERROR:
            return "internal error";
        case H3_ERROR::H3_STREAM_CREATION_ERROR:
            return "stream creation error";
        case H3_ERROR::H3_CLOSED_CRITICAL_STREAM:
            return "critical stream closed";
        case H3_ERROR::H3_FRAME_UNEXPECTED:
            return "unexpected frame received";
        case H3_ERROR::H3_FRAME_ERROR:
            return "frame syntax or semantic error";
        case H3_ERROR::H3_EXCESSIVE_LOAD:
            return "peer generating excessive load";
        case H3_ERROR::H3_ID_ERROR:
            return "stream or push id error";
        case H3_ERROR::H3_SETTINGS_ERROR:
            return "settings error";
        case H3_ERROR::H3_MISSING_SETTINGS:
            return "mandatory settings frame missing";
        case H3_ERROR::H3_REQUEST_REJECTED:
            return "request rejected before processing";
        case H3_ERROR::H3_REQUEST_CANCELLED:
            return "request cancelled";
        case H3_ERROR::H3_REQUEST_INCOMPLETE:
            return "request stream terminated prematurely";
        case H3_ERROR::H3_MESSAGE_ERROR:
            return "malformed request or response message";
        case H3_ERROR::H3_CONNECT_ERROR:
            return "connect stream error";
        case H3_ERROR::H3_VERSION_FALLBACK:
            return "downgrade to earlier http version requested";
        }
        return "unknown http/3 error";
    }

    namespace settings
    {
        inline constexpr uint64_t kQpackMaxTableCapacity = 0x01;
        inline constexpr uint64_t kMaxFieldSectionSize = 0x06;
        inline constexpr uint64_t kQpackBlockedStreams = 0x07;
    } // namespace settings

    /**
     * @brief RFC 9114 Section 7.2.8: 保留 Grease 帧类型判别 (0x1f * N + 0x21)
     */
    [[nodiscard]] constexpr bool isReservedGreaseFrame(uint64_t type) noexcept
    {
        return (type >= 0x21) && ((type - 0x21) % 0x1f == 0);
    }
} // namespace mynet::http3
