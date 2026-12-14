#pragma once

#include <cstdint>
#include <utility>

namespace mynet::http2
{

    enum class SETTINGS_ID : uint16_t
    {
        HEADER_TABLE_SIZE = 0x1,
        ENABLE_PUSH = 0x2,
        MAX_CONCURRENT_STREAMS = 0x3,
        INITIAL_WINDOW_SIZE = 0x4,
        MAX_FRAME_SIZE = 0x5,
        MAX_HEADER_LIST_SIZE = 0x6
    };

    namespace mux
    {
        inline constexpr uint32_t kInitialWindowSize = (64 << 10) - 1;
        inline constexpr uint32_t kDefaultMaxStreams = 128;
        inline constexpr uint16_t kSettingMaxConcurrentStreams =
            std::to_underlying(SETTINGS_ID::MAX_CONCURRENT_STREAMS);
        inline constexpr uint16_t kSettingInitialWindowSize = std::to_underlying(SETTINGS_ID::INITIAL_WINDOW_SIZE);
        inline constexpr uint16_t kSettingMaxFrameSize = std::to_underlying(SETTINGS_ID::MAX_FRAME_SIZE);
        inline constexpr uint16_t kSettingMaxHeaderListSize = std::to_underlying(SETTINGS_ID::MAX_HEADER_LIST_SIZE);
    } // namespace mux

    enum class STREAM_ERROR : uint8_t
    {
        NO_ERROR = 0x0,
        PROTOCOL_ERROR = 0x1,
        INTERNAL_ERROR = 0x2,
        FLOW_CONTROL_ERROR = 0x3,
        STREAM_CLOSED = 0x5,
        FRAME_SIZE_ERROR = 0x6,
        REFUSED_STREAM = 0x7,
        CANCEL = 0x8,
        COMPRESSION_ERROR = 0x9,
        ENHANCE_YOUR_CALM = 0xb
    };

} // namespace mynet::http2
