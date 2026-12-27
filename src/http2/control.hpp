#pragma once

/**
 * @file http2/control.hpp
 * @brief HTTP/2 入站/出站共用的控制帧构造、SETTINGS 解析、PADDED 解包、Flood 防护与代理控制面。
 */

#include "frame.hpp"
#include "protocol.hpp"
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::http2
{

    struct ControlError
    {
        STREAM_ERROR code{STREAM_ERROR::PROTOCOL_ERROR};
        const char *reason{"HTTP/2 protocol error"};
    };

    struct PeerSettings
    {
        static constexpr uint32_t kDefaultHeaderTableSize = 4096;

        uint32_t headerTableSize{kDefaultHeaderTableSize};
        uint32_t initialWindowSize{settings::kInitialWindowSize};
        uint32_t maxFrameSize{frame::kDefaultMaxFrameSize};
        uint32_t maxConcurrentStreams{settings::kDefaultMaxStreams};
        size_t maxHeaderListSize{std::numeric_limits<size_t>::max()};

        void reset(uint32_t defaultMaxConcurrentStreams = settings::kDefaultMaxStreams) noexcept
        {
            headerTableSize = kDefaultHeaderTableSize;
            initialWindowSize = settings::kInitialWindowSize;
            maxFrameSize = frame::kDefaultMaxFrameSize;
            maxConcurrentStreams = defaultMaxConcurrentStreams;
            maxHeaderListSize = std::numeric_limits<size_t>::max();
        }
    };

    struct FloodGuard
    {
        static constexpr size_t kMaxConsecutiveResets = 100;
        static constexpr size_t kMaxUnackedPings = 64;
        static constexpr size_t kMaxUnackedSettings = 16;
        static constexpr size_t kMaxConsecutiveEmptyFrames = 32;
        static constexpr size_t kMaxConsecutiveWindowUpdates = 100;
        static constexpr size_t kMaxConsecutivePriorityFrames = 64;

        size_t consecutiveResets{0};
        size_t unackedPings{0};
        size_t unackedSettings{0};
        size_t consecutiveEmptyFrames{0};
        size_t consecutiveWindowUpdates{0};
        size_t consecutivePriorityFrames{0};

        void reset() noexcept
        {
            consecutiveResets = 0;
            unackedPings = 0;
            unackedSettings = 0;
            consecutiveEmptyFrames = 0;
            consecutiveWindowUpdates = 0;
            consecutivePriorityFrames = 0;
        }

        void onDataActivity() noexcept
        {
            consecutiveEmptyFrames = 0;
            consecutiveResets = 0;
            unackedPings = 0;
            unackedSettings = 0;
            consecutiveWindowUpdates = 0;
            consecutivePriorityFrames = 0;
        }

        [[nodiscard]] bool onSettings() noexcept { return ++unackedSettings <= kMaxUnackedSettings; }

        void onSettingsAck() noexcept
        {
            if (unackedSettings > 0)
            {
                --unackedSettings;
            }
        }

        [[nodiscard]] bool onPing() noexcept { return ++unackedPings <= kMaxUnackedPings; }

        void onPingAck() noexcept
        {
            if (unackedPings > 0)
            {
                --unackedPings;
            }
        }

        [[nodiscard]] bool onReset() noexcept { return ++consecutiveResets <= kMaxConsecutiveResets; }
        [[nodiscard]] bool onEmptyData() noexcept { return ++consecutiveEmptyFrames <= kMaxConsecutiveEmptyFrames; }
        [[nodiscard]] bool onWindowUpdate() noexcept
        {
            return ++consecutiveWindowUpdates <= kMaxConsecutiveWindowUpdates;
        }
        [[nodiscard]] bool onPriority() noexcept
        {
            return ++consecutivePriorityFrames <= kMaxConsecutivePriorityFrames;
        }
    };

    inline void appendSetting(std::string &out, uint16_t id, uint32_t value)
    {
        out.push_back(static_cast<char>((id >> 8) & 0xffu));
        out.push_back(static_cast<char>(id & 0xffu));
        frame::appendBigEndian32(out, value);
    }

    inline void appendSetting(std::string &out, SETTINGS_ID id, uint32_t value)
    {
        appendSetting(out, std::to_underlying(id), value);
    }

    inline void appendSettingsAck(std::string &out)
    {
        appendFrame(out, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = FrameFlags::kAck, .payload = {}});
    }

    inline void appendPingAck(std::string &out, std::string_view payload)
    {
        appendFrame(out, FrameView{.streamId = 0, .type = FRAME_TYPE::PING, .flags = FrameFlags::kAck, .payload = payload});
    }

    inline void appendWindowUpdate(std::string &out, uint32_t streamId, uint32_t increment)
    {
        std::string payload;
        payload.reserve(4);
        frame::appendBigEndian32(payload, increment & frame::kStreamIdMask);
        appendFrame(out, FrameView{.streamId = streamId, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = payload});
    }

    inline void appendResetStream(std::string &out, uint32_t streamId, STREAM_ERROR code)
    {
        std::string payload;
        payload.reserve(4);
        frame::appendBigEndian32(payload, static_cast<uint32_t>(std::to_underlying(code)));
        appendFrame(out, FrameView{.streamId = streamId, .type = FRAME_TYPE::RESET, .flags = 0, .payload = payload});
    }

    inline void appendGoaway(std::string &out, uint32_t lastStreamId, STREAM_ERROR code,
                             std::string_view debugData = {})
    {
        std::string payload;
        payload.reserve(8 + debugData.size());
        frame::appendBigEndian32(payload, lastStreamId & frame::kStreamIdMask);
        frame::appendBigEndian32(payload, static_cast<uint32_t>(std::to_underlying(code)));
        if (!debugData.empty())
        {
            payload.append(debugData);
        }
        appendFrame(out, FrameView{.streamId = 0, .type = FRAME_TYPE::GOAWAY, .flags = 0, .payload = payload});
    }

    [[nodiscard]] inline std::expected<std::string_view, ControlError> unframePaddedPayload(const FrameView &frame) noexcept
    {
        std::string_view body(frame.payload);
        if (frame.hasFlag(FrameFlags::kPadded))
        {
            if (body.empty()) [[unlikely]]
            {
                return std::unexpected(ControlError{STREAM_ERROR::PROTOCOL_ERROR, "PADDED with an empty payload"});
            }
            const size_t pad = static_cast<unsigned char>(body.front());
            body.remove_prefix(1);
            if (pad > body.size()) [[unlikely]]
            {
                return std::unexpected(
                    ControlError{STREAM_ERROR::PROTOCOL_ERROR, "padding longer than the payload it is padding"});
            }
            body.remove_suffix(pad);
        }
        return body;
    }

    /**
     * @brief 解析并校验 SETTINGS 帧。
     * @return std::nullopt 表示合法的 SETTINGS ACK；否则返回应用了新参数后的 PeerSettings 快照。
     */
    [[nodiscard]] inline std::expected<std::optional<PeerSettings>, ControlError>
    parseSettingsFrame(const FrameView &frame, const PeerSettings &current, bool isServer) noexcept
    {
        if (frame.streamId != 0) [[unlikely]]
        {
            return std::unexpected(ControlError{STREAM_ERROR::PROTOCOL_ERROR, "SETTINGS on a stream other than zero"});
        }
        if (frame.hasFlag(FrameFlags::kAck))
        {
            if (!frame.payload.empty()) [[unlikely]]
            {
                return std::unexpected(ControlError{STREAM_ERROR::PROTOCOL_ERROR, "SETTINGS ACK with a payload"});
            }
            return std::optional<PeerSettings>{std::nullopt};
        }
        if (frame.payload.size() % 6 != 0) [[unlikely]]
        {
            return std::unexpected(
                ControlError{STREAM_ERROR::PROTOCOL_ERROR, "SETTINGS payload is not a whole number of 6 byte entries"});
        }

        PeerSettings next = current;
        for (size_t off = 0; off + 6 <= frame.payload.size(); off += 6)
        {
            const auto *bytes = reinterpret_cast<const unsigned char *>(frame.payload.data() + off);
            const uint16_t id = static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
            const uint32_t value = frame::readBigEndian32(frame.payload.data() + off + 2);
            switch (id)
            {
            case std::to_underlying(SETTINGS_ID::HEADER_TABLE_SIZE):
                // RFC 9113 §6.5.2：对端宣告的是其解码器允许的动态表上限（约束本端编码器，
                // 不得用来修改本端 HpackDecoder 的上限）。
                next.headerTableSize = value;
                break;
            case std::to_underlying(SETTINGS_ID::ENABLE_PUSH):
                if ((isServer && value > 1u) || (!isServer && value != 0u)) [[unlikely]]
                {
                    return std::unexpected(
                        ControlError{STREAM_ERROR::PROTOCOL_ERROR, "invalid SETTINGS_ENABLE_PUSH value"});
                }
                break;
            case std::to_underlying(SETTINGS_ID::MAX_CONCURRENT_STREAMS):
                next.maxConcurrentStreams = value;
                break;
            case std::to_underlying(SETTINGS_ID::INITIAL_WINDOW_SIZE):
                if (value > frame::kStreamIdMask) [[unlikely]]
                {
                    return std::unexpected(
                        ControlError{STREAM_ERROR::FLOW_CONTROL_ERROR, "initial window size exceeds 2^31 - 1"});
                }
                next.initialWindowSize = value;
                break;
            case std::to_underlying(SETTINGS_ID::MAX_FRAME_SIZE):
                if (value < frame::kDefaultMaxFrameSize || value > 0x00ffffffu) [[unlikely]]
                {
                    return std::unexpected(
                        ControlError{STREAM_ERROR::PROTOCOL_ERROR, "invalid SETTINGS_MAX_FRAME_SIZE value"});
                }
                next.maxFrameSize = value;
                break;
            case std::to_underlying(SETTINGS_ID::MAX_HEADER_LIST_SIZE):
                next.maxHeaderListSize = static_cast<size_t>(value);
                break;
            default:
                break;
            }
        }
        return std::optional<PeerSettings>{next};
    }

    /**
     * @brief 入站/出站 CONNECT 代理模式共用的 HTTP/2 控制面状态机。
     */
    struct ProxyControlState
    {
        enum class ControlAction : uint8_t
        {
            CONTINUE,
            STREAM_RESET,
            GOAWAY_REFUSED,
            FATAL
        };

        struct ControlResult
        {
            ControlAction action{ControlAction::CONTINUE};
            ControlError error{};
            std::string wire{};
        };

        PeerSettings peerSettings{};
        FloodGuard flood{};
        int64_t connSendWindow{settings::kInitialWindowSize};
        int64_t streamSendWindow{settings::kInitialWindowSize};
        uint32_t activeStreamId{1};
        bool goawayReceived{false};
        bool isServer{false};

        void reset(bool server, uint32_t initialActiveStreamId = 1,
                   uint32_t defaultMaxConcurrentStreams = settings::kDefaultMaxStreams) noexcept
        {
            peerSettings.reset(defaultMaxConcurrentStreams);
            flood.reset();
            connSendWindow = settings::kInitialWindowSize;
            streamSendWindow = settings::kInitialWindowSize;
            activeStreamId = initialActiveStreamId;
            goawayReceived = false;
            isServer = server;
        }

        [[nodiscard]] static constexpr bool isControlFrame(FRAME_TYPE type) noexcept
        {
            return type == FRAME_TYPE::SETTINGS || type == FRAME_TYPE::PING || type == FRAME_TYPE::WINDOW_UPDATE ||
                   type == FRAME_TYPE::RESET || type == FRAME_TYPE::GOAWAY;
        }

        [[nodiscard]] ControlResult handleControlFrame(const FrameView &frame)
        {
            ControlResult res;
            switch (frame.type)
            {
            case FRAME_TYPE::SETTINGS:
            {
                auto parsed = parseSettingsFrame(frame, peerSettings, isServer);
                if (!parsed)
                {
                    res.action = ControlAction::FATAL;
                    res.error = parsed.error();
                    return res;
                }
                if (!parsed->has_value())
                {
                    flood.onSettingsAck();
                    return res;
                }
                if (!flood.onSettings())
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::ENHANCE_YOUR_CALM,
                                 "excessive SETTINGS frames without peer activity (settings flood)"};
                    return res;
                }
                const PeerSettings &next = **parsed;
                const int64_t delta =
                    static_cast<int64_t>(next.initialWindowSize) - static_cast<int64_t>(peerSettings.initialWindowSize);
                if (streamSendWindow + delta > static_cast<int64_t>(frame::kStreamIdMask))
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::FLOW_CONTROL_ERROR, "proxy stream window overflow after SETTINGS"};
                    return res;
                }
                streamSendWindow += delta;
                peerSettings = next;
                appendSettingsAck(res.wire);
                return res;
            }
            case FRAME_TYPE::PING:
                if (frame.streamId != 0 || frame.payload.size() != 8)
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::PROTOCOL_ERROR, "invalid proxy PING frame"};
                    return res;
                }
                if (frame.hasFlag(FrameFlags::kAck))
                {
                    flood.onPingAck();
                    return res;
                }
                if (!flood.onPing())
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::ENHANCE_YOUR_CALM,
                                 "excessive PING frames without peer activity (ping flood)"};
                    return res;
                }
                appendPingAck(res.wire, frame.payload);
                return res;
            case FRAME_TYPE::WINDOW_UPDATE:
            {
                if (frame.payload.size() != 4)
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::PROTOCOL_ERROR, "invalid proxy WINDOW_UPDATE frame"};
                    return res;
                }
                if (!flood.onWindowUpdate())
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::ENHANCE_YOUR_CALM,
                                 "excessive WINDOW_UPDATE frames (window update flood)"};
                    return res;
                }
                const uint32_t increment = frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask;
                if (increment == 0)
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::PROTOCOL_ERROR, "zero proxy WINDOW_UPDATE increment"};
                    return res;
                }
                int64_t *window = nullptr;
                if (frame.streamId == 0)
                {
                    window = &connSendWindow;
                }
                else if (frame.streamId == activeStreamId)
                {
                    window = &streamSendWindow;
                }
                else
                {
                    return res;
                }
                if (*window + static_cast<int64_t>(increment) > static_cast<int64_t>(frame::kStreamIdMask))
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::FLOW_CONTROL_ERROR, "proxy flow-control window overflow"};
                    return res;
                }
                *window += increment;
                return res;
            }
            case FRAME_TYPE::RESET:
                if (frame.streamId == 0 || frame.payload.size() != 4)
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::PROTOCOL_ERROR, "invalid proxy RST_STREAM frame"};
                    return res;
                }
                if (!flood.onReset())
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::ENHANCE_YOUR_CALM, "excessive RST_STREAM frames (rapid reset attack)"};
                    return res;
                }
                if (frame.streamId == activeStreamId)
                {
                    res.action = ControlAction::STREAM_RESET;
                }
                return res;
            case FRAME_TYPE::GOAWAY:
            {
                if (frame.streamId != 0 || frame.payload.size() < 8)
                {
                    res.action = ControlAction::FATAL;
                    res.error = {STREAM_ERROR::PROTOCOL_ERROR, "invalid proxy GOAWAY frame"};
                    return res;
                }
                goawayReceived = true;
                const uint32_t lastStreamId = frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask;
                if (activeStreamId > lastStreamId)
                {
                    res.action = ControlAction::GOAWAY_REFUSED;
                }
                return res;
            }
            default:
                return res;
            }
        }
    };

} // namespace mynet::http2
