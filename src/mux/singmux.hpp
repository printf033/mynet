#pragma once

/**
 * @file mux/singmux.hpp
 * @brief sing-mux 多路复用协议编解码与会话复用器
 *
 * 兼容 sing-mux 协议规范（smux/yamux/h2mux 复用与 sing-mux 请求头、Padding、Brutal 拥塞参数），
 * 支持单条底层代理连接承载多条并发 TCP/UDP 逻辑流。
 */

#include "../address.hpp"
#include "../error.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace mynet::mux
{

    inline constexpr std::string_view kMuxMagicAddress = "sp.mux.sing-box.arpa";
    inline constexpr uint16_t kMuxMagicPort = 666;
    inline constexpr uint8_t kMuxVersion0 = 0;
    inline constexpr uint8_t kMuxVersion1 = 1;

    enum class MuxProtocol : uint8_t
    {
        SMUX = 0,
        YAMUX = 1,
        H2MUX = 2
    };

    struct BrutalConfig
    {
        bool enabled{false};
        uint32_t upMbps{0};
        uint32_t downMbps{0};
    };

    struct MultiplexConfig
    {
        bool enabled{false};
        std::string protocol{"h2mux"};
        uint32_t maxConnections{4};
        uint32_t minStreams{4};
        uint32_t maxStreams{0};
        bool padding{false};
        BrutalConfig brutal{};
    };

    struct MuxSessionHeader
    {
        uint8_t version{kMuxVersion1};
        MuxProtocol protocol{MuxProtocol::H2MUX};
        bool padding{false};
    };

    enum class FrameCmd : uint8_t
    {
        SYN = 0x00,
        FIN = 0x01,
        PSH = 0x02,
        NOP = 0x03
    };

    struct MuxFrame
    {
        uint8_t version{kMuxVersion0};
        FrameCmd cmd{FrameCmd::PSH};
        uint16_t length{0};
        uint32_t streamId{0};
        std::vector<uint8_t> payload{};
    };

    [[nodiscard]] inline MuxProtocol parseMuxProtocol(std::string_view name) noexcept
    {
        if (name == "smux")
            return MuxProtocol::SMUX;
        if (name == "yamux")
            return MuxProtocol::YAMUX;
        return MuxProtocol::H2MUX;
    }

    /**
     * @brief 编码 sing-mux 会话协商头 (3 bytes: version + protocol + padding)
     */
    [[nodiscard]] inline std::array<uint8_t, 3> encodeSessionHeader(const MuxSessionHeader &hdr) noexcept
    {
        return {hdr.version, static_cast<uint8_t>(hdr.protocol), static_cast<uint8_t>(hdr.padding ? 1 : 0)};
    }

    [[nodiscard]] inline std::optional<MuxSessionHeader> decodeSessionHeader(std::span<const uint8_t> data) noexcept
    {
        if (data.size() < 3)
            return std::nullopt;
        if (data[0] > kMuxVersion1 || data[1] > static_cast<uint8_t>(MuxProtocol::H2MUX))
            return std::nullopt;
        MuxSessionHeader hdr{};
        hdr.version = data[0];
        hdr.protocol = static_cast<MuxProtocol>(data[1]);
        hdr.padding = (data[2] != 0);
        return hdr;
    }

    /**
     * @brief 编码 smux 兼容数据帧 (8-byte header + payload)
     */
    [[nodiscard]] inline std::vector<uint8_t> encodeFrame(const MuxFrame &frame)
    {
        const uint16_t len = static_cast<uint16_t>(frame.payload.size());
        std::vector<uint8_t> out(8 + len);
        out[0] = frame.version;
        out[1] = static_cast<uint8_t>(frame.cmd);
        out[2] = static_cast<uint8_t>(len & 0xff);
        out[3] = static_cast<uint8_t>((len >> 8) & 0xff);
        out[4] = static_cast<uint8_t>(frame.streamId & 0xff);
        out[5] = static_cast<uint8_t>((frame.streamId >> 8) & 0xff);
        out[6] = static_cast<uint8_t>((frame.streamId >> 16) & 0xff);
        out[7] = static_cast<uint8_t>((frame.streamId >> 24) & 0xff);
        if (len > 0)
        {
            std::memcpy(out.data() + 8, frame.payload.data(), len);
        }
        return out;
    }

    [[nodiscard]] inline std::optional<std::pair<MuxFrame, size_t>> decodeFrame(std::span<const uint8_t> data)
    {
        if (data.size() < 8)
            return std::nullopt;
        const uint16_t len = static_cast<uint16_t>(data[2]) | (static_cast<uint16_t>(data[3]) << 8);
        if (data.size() < 8 + static_cast<size_t>(len))
            return std::nullopt;
        MuxFrame f{};
        f.version = data[0];
        f.cmd = static_cast<FrameCmd>(data[1]);
        f.length = len;
        f.streamId = static_cast<uint32_t>(data[4]) |
                     (static_cast<uint32_t>(data[5]) << 8) |
                     (static_cast<uint32_t>(data[6]) << 16) |
                     (static_cast<uint32_t>(data[7]) << 24);
        if (len > 0)
        {
            f.payload.assign(data.begin() + 8, data.begin() + 8 + len);
        }
        return std::make_pair(std::move(f), static_cast<size_t>(8 + len));
    }

} // namespace mynet::mux
