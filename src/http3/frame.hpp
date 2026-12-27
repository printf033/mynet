#pragma once

/**
 * @file http3/frame.hpp
 * @brief RFC 9114 HTTP/3 标准协议帧结构、序列化与解码器。
 */

#include "../quic/varint.hpp"
#include "http/common.hpp"
#include "protocol.hpp"
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{
    namespace http3
    {
        using quic::appendVarint;
        using quic::decodeVarint;
        using quic::readVarint;
        using quic::VARINT_ERROR;
        using quic::varintLength;
        using quic::varintLengthFromPrefix;
        /**
         * @brief HTTP/3 协议帧解码错误枚举
         */
        enum class FRAME_DECODE_ERROR : uint8_t
        {
            FRAME_TOO_LARGE = 0,
            INVALID_VARINT = 1
        };

        [[nodiscard]] constexpr std::string_view toString(FRAME_DECODE_ERROR err) noexcept
        {
            switch (err)
            {
            case FRAME_DECODE_ERROR::FRAME_TOO_LARGE:
                return "frame payload exceeds the configured maximum frame size";
            case FRAME_DECODE_ERROR::INVALID_VARINT:
                return "invalid or truncated variable-length integer in frame header";
            }
            return "unknown frame decode error";
        }

        struct Frame;

        /**
         * @brief HTTP/3 标准协议帧零拷贝视图结构体
         *
         * 载荷使用 std::string_view 直接切片底层接收缓冲区或常量存储，彻底消除帧解析时的堆内存分配。
         */
        struct FrameView
        {
            uint64_t type = 0;
            std::string_view payload{};

            [[nodiscard]] inline operator Frame() const;
        };

        /**
         * @brief HTTP/3 协议帧实体
         */
        struct Frame
        {
            uint64_t type = 0;
            std::string payload{};

            [[nodiscard]] inline FrameView view() const noexcept { return FrameView{.type = type, .payload = payload}; }
        };

        inline FrameView::operator Frame() const
        {
            return Frame{.type = type, .payload = std::string(payload)};
        }

        /**
         * @brief 按照 RFC 9114 格式将帧类型与载荷序列化追加至输出缓冲区
         *
         * @param out 待追加的目标字符串缓冲区
         * @param type 帧类型（varint）
         * @param payload 帧载荷二进制数据
         */
        inline void appendFrame(std::string &out, uint64_t type, std::string_view payload)
        {
            const size_t needed = varintLength(type) + varintLength(payload.size()) + payload.size();
            out.reserve(out.size() + needed);
            appendVarint(out, type);
            appendVarint(out, payload.size());
            out.append(payload);
        }

        inline void appendFrame(std::string &out, const FrameView &fv)
        {
            appendFrame(out, fv.type, fv.payload);
        }

        inline void appendFrame(std::string &out, const Frame &f)
        {
            appendFrame(out, f.type, f.payload);
        }

        /**
         * @brief 无状态 HTTP/3 协议分帧解码器
         */
        class FrameDecoder
        {
        public:
            FrameDecoder() noexcept = default;

            inline void setMaxFrameSize(uint64_t n) noexcept { maxFrameSize_ = (n == 0) ? (16ULL << 20) : n; }
            [[nodiscard]] inline uint64_t maxFrameSize() const noexcept { return maxFrameSize_; }

            /**
             * @brief 从输入缓冲区零拷贝解析提取下一个完整 HTTP/3 协议帧视图
             *
             * @param in 输入数据缓冲区
             * @return 成功且有完整帧返回 FrameView；数据不足返回 nullopt；解析超限或破损返回错误码
             */
            [[nodiscard]] inline std::expected<std::optional<FrameView>, FRAME_DECODE_ERROR>
            nextView(RequestBuffer &in) const
            {
                const size_t available = in.readableBytes();
                if (available == 0) [[unlikely]]
                {
                    return std::optional<FrameView>{};
                }

                const auto *base = reinterpret_cast<const uint8_t *>(in.readableBegin());
                const uint8_t *ptr = base;
                size_t rem = available;

                // 1. 解码帧类型
                auto typeRes = readVarint(ptr, rem);
                if (!typeRes)
                {
                    if (typeRes.error() == VARINT_ERROR::INSUFFICIENT_BYTES)
                    {
                        return std::optional<FrameView>{};
                    }
                    return std::unexpected(FRAME_DECODE_ERROR::INVALID_VARINT);
                }

                // 2. 解码帧长度
                auto lenRes = readVarint(ptr, rem);
                if (!lenRes)
                {
                    if (lenRes.error() == VARINT_ERROR::INSUFFICIENT_BYTES)
                    {
                        return std::optional<FrameView>{};
                    }
                    return std::unexpected(FRAME_DECODE_ERROR::INVALID_VARINT);
                }

                const uint64_t length = *lenRes;
                if (length > maxFrameSize_) [[unlikely]]
                {
                    return std::unexpected(FRAME_DECODE_ERROR::FRAME_TOO_LARGE);
                }

                if (rem < length)
                {
                    // 载荷尚未完整到达，保持只读游标不推进
                    return std::optional<FrameView>{};
                }

                FrameView fv;
                fv.type = *typeRes;
                fv.payload = std::string_view(reinterpret_cast<const char *>(ptr), static_cast<size_t>(length));

                const size_t consumed = static_cast<size_t>((ptr - base)) + static_cast<size_t>(length);
                in.retrieveNoCompact(consumed);

                return std::optional<FrameView>{fv};
            }

            /**
             * @brief 从输入缓冲区解析提取下一个完整 HTTP/3 协议帧（实体拷贝）
             *
             * @param in 输入数据缓冲区
             * @return 成功且有完整帧返回 Frame；数据不足返回 nullopt；解析超限或破损返回错误码
             */
            [[nodiscard]] inline std::expected<std::optional<Frame>, FRAME_DECODE_ERROR> next(RequestBuffer &in) const
            {
                auto viewRes = nextView(in);
                if (!viewRes)
                {
                    return std::unexpected(viewRes.error());
                }
                if (!viewRes->has_value())
                {
                    return std::optional<Frame>{};
                }
                return std::optional<Frame>{Frame(**viewRes)};
            }

        private:
            uint64_t maxFrameSize_ = 16ULL << 20; // 默认最大 16 MiB
        };

    } // namespace http3
} // namespace mynet
