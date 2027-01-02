#pragma once

#include "frame.hpp"
#include "hpack.hpp"
#include "common.hpp"
#include <algorithm>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace mynet::http2
{

    struct HeaderBlock
    {
        uint32_t streamId{0};
        bool endStream{false};
        std::string_view block{};
    };

    struct HeaderBlockParseError
    {
        STREAM_ERROR code{STREAM_ERROR::PROTOCOL_ERROR};
        std::string_view reason{};
    };

    [[nodiscard]] inline std::expected<std::string_view, HeaderBlockParseError>
    unframePaddedPayload(const FrameView &frame) noexcept
    {
        std::string_view body(frame.payload);
        if (!frame.hasFlag(::mynet::FrameFlags::kPadded))
        {
            return body;
        }
        if (body.empty()) [[unlikely]]
        {
            return std::unexpected(
                HeaderBlockParseError{STREAM_ERROR::PROTOCOL_ERROR, "PADDED with an empty payload"});
        }
        const size_t padding = static_cast<unsigned char>(body.front());
        body.remove_prefix(1);
        if (padding > body.size()) [[unlikely]]
        {
            return std::unexpected(HeaderBlockParseError{
                STREAM_ERROR::PROTOCOL_ERROR, "padding longer than the payload it is padding"});
        }
        body.remove_suffix(padding);
        return body;
    }

    class HeaderBlockParser
    {
    public:
        using Result = std::expected<std::optional<HeaderBlock>, HeaderBlockParseError>;

        [[nodiscard]] bool awaitingContinuation() const noexcept { return awaitingContinuation_; }
        [[nodiscard]] uint32_t streamId() const noexcept { return streamId_; }

        void reset() noexcept
        {
            awaitingContinuation_ = false;
            streamId_ = 0;
            endStream_ = false;
            continuationFrames_ = 0;
            emptyContinuationFrames_ = 0;
            completedFromBuffer_ = false;
            std::string().swap(block_);
        }

        [[nodiscard]] Result begin(const FrameView &frame)
        {
            if (frame.streamId == 0 || (frame.streamId % 2) == 0)
            {
                return std::unexpected(
                    HeaderBlockParseError{STREAM_ERROR::PROTOCOL_ERROR, "HEADERS on a stream the peer may not open"});
            }

            auto unframed = unframePaddedPayload(frame);
            if (!unframed)
            {
                return std::unexpected(unframed.error());
            }
            std::string_view block = *unframed;
            if (frame.hasFlag(::mynet::FrameFlags::kPriority))
            {
                if (block.size() < 5)
                {
                    return std::unexpected(HeaderBlockParseError{
                        STREAM_ERROR::PROTOCOL_ERROR, "HEADERS carries a priority field that is not 5 bytes"});
                }
                block.remove_prefix(5);
            }

            const bool endStream = frame.hasFlag(::mynet::FrameFlags::kEndStream);
            if (frame.hasFlag(::mynet::FrameFlags::kEndHeaders))
            {
                return std::optional<HeaderBlock>{HeaderBlock{frame.streamId, endStream, block}};
            }
            if (block.size() > kMaxHeaderBlockBytes)
            {
                return std::unexpected(HeaderBlockParseError{STREAM_ERROR::COMPRESSION_ERROR,
                                                             "header block exceeds the reassembly limit"});
            }

            awaitingContinuation_ = true;
            streamId_ = frame.streamId;
            endStream_ = endStream;
            continuationFrames_ = 0;
            emptyContinuationFrames_ = 0;
            block_.assign(block);
            return std::optional<HeaderBlock>{};
        }

        [[nodiscard]] Result continueWith(const FrameView &frame)
        {
            if (frame.type != FRAME_TYPE::CONTINUATION || frame.streamId != streamId_)
            {
                return std::unexpected(HeaderBlockParseError{
                    STREAM_ERROR::PROTOCOL_ERROR, "a frame arrived in the middle of a fragmented header block"});
            }
            if ((frame.flags & ~::mynet::FrameFlags::kEndHeaders) != 0)
            {
                return std::unexpected(
                    HeaderBlockParseError{STREAM_ERROR::PROTOCOL_ERROR, "CONTINUATION carries undefined flags"});
            }
            if (++continuationFrames_ > kMaxContinuationFrames)
            {
                return std::unexpected(HeaderBlockParseError{STREAM_ERROR::ENHANCE_YOUR_CALM,
                                                             "excessive CONTINUATION frames (continuation flood)"});
            }
            if (frame.payload.empty())
            {
                if (++emptyContinuationFrames_ > kMaxEmptyContinuationFrames)
                {
                    return std::unexpected(HeaderBlockParseError{
                        STREAM_ERROR::ENHANCE_YOUR_CALM, "excessive empty CONTINUATION frames (continuation flood)"});
                }
            }
            else
            {
                emptyContinuationFrames_ = 0;
            }

            if (block_.size() + frame.payload.size() > kMaxHeaderBlockBytes)
            {
                return std::unexpected(HeaderBlockParseError{STREAM_ERROR::COMPRESSION_ERROR,
                                                             "header block exceeds the reassembly limit"});
            }
            block_.append(frame.payload);
            if (!frame.hasFlag(::mynet::FrameFlags::kEndHeaders))
            {
                return std::optional<HeaderBlock>{};
            }

            awaitingContinuation_ = false;
            completedFromBuffer_ = true;
            return std::optional<HeaderBlock>{HeaderBlock{streamId_, endStream_, block_}};
        }

        void releaseCompletedBlock() noexcept
        {
            if (completedFromBuffer_)
            {
                completedFromBuffer_ = false;
                streamId_ = 0;
                endStream_ = false;
                continuationFrames_ = 0;
                emptyContinuationFrames_ = 0;
                std::string().swap(block_);
            }
        }

    private:
        static constexpr size_t kMaxHeaderBlockBytes = 4 * hpack::kMaxHeaderListBytes;
        static constexpr size_t kMaxContinuationFrames = 4096;
        static constexpr size_t kMaxEmptyContinuationFrames = 32;

        std::string block_{};
        uint32_t streamId_{0};
        bool endStream_{false};
        bool awaitingContinuation_{false};
        bool completedFromBuffer_{false};
        size_t continuationFrames_{0};
        size_t emptyContinuationFrames_{0};
    };

    class Http2Parser
    {
    public:
        static constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        void reset() noexcept
        {
            frameDecoder_.setMaxFrameSize(frame::kDefaultMaxFrameSize);
            headerBlockParser_.reset();
            prefaceConsumed_ = false;
        }

        void setMaxFrameSize(uint32_t size) noexcept { frameDecoder_.setMaxFrameSize(size); }

        [[nodiscard]] std::expected<bool, std::string_view> consumePreface(RequestBuffer &input)
        {
            if (prefaceConsumed_)
            {
                return true;
            }
            const size_t available = input.readableBytes();
            const size_t compare = std::min(available, kClientPreface.size());
            if (compare > 0 && std::string_view(input.readableBegin(), compare) != kClientPreface.substr(0, compare))
            {
                return std::unexpected("invalid HTTP/2 client connection preface");
            }
            if (available < kClientPreface.size())
            {
                return false;
            }
            input.retrieve(kClientPreface.size());
            prefaceConsumed_ = true;
            return true;
        }

        [[nodiscard]] std::expected<std::optional<FrameView>, FRAME_ERROR> nextFrame(RequestBuffer &input) const
        {
            return frameDecoder_.nextView(input);
        }

        [[nodiscard]] bool awaitingContinuation() const noexcept { return headerBlockParser_.awaitingContinuation(); }

        [[nodiscard]] HeaderBlockParser::Result beginHeaders(const FrameView &frame)
        {
            return headerBlockParser_.begin(frame);
        }

        [[nodiscard]] HeaderBlockParser::Result continueHeaders(const FrameView &frame)
        {
            return headerBlockParser_.continueWith(frame);
        }

        void releaseCompletedBlock() noexcept { headerBlockParser_.releaseCompletedBlock(); }

    private:
        FrameDecoder frameDecoder_{};
        HeaderBlockParser headerBlockParser_{};
        bool prefaceConsumed_{false};
    };

} // namespace mynet::http2
