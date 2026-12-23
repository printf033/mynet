#pragma once

#include "../http/common.hpp"
#include "frame.hpp"
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

namespace mynet::http2
{

    /**
     * @brief HTTP/2 帧序列化器（与 http::HttpSerializer<HTTP_MODE> 对称）
     */
    template <http::HTTP_MODE Mode>
    class Http2Serializer
    {
    public:
        static void appendHeaderBlock(std::string &out, uint32_t streamId, std::string_view block, bool endStream,
                                      uint32_t maxFrameSize)
        {
            const size_t limit = std::max<size_t>(1, maxFrameSize);
            size_t offset = 0;
            do
            {
                const size_t chunk = std::min(limit, block.size() - offset);
                const bool last = offset + chunk == block.size();
                FrameView frame{
                    .streamId = streamId,
                    .type = offset == 0 ? FRAME_TYPE::HEADERS : FRAME_TYPE::CONTINUATION,
                    .flags = static_cast<uint8_t>((last ? ::mynet::FrameFlags::kEndHeaders : 0) |
                                                  ((offset == 0 && endStream) ? ::mynet::FrameFlags::kEndStream : 0)),
                    .payload = block.substr(offset, chunk)};
                appendFrame(out, frame);
                offset += chunk;
            } while (offset < block.size());
        }

        static void appendData(std::string &out, uint32_t streamId, std::string_view data, bool endStream = false)
        {
            FrameView frame{.streamId = streamId,
                            .type = FRAME_TYPE::DATA,
                            .flags = static_cast<uint8_t>(endStream ? ::mynet::FrameFlags::kEndStream : 0),
                            .payload = data};
            appendFrame(out, frame);
        }
    };

    using RequestSerializer = Http2Serializer<http::HTTP_MODE::REQUEST>;
    using ResponseSerializer = Http2Serializer<http::HTTP_MODE::RESPONSE>;

} // namespace mynet::http2
