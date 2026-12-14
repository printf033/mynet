#pragma once

#include "../connection.hpp"
#include <cstdint>
#include <string_view>

namespace mynet::http2
{

    /**
     * @brief HTTP/2 多路复用逻辑流连接会话实现
     *
     * 继承自统一的 ConnectionBase，管理单一逻辑流在物理 TCP 连接上的多路复用映射。
     */
    class ConnectionHttp2 : public Connection
    {
    private:
        uint32_t streamId_{0};
        uint32_t windowSize_{65535};

    public:
        ConnectionHttp2() noexcept : Connection(-1) {}

        explicit ConnectionHttp2(uint32_t streamId, int parentFd = -1)
            : Connection(parentFd), streamId_(streamId)
        {
        }

        [[nodiscard]] constexpr std::string_view version() const noexcept { return "HTTP/2"; }
        [[nodiscard]] inline uint32_t streamId() const noexcept { return streamId_; }
        inline void setStreamId(uint32_t id) noexcept { streamId_ = id; }
        [[nodiscard]] inline uint32_t windowSize() const noexcept { return windowSize_; }
        inline void updateWindow(int32_t delta) noexcept { windowSize_ += delta; }
    };

} // namespace mynet::http2
