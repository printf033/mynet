#pragma once

#include "../connection.hpp"
#include <cstdint>
#include <string_view>

namespace mynet::http3
{

    /**
     * @brief HTTP/3 基于 QUIC/UDP 的逻辑流连接会话实现
     *
     * 继承自统一的 ConnectionBase，将底层的 UDP 数据报连接与 QUIC 逻辑流无缝投影为统一的 Connection 会话。
     */
    class ConnectionHttp3 : public Connection
    {
    private:
        uint64_t streamId_{0};
        bool isDatagram_{true};

    public:
        ConnectionHttp3() noexcept : Connection(-1) {}

        explicit ConnectionHttp3(uint64_t streamId, int parentFd = -1)
            : Connection(parentFd), streamId_(streamId)
        {
        }

        [[nodiscard]] constexpr std::string_view version() const noexcept { return "HTTP/3"; }
        [[nodiscard]] inline uint64_t streamId() const noexcept { return streamId_; }
        inline void setStreamId(uint64_t id) noexcept { streamId_ = id; }
        [[nodiscard]] inline bool isDatagram() const noexcept { return isDatagram_; }
    };

} // namespace mynet::http3
