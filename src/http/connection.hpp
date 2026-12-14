#pragma once

#include "../connection.hpp"
#include <string_view>

namespace mynet::http
{
    /**
     * @brief HTTP/1.x 专属流式连接会话实现
     *
     * 继承自统一的 ConnectionBase，在连接层管理 HTTP/1.x 会话流式传输与状态。
     */
    class ConnectionHttp : public Connection
    {
    public:
        using Connection::Connection;
        [[nodiscard]] constexpr std::string_view version() const noexcept { return "HTTP/1.1"; }
    };


} // namespace mynet::http
