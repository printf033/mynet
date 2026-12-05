#pragma once

#include "../connection.hpp"

namespace mynet::openai
{
    /**
     * @brief OpenAI 兼容协议专属流式连接会话实现
     *
     * 继承自统一的 Connection，与 vless::ConnectionVless / http::ConnectionHttp 对齐。
     */
    class ConnectionOpenAi : public Connection
    {
    public:
        using Connection::Connection;
    };

} // namespace mynet::openai
