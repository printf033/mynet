#pragma once

/**
 * @file common/handlers.hpp
 * @brief 示例程序共用的协议处理器。
 *
 * 两个引擎（Reactor / Proactor）的 tcp 与 udp 示例使用完全相同的处理器定义：
 * 传输引擎的差异只体现在递送字节的读写路径上，与处理器无关。把定义集中在此，
 * 避免四个示例文件各自复制一份，也能保证它们的行为严格一致。
 */

#include "connection.hpp"
#include "http/inbound.hpp"
#include <cstddef>

namespace mynet::example
{

    /**
     * @brief 流式回显处理器
     *
     * handle() 在用户态读取请求缓冲并推入响应队列完成字节流回显；
     * 内核 eBPF/splice 零拷贝旁路仅用于 Forwarder 双端桥接会话。
     */
    class SpliceEchoHandler : public Handler
    {
    public:

        void handle()
        {
            const size_t n = requestBytes();
            if (n == 0)
            {
                return;
            }
            if (!pushResponse(std::string_view(requestBegin(), n)))
            {
                LOG_WARN("SpliceEchoHandler: response queue full, echoing dropped");
            }
            requestClear();
        }

        void reset() noexcept override { Handler::reset(); }
    };

    /**
     * @brief 数据报回显处理器
     *
     * 业务协议级回显：在 onDatagram 中自主将接收到的报文通过 sendTo 推入外发队列。
     */
    class UdpEchoHandler : public Handler
    {
    public:
        static constexpr TransportType transport = TransportType::UDP;

        void onDatagram(const sockaddr_in &peer, const char *data, size_t n) noexcept override
        {
            if (data != nullptr && n > 0)
            {
                sendTo(peer, data, n);
            }
        }
    };

    class HttpEchoHandler : public handler::HandlerInboundHttp
    {
    public:
        HttpEchoHandler()
        {
            setRequestHandler(
                [](http::IncomingRequest request)
                {
                    http::ResponseHead head;
                    (void)request.response.begin(std::move(head));
                    request.body.setEvents({
                        .onBodyChunk =
                            [response = request.response](std::string_view chunk)
                        { (void)response.write(std::string(chunk)); },
                        .onComplete = [response = request.response] { (void)response.finish(); },
                    });
                });
        }
    };

} // namespace mynet::example
