#pragma once

/**
 * @file common/http2.hpp
 * @brief HTTP/2 示例共用的流处理器：把每条流的请求体原样作为 200 响应返回。
 *
 * HandlerInboundHttp2 只负责分帧、流控与 HPACK；HTTP 语义（这里是"回显请求体"）
 * 属于应用层。该处理器因此：
 * - 保留请求体在其 per-stream 的 RequestBuffer 中，不在 DATA 帧到达时回显；
 * - 在 END_STREAM（请求体完整）后用 sendResponse 发出 :status 200 与请求体。
 *
 * 这样 `curl --http2-prior-knowledge`、`nghttp` 等标准客户端可以完成
 * 一次真正的 HTTP/2 请求/响应，而不是面对裸 DATA 帧。
 */

#include "config/log.hpp"
#include "connection.hpp"
#include "http2/inbound.hpp"
#include <cstdint>
#include <string_view>
#include <vector>

namespace mynet::example
{
    /**
     * @brief 保留请求体供 HTTP/2 上层处理的流处理器
     *
     * HandlerConnection::handle() 默认无操作，因此请求体留在缓冲区中，
     * 由 onStreamEnd 统一处理。
     */
    class Http2BufferedHandler : public Handler
    {
    };

    /**
     * @brief HTTP/2 回显服务：200 + 请求体
     */
    class Http2EchoHandler : public handler::HandlerInboundHttp2<Http2BufferedHandler>
    {
    public:
        Http2EchoHandler()
        {
            setRequestHandler(
                [](http::IncomingRequest request)
                {
                    http::ResponseHead head;
                    head.headers.push_back({"content-type", "text/plain; charset=utf-8"});
                    (void)request.response.begin(std::move(head));
                    request.body.setEvents({
                        .onBodyChunk =
                            [response = request.response](std::string_view chunk)
                        { (void)response.write(std::string(chunk)); },
                        .onComplete = [response = request.response] { (void)response.finish(); },
                    });
                });
        }

        void onHttpRequestHeaders(uint32_t id, const http::Request &request) noexcept override
        {
            LOG_DEBUG("HandlerInboundHttp2: stream {} requested {}", id, request.target);
        }
    };
} // namespace mynet::example
