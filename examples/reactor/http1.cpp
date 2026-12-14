#include "common/endpoint.hpp"
#include "common/handlers.hpp"
#include "config/log.hpp"
#include "error.hpp"
#include "reactor.hpp"

// epoll 驱动的 HTTP/1.x 服务端。用法：
//
//     ./reactor_http1              # 监听 0.0.0.0:8888
//     ./reactor_http1 0.0.0.0:9000
//
// HandlerInboundHttp 用 llhttp 解析请求，并将请求交给可替换的后端回调。

int main(int argc, char *argv[])
{
    // 在产生任何日志之前把 mylog 输出重定向到 stderr：
    // 本程序在 stdout 上流式传输的数据必须保持纯净且不受污染。
    mynet::log::init();

    mynet::example::Endpoint listen;
    if (!mynet::example::resolveEndpoint(argc > 1 ? argv[1] : nullptr, "0.0.0.0:8888", SOCK_STREAM, listen))
    {
        LOG_ERROR("mynet: cannot resolve endpoint '{}' (expected host:port)", argc > 1 ? argv[1] : "0.0.0.0:8888");
        return EXIT_FAILURE;
    }
    LOG_INFO("listening on {} (http/1.x, reactor)", listen.text);

    using namespace mynet;
    if (auto res = Reactor<AcceptorBase<example::HttpEchoHandler>>().runTcp(listen.ip, listen.port()); !res)
    {
        LOG_ERROR("mynet: {}", toString(res.error()));
        return toExitCode(res.error());
    }
    return 0;
}
