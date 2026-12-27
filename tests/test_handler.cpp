// HandlerConnection 与 HTTP 入站：协议前端对驱动它的连接所承担的契约——
// 读取数据的请求缓冲区、消费输出的响应队列，以及介于两者之间的背压信用额度。
#include "connection.hpp"
#include "http/inbound.hpp"
#include "http/parser.hpp"
#include "multiplexer.hpp"
#include "test_config_support.hpp"
#include <fcntl.h>
#include <gtest/gtest.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

using namespace mynet;
using namespace mynet::handler;
using namespace mynet::http;

namespace
{
    void feed(Handler &handler, const std::string &bytes)
    {
        [[maybe_unused]] auto _ = handler.appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
    }

    std::string drainResponses(Handler &handler)
    {
        std::string bytes;
        while (handler.hasResponse())
        {
            bytes.append(handler.takeResponse());
        }
        return bytes;
    }

    /**
     * @brief 测试夹具：同时组合流式与报文两种基类的回显处理器
     *
     * 两个处理器基类并列独立（无共同祖先、无虚继承），各自提供 reset /
     * onMessageComplete / onParseError。多重继承时这三个同名钩子必须由派生类
     * 显式覆盖，否则调用点二义、HandlerConstraint 不成立——本夹具即正确范式：
     * 覆盖并逐层转发，再叠加自己的数据报回显。
     * 纯报文处理器无需如此（引擎已支持只派生 HandlerDatagram）。
     */
    class CombinedEchoHandler : public Handler
    {
    public:
        void reset() noexcept override { Handler::reset(); }

        void onMessageComplete() noexcept override { Handler::onMessageComplete(); }

        void onParseError(const char *reason) noexcept override { Handler::onParseError(reason); }

        void onDatagram(const sockaddr_in &peer, const char *data, size_t n) noexcept override
        {
            sendTo(peer, data, n);
        }
    };

    // 双基类夹具必须真正满足生命周期契约（钩子无二义），否则它既进不了事件槽位，
    // 也会被后来者当成可复制的错误范式。
    static_assert(HandlerConstraint<CombinedEchoHandler>);
    static_assert(MandatoryMethodConnection<CombinedEchoHandler>);
    static_assert(MandatoryMethodDatagram<CombinedEchoHandler>);
} // namespace

TEST(HandlerConnection, DefaultProcessDoesNotHandleRequests)
{
    Handler handler;
    feed(handler, "hello");
    handler.handle();
    EXPECT_FALSE(handler.hasResponse());
    EXPECT_EQ(handler.requestBytes(), size_t{5});
    EXPECT_EQ(std::string(handler.requestBegin(), handler.requestBytes()), "hello");
}

TEST(HandlerConnection, ResponseQueueIsFifo)
{
    Handler handler;
    [[maybe_unused]] auto _1 = handler.pushResponse("first");
    [[maybe_unused]] auto _2 = handler.pushResponse(std::string("second"));
    EXPECT_EQ(handler.responseCount(), size_t{2});
    EXPECT_EQ(handler.takeResponse(), "first");
    EXPECT_EQ(handler.takeResponse(), "second");
    EXPECT_TRUE(handler.takeResponse().empty()); // 消费空队列不属于错误
    EXPECT_FALSE(handler.hasResponse());
}

TEST(HandlerConnection, PushResponseFromABufferCopiesTheBytes)
{
    Handler handler;
    const std::string bytes = "abcdef";
    [[maybe_unused]] auto _ = handler.pushResponse(std::string_view(bytes.data(), 3));
    EXPECT_EQ(handler.takeResponse(), "abc");
}

TEST(HandlerConnection, RequestLimitDrivesReadCredit)
{
    Handler handler;
    handler.setMaxRequestBytes(8);
    EXPECT_EQ(handler.readCredit(), size_t{8});
    feed(handler, "abc");
    EXPECT_FALSE(handler.requestOverLimit());
    EXPECT_EQ(handler.readCredit(), size_t{5});
    feed(handler, "defghi");
    EXPECT_EQ(handler.requestBytes(), size_t{9});
    EXPECT_TRUE(handler.requestOverLimit());
    EXPECT_EQ(handler.readCredit(), size_t{0}); // 超出上限时不发放信用，永不下溢
}

TEST(HandlerConnection, DirectWritableZeroCopyIngress)
{
    Handler handler;
    auto prepRes = handler.prepareRequestWritable(128);
    ASSERT_TRUE(prepRes.has_value());
    char *target = *prepRes;
    ASSERT_NE(target, nullptr);
    EXPECT_GE(handler.requestWritableBytes(), 128u);

    std::memcpy(target, "direct-zero-copy", 16);
    handler.commitRequest(16);

    EXPECT_EQ(handler.requestBytes(), 16u);
    handler.handle();
    EXPECT_FALSE(handler.hasResponse());
    EXPECT_EQ(handler.requestBytes(), 16u);
    EXPECT_EQ(std::string(handler.requestBegin(), handler.requestBytes()), "direct-zero-copy");
}

TEST(HandlerConnection, RequestConsumeAndClearMoveTheCursor)
{
    Handler handler;
    feed(handler, "abcdef");
    handler.requestConsume(2);
    EXPECT_EQ(handler.requestBytes(), size_t{4});
    EXPECT_EQ(std::string(handler.requestBegin(), handler.requestBytes()), "cdef");
    handler.requestClear();
    EXPECT_EQ(handler.requestBytes(), size_t{0});
}

TEST(HandlerConnection, CloseAfterResponseDefaultsOffAndIsSettable)
{
    Handler handler;
    EXPECT_FALSE(handler.closeAfterResponse());
    handler.setCloseAfterResponse(true);
    EXPECT_TRUE(handler.closeAfterResponse());
}

TEST(HandlerConnection, ResetClearsRequestsResponsesAndTheCloseFlag)
{
    Handler handler;
    feed(handler, "request");
    [[maybe_unused]] auto _ = handler.pushResponse("response");
    handler.setCloseAfterResponse(true);
    handler.reset();
    EXPECT_EQ(handler.requestBytes(), size_t{0});
    EXPECT_FALSE(handler.hasResponse());
    EXPECT_FALSE(handler.closeAfterResponse());
}

// ---- HTTP/1 parser and inbound tests ----

class TestRequestParser : public HttpParser<HTTP_MODE::REQUEST>
{
public:
    std::vector<std::string> chunks;
    bool complete{false};
    bool failed{false};

    void onBodyChunk(std::string_view chunk) noexcept override { chunks.emplace_back(chunk); }
    void onMessageComplete() noexcept override { complete = true; }
    void onParseError([[maybe_unused]] const char *) noexcept override { failed = true; }
};

TEST(HttpParser, ParsesRequestAndIncrementalInput)
{
    TestRequestParser parser;
    auto first = parser.parse("POST /submit?x=1 HTTP/1.1\r\nHost: ex");
    EXPECT_EQ(first.consumed, std::string_view("POST /submit?x=1 HTTP/1.1\r\nHost: ex").size());
    EXPECT_EQ(parser.url(), "/submit?x=1");
    EXPECT_NE(parser.headerValue("Host"), "example.com");

    auto second = parser.parse("ample.com\r\nContent-Length: 5\r\n\r\nhello");
    EXPECT_TRUE(second.messageComplete);
    EXPECT_FALSE(second.failed);
    EXPECT_EQ(parser.body(), "hello");
    EXPECT_EQ(parser.headerValue("host"), "example.com");
    EXPECT_EQ(parser.headerValue("Missing"), "");
    EXPECT_STREQ(parser.methodName(), "POST");
    EXPECT_EQ(parser.httpMajor(), 1);
    EXPECT_EQ(parser.httpMinor(), 1);
    EXPECT_TRUE(parser.keepAlive());
}

TEST(HttpInbound, BackendCreatesResponseAndHonorsConnectionClose)
{
    HandlerInboundHttp handler(
        [](http::IncomingRequest request)
        {
            EXPECT_EQ(request.head.method, "POST");
            EXPECT_EQ(request.head.target, "/echo");
            EXPECT_EQ(request.head.authority, "example.com");
            EXPECT_EQ(request.head.headers.size(), 3u);
            if (request.head.headers.size() == 3)
            {
                EXPECT_EQ(request.head.headers[1].name, "Content-Length");
                EXPECT_EQ(request.head.headers[1].value, "5");
            }
            http::collectRequestBody(request.body,
                                     [sink = std::move(request.response)](std::string body) mutable
                                     {
                                         http::ResponseHead head;
                                         head.headers.emplace_back("X-App", "mynet");
                                         EXPECT_TRUE(sink.begin(std::move(head)));
                                         EXPECT_EQ(sink.write(std::move(body)), http::WriteStatus::OK);
                                         EXPECT_TRUE(sink.finish());
                                     });
        });
    feed(handler, "POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    handler.handle();

    ASSERT_TRUE(handler.hasResponse());
    const std::string response = drainResponses(handler);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(response.find("X-App: mynet\r\n"), std::string::npos);
    EXPECT_NE(response.find("Connection: close\r\n"), std::string::npos);
    EXPECT_NE(response.find("\r\n\r\nhello"), std::string::npos);
    EXPECT_TRUE(handler.closeAfterResponse());
}

TEST(HttpInbound, RequestReaderStreamsBodyWithPauseResume)
{
    std::string received;
    bool completed = false;
    http::RequestReader reader;
    http::ResponseSink sink;
    HandlerInboundHttp handler(
        [&](http::IncomingRequest req)
        {
            reader = req.body;
            sink = req.response;
            reader.pause();
            req.body.setEvents({
                .onBodyChunk = [&](std::string_view chunk) { received.append(chunk); },
                .onComplete =
                    [&]
                {
                    completed = true;
                    http::ResponseHead head;
                    (void)sink.begin(std::move(head));
                    (void)sink.write(received);
                    (void)sink.finish();
                },
            });
        });

    feed(handler, "POST /stream HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    handler.handle();
    EXPECT_TRUE(received.empty());
    EXPECT_FALSE(completed);

    reader.resume();
    EXPECT_TRUE(completed);
    EXPECT_EQ(received, "hello");
    EXPECT_NE(drainResponses(handler).find("\r\n\r\nhello"), std::string::npos);
}

TEST(HttpInbound, ParsesPipelinedRequests)
{
    size_t calls = 0;
    HandlerInboundHttp handler(
        [&calls](http::IncomingRequest request)
        {
            ++calls;
            http::ResponseHead head;
            EXPECT_TRUE(request.response.begin(std::move(head)));
            EXPECT_EQ(request.response.write(std::move(request.head.target)), http::WriteStatus::OK);
            EXPECT_TRUE(request.response.finish());
        });
    feed(handler, "GET /first HTTP/1.1\r\n\r\nGET /second HTTP/1.1\r\nConnection: close\r\n\r\n");
    handler.handle();

    EXPECT_EQ(calls, 2u);
    const std::string responses = drainResponses(handler);
    EXPECT_NE(responses.find("\r\n\r\n6\r\n/first\r\n0\r\n\r\n"), std::string::npos);
    EXPECT_NE(responses.find("\r\n\r\n/second"), std::string::npos);
}

TEST(HttpInbound, DelayedResponseKeepsPipelinedRequestPending)
{
    size_t calls = 0;
    http::ResponseSink firstResponse;
    HandlerInboundHttp handler(
        [&calls, &firstResponse](http::IncomingRequest request)
        {
            ++calls;
            if (request.head.target == "/first")
            {
                firstResponse = std::move(request.response);
                return;
            }
            http::ResponseHead head;
            (void)request.response.begin(std::move(head));
            (void)request.response.write(std::move(request.head.target));
            (void)request.response.finish();
        });

    feed(handler, "GET /first HTTP/1.1\r\n\r\nGET /second HTTP/1.1\r\nConnection: close\r\n\r\n");
    handler.handle();
    EXPECT_EQ(calls, 1u);
    EXPECT_FALSE(handler.hasResponse());

    http::ResponseHead head;
    EXPECT_TRUE(firstResponse.begin(std::move(head)));
    EXPECT_EQ(firstResponse.write("first"), http::WriteStatus::OK);
    EXPECT_TRUE(firstResponse.finish());
    EXPECT_EQ(calls, 2u);
    const std::string responses = drainResponses(handler);
    EXPECT_NE(responses.find("5\r\nfirst\r\n0\r\n\r\n"), std::string::npos);
    EXPECT_NE(responses.find("\r\n\r\n/second"), std::string::npos);
}

TEST(HttpInbound, ParseErrorReturns400AndCloses)
{
    HandlerInboundHttp handler;
    feed(handler, "\x01\x02 not a request \x03\r\n\r\n");
    handler.handle();
    ASSERT_TRUE(handler.hasResponse());
    EXPECT_NE(handler.takeResponse().find("400 Bad Request"), std::string::npos);
    EXPECT_TRUE(handler.closeAfterResponse());
}

TEST(HttpParser, PreservesEmptyHeadersAndHandlesNullLookup)
{
    TestRequestParser parser;
    const auto result = parser.parse("GET / HTTP/1.1\r\nHost: localhost\r\nX-Empty:\r\nX-Next: foo\r\n\r\n");
    EXPECT_TRUE(result.messageComplete);
    EXPECT_TRUE(parser.headerValue(nullptr).empty());
    EXPECT_EQ(parser.headerValue("X-Empty"), "");
    EXPECT_EQ(parser.headerValue("X-Next"), "foo");
    ASSERT_EQ(parser.headers().size(), 3u);
    EXPECT_EQ(parser.headers()[1].first, "X-Empty");
    EXPECT_EQ(parser.headers()[2].first, "X-Next");
}

TEST(HandlerConnection, NullPushResponseDoesNotCrash)
{
    Handler handler;
    [[maybe_unused]] auto _1 = handler.pushResponse(std::string_view{});
    [[maybe_unused]] auto _2 = handler.pushResponse(std::string_view(nullptr, 0));
    EXPECT_FALSE(handler.hasResponse());
}

TEST(HttpParser, UrlTooLongIsRejected)
{
    TestRequestParser parser;
    std::string longUrl = "GET /" + std::string(9000, 'a') + " HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const auto result = parser.parse(longUrl);
    EXPECT_TRUE(result.failed);
    EXPECT_TRUE(parser.failed);
}

TEST(HttpParser, TooManyHeadersAreRejected)
{
    TestRequestParser parser;
    std::string req = "GET / HTTP/1.1\r\nHost: localhost\r\n";
    for (int i = 0; i < 110; ++i)
    {
        req += "X-H-" + std::to_string(i) + ": val\r\n";
    }
    req += "\r\n";
    const auto result = parser.parse(req);
    EXPECT_TRUE(result.failed);
}

TEST(HttpParser, TotalHeaderLimitIsEnforced)
{
    TestRequestParser parser;
    std::string req = "GET / HTTP/1.1\r\nHost: localhost\r\n";
    for (int i = 0; i < 10; ++i)
    {
        req += "X-Large-" + std::to_string(i) + ": " + std::string(8000, 'v') + "\r\n";
    }
    req += "\r\n";
    const auto result = parser.parse(req);
    EXPECT_TRUE(result.failed);
}

TEST(HandlerDatagram, StandsAloneWithoutTheStreamFacilities)
{
    // 偏报文特化可独立实例化：无请求缓冲与响应队列，
    // 拥有对端标签化的外发队列。引擎的 UDP 入口正是以这种纯报文形态使用它。
    Handler handler;
    static_assert(DerivedFromHandlerDatagram<Handler>);
    static_assert(HandlerConstraint<Handler>);
    static_assert(MandatoryMethodConnection<Handler>);

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(5353);
    inet_pton(AF_INET, "192.0.2.7", &peer.sin_addr);

    // 基类 onDatagram 默认空操作，不自动回显（回显属于协议级业务处理）
    handler.onDatagram(peer, "dgram", 5);
    EXPECT_FALSE(handler.hasOutgoing());
    EXPECT_EQ(handler.outgoingCount(), size_t{0});

    // 显式直接调用 sendTo 接口（协议级外发能力）
    handler.sendTo(peer, "direct_echo", 11);
    ASSERT_EQ(handler.outgoingCount(), size_t{1});
    EXPECT_EQ(handler.takeOutgoing().bytes, "direct_echo");

    // 队列上界由 setMaxPendingOutgoing 控制，溢出只丢弃并计数，不抛异常
    handler.setMaxPendingOutgoing(1);
    handler.sendTo(peer, "a", 1);
    handler.sendTo(peer, "b", 1);
    EXPECT_EQ(handler.outgoingCount(), size_t{1});
    EXPECT_EQ(handler.droppedOutgoing(), size_t{1});

    handler.reset();
    EXPECT_FALSE(handler.hasOutgoing());
    EXPECT_EQ(handler.droppedOutgoing(), size_t{0});
}

TEST(HandlerDatagram, CombinedHandlerResetsBothSides)
{
    CombinedEchoHandler handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(12345);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    EXPECT_FALSE(handler.hasOutgoing());
    handler.onDatagram(peer, "ping_datagram", 13);
    EXPECT_TRUE(handler.hasOutgoing());
    EXPECT_EQ(handler.outgoingCount(), 1u);

    auto reply = handler.takeOutgoing();
    EXPECT_EQ(reply.bytes, "ping_datagram");
    EXPECT_EQ(reply.peer.sin_port, htons(12345));
    EXPECT_FALSE(handler.hasOutgoing());

    // 验证 reset 正常清理流式与数据报状态
    feed(handler, "stream_data");
    handler.onDatagram(peer, "after_reset", 11);
    EXPECT_TRUE(handler.hasOutgoing());
    EXPECT_GT(handler.requestBytes(), 0u);
    handler.reset();
    EXPECT_FALSE(handler.hasOutgoing());
    EXPECT_EQ(handler.requestBytes(), 0u);
}

TEST(Connection, WriteBacklogHardCapTriggersCloseAfterWrite)
{
    // 慢读放大回归：对端不读（套接字缓冲满）时反复收割大响应，
    // pendingBytes_ 超过 2×高水位必须停止搬运并标记发完即关。
    int sp[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp), 0);

    Connection conn;
    auto handlerPtr = std::make_unique<Handler>();
    auto &handler = *handlerPtr;
    conn.setHandler(std::move(handlerPtr));
    conn.setFd(sp[1]);

    // 把发送端塞满，模拟对端零窗口。socketpair 保持非阻塞，
    // 写到 EAGAIN/EWOULDBLOCK 即说明内核缓冲已满，绝不能阻塞。
    std::string filler(65536, 'x');
    while (true)
    {
        ssize_t wn = ::write(sp[1], filler.data(), filler.size());
        if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            break;
        }
        ASSERT_GE(wn, 0);
    }

    // pump = collectResponses；每次注入一条 1MiB echo 响应
    const std::string bigRequest(1 << 20, 'a');
    for (int i = 0; i < 64; ++i)
    {
        ASSERT_TRUE(handler.pushResponse(bigRequest));
        conn.pump();
        if (conn.closeAfterWrite())
        {
            break;
        }
    }

    // 1MiB × 8 = 8MiB = 2×高水位(4MiB)，第 9 条起必须被硬顶拒绝
    EXPECT_TRUE(conn.closeAfterWrite());

    // 队列中至多 8MiB（硬顶前已入队的部分），全部消费后队列为空。
    // 注意：硬顶 break 发生在 takeResponse 之前，handler 里残留一条未取走的
    // 响应，hasPendingWrite() 因此恒真 —— 只能按 pendingBytes() 逐条排水。
    size_t sent = 0;
    while (conn.hasPendingWrite())
    {
        const size_t n = conn.pendingBytes();
        if (n == 0)
        {
            break; // 写队列已空，剩余的是 handler 内不再取出的残留响应
        }
        sent += n;
        [[maybe_unused]] bool drained = conn.commitSent(n);
    }
    EXPECT_GE(sent, 4u << 20);
    EXPECT_LE(sent, 2 * (4u << 20));

    ::close(sp[0]);
    ::close(sp[1]);
}

TEST(Connection, CommitSentRestoresReadPause)
{
    // Proactor 纯 io_uring 路径回归：onSendDone 仅经 commitSent 递减积压，
    // 积压落回高水位以内且存在读信用时必须恢复 readPaused_（原先永不恢复）。
    int sp[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp), 0);

    Connection conn;
    auto handlerPtr = std::make_unique<Handler>();
    auto &handler = *handlerPtr;
    conn.setHandler(std::move(handlerPtr));
    conn.setFd(sp[1]);

    const std::string bigRequest(3u << 20, 'a');
    ASSERT_TRUE(handler.pushResponse(bigRequest));
    ASSERT_TRUE(handler.pushResponse(bigRequest));
    conn.pump();
    // 高水位 4MiB < 积压 6MiB：collectResponses 尾部应触发读暂停
    EXPECT_FALSE(conn.wantRead());

    // 全部发送完毕：积压清零，commitSent 必须恢复读背压
    // （Proactor onSendDone 只经此路径递减积压）
    EXPECT_TRUE(conn.commitSent(2 * (3u << 20)));
    EXPECT_TRUE(conn.wantRead());

    ::close(sp[0]);
    ::close(sp[1]);
}

TEST(ResponseQueue, InitCapacityOverflowReturnsError)
{
    ResponseQueue queue;
    auto res = queue.init(std::numeric_limits<size_t>::max());
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), ERR::POOL_ALLOC_FAILED);
}

TEST(ResponseQueue, ResetClearsElementsAndPreservesCapacity)
{
    ResponseQueue queue;
    ASSERT_TRUE(queue.init(4));
    EXPECT_TRUE(queue.push(std::string("first")));
    EXPECT_TRUE(queue.push(std::string("second")));
    EXPECT_EQ(queue.size(), 2u);
    EXPECT_FALSE(queue.empty());

    queue.reset();
    EXPECT_EQ(queue.size(), 0u);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(queue.capacity(), 4u);

    // 验证 reset 后可正常重新推入元素
    EXPECT_TRUE(queue.push(std::string("third")));
    EXPECT_EQ(queue.size(), 1u);
    EXPECT_EQ(queue.front(), "third");
}

TEST(DatagramQueue, FixedCapacityAndPeerPreservation)
{
    DatagramQueue queue;
    ASSERT_TRUE(queue.init(2));
    EXPECT_EQ(queue.capacity(), 2u);
    EXPECT_TRUE(queue.empty());

    sockaddr_in peer1{};
    peer1.sin_family = AF_INET;
    peer1.sin_port = htons(8080);
    inet_pton(AF_INET, "127.0.0.1", &peer1.sin_addr);

    sockaddr_in peer2{};
    peer2.sin_family = AF_INET;
    peer2.sin_port = htons(9090);
    inet_pton(AF_INET, "10.0.0.1", &peer2.sin_addr);

    EXPECT_TRUE(queue.emplace(peer1, "packet_one", 10));
    EXPECT_TRUE(queue.emplace(peer2, std::string("packet_two")));
    EXPECT_EQ(queue.size(), 2u);

    // 满队拒绝
    auto overflow = queue.emplace(peer1, "overflow", 8);
    EXPECT_FALSE(overflow.has_value());
    EXPECT_EQ(overflow.error(), ERR::QUEUE_FULL);

    // 队首检验与弹出
    const auto &front1 = queue.front();
    EXPECT_EQ(front1.bytes, "packet_one");
    EXPECT_EQ(front1.peer.sin_port, htons(8080));
    queue.pop();
    EXPECT_EQ(queue.size(), 1u);

    const auto &front2 = queue.front();
    EXPECT_EQ(front2.bytes, "packet_two");
    EXPECT_EQ(front2.peer.sin_port, htons(9090));
    queue.pop();
    EXPECT_TRUE(queue.empty());

    // 再次入队验证槽位 string 内存复用与正确性
    EXPECT_TRUE(queue.emplace(peer1, "packet_three", 12));
    EXPECT_EQ(queue.size(), 1u);
    EXPECT_EQ(queue.front().bytes, "packet_three");
}

TEST(DatagramQueue, ResetClearsElementsAndPreservesCapacity)
{
    DatagramQueue queue;
    ASSERT_TRUE(queue.init(4));

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(5353);

    EXPECT_TRUE(queue.emplace(peer, "dns_query_1", 11));
    EXPECT_TRUE(queue.emplace(peer, "dns_query_2", 11));
    EXPECT_EQ(queue.size(), 2u);

    queue.reset();
    EXPECT_EQ(queue.size(), 0u);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(queue.capacity(), 4u);

    EXPECT_TRUE(queue.emplace(peer, "dns_query_3", 11));
    EXPECT_EQ(queue.size(), 1u);
    EXPECT_EQ(queue.front().bytes, "dns_query_3");
}

TEST(HttpInbound, LifecycleAndFd)
{
    handler::HandlerInboundHttp handler;
    EXPECT_EQ(handler.fd(), -1);

    handler.onConnect(42);
    EXPECT_EQ(handler.fd(), 42);

    handler.reset();
    EXPECT_EQ(handler.fd(), -1);
}

TEST(HttpInbound, ResponseSerializationAndBackendDispatch)
{
    handler::HandlerInboundHttp handler(
        [](http::IncomingRequest request)
        {
            http::ResponseHead head;
            head.headers.emplace_back("X-App", "mynet");
            EXPECT_TRUE(request.response.begin(std::move(head)));
            EXPECT_EQ(request.response.write("hello "), http::WriteStatus::OK);
            EXPECT_EQ(request.response.write("world"), http::WriteStatus::OK);
            EXPECT_TRUE(request.response.finish());
        });

    const std::string rawReq = "POST /echo HTTP/1.1\r\n\r\n12345";
    feed(handler, rawReq);
    handler.handle();
    ASSERT_TRUE(handler.hasResponse());
    const std::string response = drainResponses(handler);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos);
    EXPECT_NE(response.find("X-App: mynet\r\n"), std::string::npos);
    EXPECT_NE(response.find("\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n"), std::string::npos);
}

TEST(HttpParser, StreamingBodyChunksAreNotBuffered)
{
    TestRequestParser parser;
    parser.enableStreamingBody(true);
    EXPECT_TRUE(parser.isStreamingBody());

    const std::string req1 = "POST /upload HTTP/1.1\r\nContent-Length: 10\r\n\r\n12345";
    [[maybe_unused]] const auto firstResult = parser.parse(req1);

    EXPECT_EQ(parser.chunks.size(), 1u);
    EXPECT_EQ(parser.chunks[0], "12345");
    EXPECT_TRUE(parser.body().empty());

    const auto result = parser.parse("67890");

    EXPECT_TRUE(result.messageComplete);
    EXPECT_EQ(parser.chunks.size(), 2u);
    EXPECT_EQ(parser.chunks[1], "67890");
    EXPECT_TRUE(parser.body().empty());
}

namespace
{
    class TrackedOwnedHandler final : public Handler
    {
    public:
        explicit TrackedOwnedHandler(int *destroyCount) noexcept
            : destroyCount_(destroyCount)
        {
        }
        ~TrackedOwnedHandler() noexcept override
        {
            if (destroyCount_ != nullptr)
            {
                ++(*destroyCount_);
            }
        }

    private:
        int *destroyCount_{nullptr};
    };
} // namespace

TEST(Connection, SetHandlerOwnsAndResets)
{
    int destroyed = 0;
    {
        Connection conn;
        conn.setHandler(std::make_unique<TrackedOwnedHandler>(&destroyed));
        EXPECT_NE(conn.handler(), nullptr);
        conn.reset();
        EXPECT_EQ(destroyed, 1);
        EXPECT_EQ(conn.handler(), nullptr);
    }
    EXPECT_EQ(destroyed, 1);

    {
        Connection conn;
        conn.setHandler(std::make_unique<TrackedOwnedHandler>(&destroyed));
        EXPECT_NE(conn.handler(), nullptr);
    }
    EXPECT_EQ(destroyed, 2);
}

TEST(Handler, LazyDatagramQueueAllocation)
{
    Handler h;
    EXPECT_EQ(std::as_const(h).outgoing().capacity(), 0u);
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(5353);
    h.sendTo(peer, "hello", 5);
    EXPECT_GT(h.outgoing().capacity(), 0u);
    EXPECT_EQ(h.outgoingCount(), 1u);
    auto pkt = h.takeOutgoing();
    EXPECT_EQ(pkt.bytes, "hello");
}

TEST(Handler, MultiplexerVariantDispatchAndReset)
{
    class TestMux final : public Multiplexer<Handler, handler::HandlerInboundHttp>
    {
    public:
        void handle() override
        {
            if (activeChild() == nullptr && requestBytes() > 0)
            {
                emplaceChild<Handler>();
            }
            if (auto *c = activeChild(); c != nullptr)
            {
                (void)driveChild(*c);
            }
        }
    };

    TestMux mux;
    EXPECT_TRUE(mux.appendRequest("ping", 4).has_value());
    mux.drive();
    EXPECT_TRUE(mux.canSplice());
    mux.reset();
}

namespace
{
    class DummyNonPassthroughTransport final : public transport::ITransport
    {
    public:
        [[nodiscard]] transport::TransportType type() const noexcept override
        {
            return transport::TransportType::WEBSOCKET;
        }
        [[nodiscard]] transport::TransportState state() const noexcept override
        {
            return transport::TransportState::STREAMING;
        }
        [[nodiscard]] bool isReady() const noexcept override { return true; }
        void reset() noexcept override {}
    };
} // namespace

TEST(Handler, ColdWireAndDatagramStateLazyDefaultsAndRemotePeer)
{
    auto hPtr = std::make_unique<Handler>();
    auto &h = *hPtr;
    EXPECT_TRUE(h.isPassthrough());
    EXPECT_TRUE(h.canSplice());
    EXPECT_TRUE(std::as_const(h).transportPipeline().empty());
    EXPECT_FALSE(h.hasOutgoing());
    EXPECT_EQ(h.outgoingCount(), 0u);
    EXPECT_EQ(h.droppedOutgoing(), 0u);
    EXPECT_EQ(h.remotePeer().sin_port, 0);

    Connection conn;
    conn.setHandler(std::move(hPtr));
    EXPECT_EQ(conn.ssl(), nullptr);
    EXPECT_FALSE(conn.ktlsRxActive());
    EXPECT_FALSE(conn.ktlsTxActive());
    EXPECT_TRUE(h.isPassthrough());
    EXPECT_TRUE(std::as_const(h).transportPipeline().empty());

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(8443);
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h.setRemotePeer(peer);
    EXPECT_EQ(h.remotePeer().sin_port, htons(8443));
    EXPECT_EQ(h.remotePeer().sin_addr.s_addr, htonl(INADDR_LOOPBACK));

    h.addTransportLayer(std::make_unique<DummyNonPassthroughTransport>());
    EXPECT_FALSE(std::as_const(h).transportPipeline().empty());
    EXPECT_FALSE(h.isPassthrough());
    EXPECT_FALSE(h.canSplice());
    h.reset();
}

TEST(HandlerInboundHttp, BuffersBodyAndEndStreamBeforeQueuedSetEvents)
{
    std::vector<std::function<void()>> queued;
    bool inLoopThread = false;
    std::string receivedBody;
    bool completed = false;

    handler::HandlerInboundHttp server(
        [&](http::IncomingRequest request)
        {
            request.body.setEvents({
                .onBodyChunk = [&](std::string_view chunk) { receivedBody.append(chunk); },
                .onComplete = [&] { completed = true; },
            });
        });
    server.setLoopScheduler([&](std::function<void()> task) { queued.push_back(std::move(task)); }, [] {},
                            [&]() { return inLoopThread; });

    static constexpr std::string_view raw =
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    ASSERT_TRUE(server.appendRequest(raw.data(), static_cast<ssize_t>(raw.size())).has_value());
    server.handle();

    EXPECT_FALSE(queued.empty());
    EXPECT_TRUE(receivedBody.empty());
    EXPECT_FALSE(completed);

    while (!queued.empty())
    {
        auto task = std::move(queued.front());
        queued.erase(queued.begin());
        task();
    }
    EXPECT_EQ(receivedBody, "hello");
    EXPECT_TRUE(completed);
}

TEST(HandlerInboundHttp, ResponseSinkWriteReportsWouldBlockOnQueueFull)
{
    http::ResponseSink sink;
    handler::HandlerInboundHttp server(
        [&](http::IncomingRequest request) { sink = std::move(request.response); });
    ASSERT_TRUE(server.reserveResponses(2).has_value());

    static constexpr std::string_view raw =
        "GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n";
    ASSERT_TRUE(server.appendRequest(raw.data(), static_cast<ssize_t>(raw.size())).has_value());
    server.handle();

    http::ResponseHead head;
    head.statusCode = 200;
    head.keepAlive = true;
    ASSERT_TRUE(sink.begin(std::move(head)));
    EXPECT_EQ(sink.write("chunk1"), http::WriteStatus::OK);
    // 队列容量 2 已满（headers + chunk1），继续写入应返回 WOULD_BLOCK 而非关闭流
    EXPECT_EQ(sink.write("chunk2"), http::WriteStatus::WOULD_BLOCK);
    // 腾出空间后重试应成功并正常 finish
    (void)server.takeResponse();
    EXPECT_EQ(sink.write("chunk2"), http::WriteStatus::OK);
    (void)server.takeResponse();
    (void)server.takeResponse();
    EXPECT_TRUE(sink.finish());
    EXPECT_EQ(sink.write("after-finish"), http::WriteStatus::CLOSED);
}
