// HandlerInboundHttp2<EchoTestHandler>：在单条物理字节流上承载多个独立的流式交互。
// 这些测试模拟网络连接的行为驱动它——将完整的帧追加到请求缓冲区，
// 并从响应队列中读回其回复，这是上层唯一实际依赖的接口。
#include "configHolder.hpp"
#include "connection.hpp"
#include "http/common.hpp"
#include "http/inbound.hpp"
#include "http2/acceptor.hpp"
#include "http2/frame.hpp"
#include "http2/inbound.hpp"
#include "http2/outbound.hpp"
#include "openai/dialer.hpp"
#include "openai/inbound.hpp"
#include "openai/outbound.hpp"
#include "test_config_support.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace mynet;
using handler::HandlerInboundHttp2;

using namespace mynet::http2;

TEST(HttpMessage, HTTP2HeaderBlockMapsToSharedMessages)
{
    http::Request request;
    request.method = "CONNECT";
    request.authority = "example.com:443";
    request.majorVersion = 2;
    request.headers.push_back({"user-agent", "mynet-test"});

    const auto requestBlock = http::requestToHeaderBlock(request);
    const auto decodedRequest = http::requestFromHeaderBlock(2, requestBlock);
    EXPECT_EQ(decodedRequest.majorVersion, 2u);
    EXPECT_EQ(decodedRequest.method, "CONNECT");
    EXPECT_EQ(decodedRequest.authority, "example.com:443");
    EXPECT_EQ(decodedRequest.target, "example.com:443");
    ASSERT_EQ(decodedRequest.headers.size(), 1u);
    EXPECT_EQ(decodedRequest.headers[0].name, "user-agent");

    http::Response response;
    response.statusCode = 407;
    response.headers.push_back({"proxy-authenticate", "Basic"});
    const auto decodedResponse = http::responseFromHeaderBlock(http::responseToHeaderBlock(response));
    ASSERT_TRUE(decodedResponse.has_value());
    EXPECT_EQ(decodedResponse->statusCode, 407);
    ASSERT_EQ(decodedResponse->headers.size(), 1u);
    EXPECT_EQ(decodedResponse->headers[0].name, "proxy-authenticate");
}

TEST(OpenAiHttp2, FiltersHopByHopHeadersAndUsesUrlScheme)
{
    openai::ChatCompletionRequest request;
    request.model = "test-model";
    request.messages = {openai::ChatMessage::user("hello")};
    request.extraHeaders = {
        {"Connection", "close, x-hop"},
        {"X-Hop", "remove"},
        {"TE", "gzip"},
        {"TE", "trailers"},
    };

    handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2> client("api.example", 8443, "/v1", "", std::move(request),
                                               Address::fromHostPort("api.example", 8443), nullptr, nullptr, nullptr,
                                               true);
    client.handle();

    std::string wire;
    while (client.hasResponse())
    {
        wire += client.takeResponse();
    }
    ASSERT_TRUE(wire.starts_with(Http2Parser::kClientPreface));

    RequestBuffer input;
    ASSERT_TRUE(input.append(std::string_view(wire).substr(Http2Parser::kClientPreface.size())));
    FrameDecoder frameDecoder;
    const auto settings = frameDecoder.next(input);
    ASSERT_TRUE(settings.has_value());
    ASSERT_TRUE(settings->has_value());
    const auto headersFrame = frameDecoder.next(input);
    ASSERT_TRUE(headersFrame.has_value());
    ASSERT_TRUE(headersFrame->has_value());
    EXPECT_EQ(headersFrame->value().type, FRAME_TYPE::HEADERS);

    HpackDecoder hpackDecoder;
    const auto headers = hpackDecoder.decode(headersFrame->value().payload);
    ASSERT_TRUE(headers.has_value());
    EXPECT_EQ(http::findHeader(*headers, http::pseudo::kScheme), "https");
    EXPECT_EQ(http::findHeader(*headers, http::pseudo::kAuthority), "api.example:8443");
    EXPECT_FALSE(http::findHeader(*headers, "connection").has_value());
    EXPECT_FALSE(http::findHeader(*headers, "x-hop").has_value());
    EXPECT_FALSE(http::findHeader(*headers, "transfer-encoding").has_value());
    EXPECT_EQ(http::findHeader(*headers, "te"), "trailers");
    EXPECT_TRUE(std::any_of(headers->begin(), headers->end(),
                            [](const http::Header &header) { return header.name == "content-type"; }));
    EXPECT_FALSE(
        std::any_of(headers->begin(), headers->end(), [](const http::Header &header)
                    { return std::ranges::any_of(header.name, [](char c) { return c >= 'A' && c <= 'Z'; }); }));
}

TEST(OpenAiHttp2, ReusesHttp2ClientForStreamingSseResponse)
{
    openai::ChatCompletionRequest request;
    request.model = "test-model";
    request.stream = true;
    request.messages = {openai::ChatMessage::user("hello")};
    auto state = std::make_shared<handler::HandlerOutboundOpenAi<>::SharedState>();
    std::vector<openai::StreamDelta> deltas;
    handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2> client("api.example", 443, "/v1", "", std::move(request),
                                               Address::fromHostPort("api.example", 443), state,
                                               [&deltas](const openai::StreamDelta &delta) { deltas.push_back(delta); });
    client.handle();
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    http::Response response;
    response.statusCode = 200;
    response.headers.push_back({"content-type", "text/event-stream"});
    std::string incoming;
    appendFrame(incoming, FrameView{.streamId = 1,
                                    .type = FRAME_TYPE::HEADERS,
                                    .flags = FrameFlags::kEndHeaders,
                                    .payload = HpackEncoder::encode(http::responseToHeaderBlock(response))});
    appendFrame(incoming, FrameView{.streamId = 1,
                                    .type = FRAME_TYPE::DATA,
                                    .payload = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n"});
    appendFrame(incoming,
                FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = FrameFlags::kEndStream, .payload = "\n"});
    ASSERT_TRUE(client.appendRequest(incoming));
    client.handle();

    EXPECT_TRUE(state->completed);
    EXPECT_TRUE(state->isSse);
    EXPECT_EQ(state->outcome.httpStatus, 200);
    ASSERT_EQ(deltas.size(), 1u);
    EXPECT_EQ(deltas.front().text, "hello");
}

TEST(OpenAiHttp1, ReusesHttp1ClientForStreamingSseResponse)
{
    openai::ChatCompletionRequest request;
    request.model = "test-model";
    request.stream = true;
    request.messages = {openai::ChatMessage::user("hello")};
    auto state = std::make_shared<handler::HandlerOutboundOpenAi<>::SharedState>();
    std::vector<openai::StreamDelta> deltas;
    handler::HandlerOutboundOpenAi client("api.example", 80, "/v1", "", std::move(request),
                                          Address::fromHostPort("api.example", 80), state,
                                          [&deltas](const openai::StreamDelta &delta) { deltas.push_back(delta); });
    client.handle();
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    const std::string payload = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n";
    const std::string response =
        std::format("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{}"
                    "\r\n{}\r\n0\r\n\r\n",
                    std::format("{:x}", payload.size()), payload);
    ASSERT_TRUE(client.appendRequest(response));
    client.handle();

    ASSERT_EQ(deltas.size(), 1u);
    EXPECT_EQ(deltas.front().text, "hello");
    EXPECT_TRUE(state->completed);
    EXPECT_TRUE(state->outcome.ok());
}

TEST(OpenAiHttp1, SendsChunkedStreamingRequestThroughGenericHttpInbound)
{
    openai::ChatCompletionRequest request;
    request.model = "test-model";
    request.stream = true;
    request.messages = {openai::ChatMessage::user("hello")};
    handler::HandlerOutboundOpenAi client("api.example", 80, "/v1", "", std::move(request),
                                          Address::fromHostPort("api.example", 80));
    client.handle();
    std::string wire;
    while (client.hasResponse())
    {
        wire += client.takeResponse();
    }

    bool received = false;
    handler::HandlerInboundHttp inbound;
    inbound.setStreamHandlerFactory([&received]() -> std::shared_ptr<http::StreamHandler>
    {
        auto app = std::make_shared<handler::HandlerInboundOpenAi>();
        app->setOnChatRequest([&received](const openai::ChatCompletionRequest &parsed,
                                          handler::OpenAiResponseSink sink)
                              {
                                  received = parsed.stream;
                                  sink.sendJson(200, "OK", R"({"choices":[]})");
                              });
        return app;
    });
    for (size_t offset = 0; offset < wire.size(); offset += 7)
    {
        ASSERT_TRUE(inbound.appendRequest(std::string_view(wire).substr(offset, 7)));
        inbound.handle();
    }
    EXPECT_TRUE(received);
}

namespace
{
    class TestAlpnTransport final : public transport::ITransport
    {
    public:
        explicit TestAlpnTransport(std::string protocol) : protocol_(std::move(protocol)) {}

        [[nodiscard]] transport::TransportType type() const noexcept override
        {
            return transport::TransportType::TLS;
        }
        [[nodiscard]] transport::TransportState state() const noexcept override
        {
            return transport::TransportState::STREAMING;
        }
        [[nodiscard]] bool isReady() const noexcept override { return true; }
        void reset() noexcept override {}
        [[nodiscard]] std::optional<std::string_view> negotiatedApplicationProtocol() const noexcept override
        {
            return protocol_;
        }

    private:
        std::string protocol_;
    };
} // namespace

TEST(OpenAiHttp2, FallsBackToHttp1WhenTlsDoesNotNegotiateH2)
{
    const std::vector<std::pair<std::string, bool>> negotiationCases{
        {"", false},
        {"http/1.1", false},
        {"h2", true},
    };
    for (const auto &[protocol, useHttp2] : negotiationCases)
    {
        openai::ChatCompletionRequest request;
        request.model = "test-model";
        request.messages = {openai::ChatMessage::user("hello")};

        auto state = std::make_shared<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2>::SharedState>();
        handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2> client("api.example", 443, "/v1", "", std::move(request),
                                                   Address::fromHostPort("api.example", 443), state, nullptr, nullptr,
                                                   true);
        client.addTransportLayer(std::make_unique<TestAlpnTransport>(protocol));
        client.handle();

        std::string wire;
        while (client.hasResponse())
        {
            wire += client.takeResponse();
        }
        if (useHttp2)
        {
            EXPECT_TRUE(wire.starts_with(Http2Parser::kClientPreface));
        }
        else
        {
            EXPECT_TRUE(state->retryHttp1);
            EXPECT_TRUE(wire.empty());
        }
    }
}

TEST(OpenAiLogging, LogsLocalRequestAndResponseBodiesAtTrace)
{
    auto &logger = mylog::Logger::getInstance();
    const auto originalConfig = logger.getConfig();
    const auto originalLevel = logger.getSuppressLevel();
    struct LoggerRestore
    {
        mylog::Logger &logger;
        mylog::Logger::Config config;
        mylog::LEVEL level;
        ~LoggerRestore()
        {
            logger.setConfig(std::move(config));
            logger.setSuppressLevel(level);
        }
    } restore{logger, originalConfig, originalLevel};

    std::string captured;
    auto testConfig = originalConfig;
    testConfig.outputFunction = {[](void *ctx, std::string_view message)
                                 { static_cast<std::string *>(ctx)->append(message); }, &captured};
    logger.setConfig(std::move(testConfig));
    logger.setSuppressLevel(mylog::LEVEL::TRACE);

    handler::HandlerInboundHttp inbound;
    inbound.setStreamHandlerFactory([]() -> std::shared_ptr<http::StreamHandler>
    {
        auto app = std::make_shared<handler::HandlerInboundOpenAi>();
        app->setOnChatRequest([](const openai::ChatCompletionRequest &, handler::OpenAiResponseSink sink)
                              { sink.sendJson(200, "OK", R"({"choices":[{"message":{"content":"pong"}}]})"); });
        return app;
    });

    const std::string body = R"({"model":"test-model","messages":[{"role":"user","content":"ping你好"}]})";
    const std::string request = std::format(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}", body.size(), body);
    ASSERT_TRUE(inbound.appendRequest(request));
    inbound.handle();

    EXPECT_NE(captured.find("OpenAI inbound request body"), std::string::npos);
    EXPECT_NE(captured.find("ping你好"), std::string::npos);
    EXPECT_NE(captured.find("OpenAI response status=200"), std::string::npos);
    EXPECT_NE(captured.find("pong"), std::string::npos);

    openai::ChatCompletionRequest upstreamRequest;
    upstreamRequest.model = "upstream-model";
    upstreamRequest.messages = {openai::ChatMessage::user("upstream ping")};
    auto upstreamState = std::make_shared<handler::HandlerOutboundOpenAi<>::SharedState>();
    handler::HandlerOutboundOpenAi upstream("api.example", 443, "/v1", "test-key", std::move(upstreamRequest),
                                            Address::fromHostPort("api.example", 443), upstreamState);
    upstream.handle();
    const std::string responseBody = R"({"choices":[{"message":{"content":"pong"}}]})";
    ASSERT_TRUE(upstream.appendRequest(std::format(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", responseBody.size(),
        responseBody)));
    upstream.handle();
    EXPECT_TRUE(upstreamState->completed);
    EXPECT_EQ(upstreamState->outcome.text, "pong");
    EXPECT_NE(captured.find("OpenAI upstream request body"), std::string::npos);
    EXPECT_NE(captured.find("OpenAI upstream response body"), std::string::npos);
}

TEST(OpenAiInbound, MalformedHttpRequestReturnsBadRequestAndClosesConnection)
{
    handler::HandlerInboundHttp inbound;
    inbound.setStreamHandlerFactory([]() -> std::shared_ptr<http::StreamHandler>
    {
        return std::make_shared<handler::HandlerInboundOpenAi>();
    });
    ASSERT_TRUE(inbound.appendRequest("GET / HTTP/1.1\r\nBad Header\r\n\r\n"));

    inbound.handle();

    EXPECT_EQ(inbound.inboundStage(), handler::InboundStage::ERROR);
    EXPECT_TRUE(inbound.closeAfterResponse());
    std::string response;
    while (inbound.hasResponse())
    {
        response += inbound.takeResponse();
    }
    EXPECT_TRUE(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    EXPECT_NE(response.find("Connection: close"), std::string::npos);
}

TEST(OpenAiDialer, Http2OptionControlsAlpnAndCanBeDisabled)
{
    auto dialer = DialerOpenAi::fromUrl("test", "https://api.example:8443/v1");
    ASSERT_TRUE(dialer.has_value());
    auto config = (*dialer)->transportConfig();
    config.tls.alpnProtocols = "h2, http/1.1, acme-tls/1";
    (*dialer)->setTransportConfig(std::move(config));

    (*dialer)->setHttpVersion(http::HTTP_VERSION::HTTP1);
    EXPECT_EQ((*dialer)->httpVersion(), http::HTTP_VERSION::HTTP1);
    EXPECT_EQ((*dialer)->transportConfig().tls.alpnProtocols, "http/1.1,acme-tls/1");

    (*dialer)->setHttpVersion(http::HTTP_VERSION::HTTP2);
    EXPECT_EQ((*dialer)->httpVersion(), http::HTTP_VERSION::HTTP2);
    EXPECT_EQ((*dialer)->transportConfig().tls.alpnProtocols, "h2,http/1.1");
}

static_assert(std::same_as<HandlerInboundHttp2<>, HandlerInboundHttp2<Handler>>);

namespace
{
    // 合法的最小 HPACK 首部块：:method GET（静态索引 2）+ :path /（静态索引 4）。
    // HEADERS 载荷是压缩后的首部块，任意文本都会被 HPACK 解码器判为非法。
    const std::string kGetHeadersBlock = std::string("\x82\x84", 2);

    [[nodiscard]] Frame makeFrame(FRAME_TYPE type, uint32_t streamId, uint8_t flags = 0, std::string payload = {})
    {
        Frame frame;
        frame.streamId = streamId;
        frame.type = type;
        frame.flags = flags;
        frame.payload = std::move(payload);
        return frame;
    }

    // 极简 6 字节 SETTINGS 设置项条目。
    [[nodiscard]] std::string setting(uint16_t id, uint32_t value)
    {
        std::string out;
        out.push_back(static_cast<char>((id >> 8) & 0xffu));
        out.push_back(static_cast<char>(id & 0xffu));
        frame::appendBigEndian32(out, value);
        return out;
    }

    [[nodiscard]] uint16_t settingIdAt(std::string_view payload, size_t off)
    {
        const auto *p = reinterpret_cast<const unsigned char *>(payload.data() + off);
        return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
    }

    [[nodiscard]] uint32_t settingValueAt(std::string_view payload, size_t off)
    {
        const auto *p = reinterpret_cast<const unsigned char *>(payload.data() + off + 2);
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    }

    class EchoTestHandler : public Handler
    {
    public:
        void handle()
        {
            const size_t n = requestBytes();
            if (n > 0)
            {
                [[maybe_unused]] auto result = pushResponse(std::string_view(requestBegin(), n));
                requestClear();
            }
        }
    };

    // 记录上层协议前端可重写的钩子函数，
    // 以便测试能针对通知上层的事件进行断言，而非侵入内部实现。
    class TwoPartHandler : public Handler
    {
    public:
        void handle()
        {
            if (requestBytes() > 0)
            {
                [[maybe_unused]] auto _1 = pushResponse("part1_");
                [[maybe_unused]] auto _2 = pushResponse("part2");
                requestClear();
            }
        }
    };

    class TwoPartMux : public HandlerInboundHttp2<TwoPartHandler>
    {
    public:
        void push(const Frame &frame)
        {
            std::string bytes;
            appendFrame(bytes, frame);
            [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
            handle();
        }

        std::vector<Frame> takeFrames()
        {
            std::string bytes;
            while (hasResponse())
                bytes += takeResponse();
            std::vector<Frame> frames;
            RequestBuffer in;
            if (!bytes.empty())
            {
                [[maybe_unused]] auto _ = in.append(bytes);
            }
            FrameDecoder decoder;
            while (in.readableBytes() > 0)
            {
                auto parsed = decoder.next(in);
                if (!parsed || !parsed->has_value())
                    break;
                frames.push_back(std::move(parsed->value()));
            }
            return frames;
        }

        void warmUp()
        {
            [[maybe_unused]] auto preface = appendRequest(kClientPreface);
            handle();
            [[maybe_unused]] auto _ = takeFrames();
            push(makeFrame(FRAME_TYPE::SETTINGS, 0, FrameFlags::kAck, {}));
        }
    };

    // 用于验证 initialWindowSize 配置真的落到协议状态上：
    // SETTINGS 宣告、连接级 WINDOW_UPDATE 抬升、流级接收窗口初值。
    class WindowMux : public HandlerInboundHttp2<Handler>
    {
    public:
        using HandlerInboundHttp2<Handler>::connRecvWindow_;
        using HandlerInboundHttp2<Handler>::stream;

        void push(const Frame &frame)
        {
            std::string bytes;
            appendFrame(bytes, frame);
            [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
            handle();
        }

        std::vector<Frame> takeFrames()
        {
            std::string bytes;
            while (hasResponse())
                bytes += takeResponse();
            std::vector<Frame> frames;
            RequestBuffer in;
            if (!bytes.empty())
            {
                [[maybe_unused]] auto _ = in.append(bytes);
            }
            FrameDecoder decoder;
            while (in.readableBytes() > 0)
            {
                auto parsed = decoder.next(in);
                if (!parsed || !parsed->has_value())
                    break;
                frames.push_back(std::move(parsed->value()));
            }
            return frames;
        }
    };

    class ProbeMux : public HandlerInboundHttp2<EchoTestHandler>
    {
    public:
        std::vector<uint32_t> opens;
        std::vector<uint32_t> closes;
        std::vector<std::pair<uint32_t, std::string>> headers;
        std::vector<std::pair<uint32_t, std::string>> data;
        std::vector<http::Request> requests;
        std::optional<STREAM_ERROR> error;
        std::string why;

        using HandlerInboundHttp2<EchoTestHandler>::connRecvWindow_;
        using HandlerInboundHttp2<EchoTestHandler>::stream;

        [[nodiscard]] uint32_t streamRecvLimit() const noexcept { return streamRecvLimit_; }

        void onStreamOpen(uint32_t id) noexcept override { opens.push_back(id); }
        void onStreamClose(uint32_t id) noexcept override { closes.push_back(id); }
        void onStreamHeaders(uint32_t id, std::string_view block) noexcept override
        {
            headers.emplace_back(id, std::string(block));
        }
        void onHttpRequestHeaders(uint32_t, const http::Request &request) noexcept override
        {
            requests.push_back(request);
        }
        void onStreamData(uint32_t id, std::string_view bytes) noexcept override
        {
            data.emplace_back(id, std::string(bytes));
        }
        void onProtocolError(STREAM_ERROR code, std::string_view reason) noexcept override
        {
            error = code;
            why.assign(reason);
        }

        // 追加一个完整帧，然后让多路复用器尽可能读取并处理。
        void push(const Frame &frame)
        {
            std::string bytes;
            appendFrame(bytes, frame);
            [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
            handle();
        }

        // 获取多路复用器写入的所有数据，并将其重新解码为帧列表。
        std::vector<Frame> takeFrames()
        {
            std::string bytes;
            while (hasResponse())
                bytes += takeResponse();
            std::vector<Frame> frames;
            RequestBuffer in;
            if (!bytes.empty())
            {
                [[maybe_unused]] auto _ = in.append(bytes);
            }
            FrameDecoder decoder;
            while (in.readableBytes() > 0)
            {
                auto parsed = decoder.next(in);
                if (!parsed || !parsed->has_value())
                    break;
                frames.push_back(std::move(parsed->value()));
            }
            return frames;
        }

        // 预先发送本端 SETTINGS 并消费其输出，
        // 使得后续断言仅关注被测场景自身生成的帧。
        void warmUp()
        {
            [[maybe_unused]] auto preface = appendRequest(kClientPreface);
            handle();
            takeFrames();
        }
    };

    class StreamInterfaceMux : public HandlerInboundHttp2<Handler>
    {
    public:
        using HandlerInboundHttp2<Handler>::stream;

        void push(const Frame &frame)
        {
            std::string bytes;
            appendFrame(bytes, frame);
            [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
            handle();
        }

        std::vector<Frame> takeFrames()
        {
            std::string bytes;
            while (hasResponse())
            {
                bytes += takeResponse();
            }
            std::vector<Frame> frames;
            RequestBuffer input;
            if (!bytes.empty())
            {
                [[maybe_unused]] auto _ = input.append(bytes);
            }
            FrameDecoder decoder;
            while (input.readableBytes() > 0)
            {
                auto parsed = decoder.next(input);
                if (!parsed || !parsed->has_value())
                {
                    break;
                }
                frames.push_back(std::move(parsed->value()));
            }
            return frames;
        }

        void warmUp()
        {
            [[maybe_unused]] auto _ = appendRequest(kClientPreface);
            handle();
            [[maybe_unused]] auto frames = takeFrames();
        }
    };

    [[nodiscard]] size_t countOfType(const std::vector<Frame> &frames, FRAME_TYPE type)
    {
        return static_cast<size_t>(
            std::count_if(frames.begin(), frames.end(), [type](const Frame &f) { return f.type == type; }));
    }
} // namespace

TEST(HandlerOutboundHttp2, SendsRequestAndCollectsResponse)
{
    http::RequestHead request;
    request.method = "GET";
    request.scheme = "https";
    request.authority = "example.com";
    request.target = "/resource";
    request.headers.push_back({"user-agent", "mynet-test"});

    handler::HandlerOutboundHttp2 client;
    bool completed = false;
    http::Response collected;
    auto opened = client.openRequest(std::move(request));
    ASSERT_TRUE(opened.has_value());
    opened->response.setEvents({
        .onHeaders =
            [&](const http::ResponseHead &head)
        {
            collected.statusCode = head.statusCode;
            collected.headers = head.headers;
        },
        .onBodyChunk = [&](std::string_view chunk) { collected.body.append(chunk); },
        .onComplete = [&] { completed = true; },
    });
    ASSERT_TRUE(opened->request.finish());
    client.handle();

    std::string outbound;
    while (client.hasResponse())
    {
        outbound += client.takeResponse();
    }
    ASSERT_TRUE(outbound.starts_with(Http2Parser::kClientPreface));

    RequestBuffer requestBuffer;
    ASSERT_TRUE(requestBuffer.append(outbound.data() + Http2Parser::kClientPreface.size(),
                                     outbound.size() - Http2Parser::kClientPreface.size()));
    FrameDecoder frameDecoder;
    auto settings = frameDecoder.next(requestBuffer);
    auto headers = frameDecoder.next(requestBuffer);
    ASSERT_TRUE(settings && settings->has_value());
    ASSERT_TRUE(headers && headers->has_value());
    EXPECT_EQ((**settings).type, FRAME_TYPE::SETTINGS);
    ASSERT_EQ((**headers).type, FRAME_TYPE::HEADERS);

    HpackDecoder requestDecoder;
    auto decodedRequest = requestDecoder.decode((**headers).payload);
    ASSERT_TRUE(decodedRequest);
    const auto parsedRequest = http::requestFromHeaderBlock(2, *decodedRequest);
    EXPECT_EQ(parsedRequest.method, "GET");
    EXPECT_EQ(parsedRequest.scheme, "https");
    EXPECT_EQ(parsedRequest.authority, "example.com");
    EXPECT_EQ(parsedRequest.target, "/resource");

    http::Response response;
    response.statusCode = 200;
    response.headers.push_back({"content-type", "text/plain"});
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
    const auto encodedResponse = HpackEncoder::encode(http::responseToHeaderBlock(response));
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = encodedResponse});
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::DATA,
                                   .flags = FrameFlags::kEndStream,
                                   .payload = "response body"});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    ASSERT_TRUE(completed);
    EXPECT_EQ(collected.statusCode, 200);
    EXPECT_EQ(collected.body, "response body");
    ASSERT_EQ(collected.headers.size(), 1u);
    EXPECT_EQ(collected.headers.front().name, "content-type");
}

TEST(HandlerOutboundHttp2, RespectsRequestFlowControlAndResumesOnWindowUpdate)
{
    http::RequestHead request;
    request.method = "POST";
    request.scheme = "https";
    request.authority = "example.com";
    request.target = "/upload";
    handler::HandlerOutboundHttp2 client;
    auto opened = client.openRequest(std::move(request));
    ASSERT_TRUE(opened.has_value());
    EXPECT_EQ(opened->request.write(std::string(70000, 'x')), http::WriteStatus::OK);
    ASSERT_TRUE(opened->request.finish());
    client.handle();

    std::string outbound;
    while (client.hasResponse())
    {
        outbound += client.takeResponse();
    }
    ASSERT_TRUE(outbound.starts_with(Http2Parser::kClientPreface));

    RequestBuffer requestBuffer;
    ASSERT_TRUE(requestBuffer.append(outbound.data() + Http2Parser::kClientPreface.size(),
                                     outbound.size() - Http2Parser::kClientPreface.size()));
    FrameDecoder frameDecoder;
    size_t sentBytes = 0;
    while (requestBuffer.readableBytes() >= frame::kHeaderBytes)
    {
        auto parsed = frameDecoder.next(requestBuffer);
        ASSERT_TRUE(parsed && parsed->has_value());
        if ((**parsed).type == FRAME_TYPE::DATA)
        {
            sentBytes += (**parsed).payload.size();
            EXPECT_FALSE((**parsed).hasFlag(FrameFlags::kEndStream));
        }
    }
    EXPECT_EQ(sentBytes, 65535u);

    std::string updates;
    std::string increment;
    frame::appendBigEndian32(increment, 5000);
    appendFrame(updates, FrameView{.streamId = 0, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = increment});
    appendFrame(updates, FrameView{.streamId = 1, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = increment});
    ASSERT_TRUE(client.appendRequest(updates));
    client.handle();

    outbound.clear();
    while (client.hasResponse())
    {
        outbound += client.takeResponse();
    }
    ASSERT_TRUE(requestBuffer.append(outbound));
    sentBytes = 0;
    bool ended = false;
    while (requestBuffer.readableBytes() >= frame::kHeaderBytes)
    {
        auto parsed = frameDecoder.next(requestBuffer);
        ASSERT_TRUE(parsed && parsed->has_value());
        ASSERT_EQ((**parsed).type, FRAME_TYPE::DATA);
        sentBytes += (**parsed).payload.size();
        ended = (**parsed).hasFlag(FrameFlags::kEndStream);
    }
    EXPECT_EQ(sentBytes, 4465u);
    EXPECT_TRUE(ended);
}

TEST(HandlerOutboundHttp2, MultiplexesConcurrentRequestsAndInterleavedResponses)
{
    handler::HandlerOutboundHttp2 client;
    std::vector<http::Response> completed;
    auto makeRequest = [](std::string target)
    {
        http::RequestHead request;
        request.method = "GET";
        request.scheme = "https";
        request.authority = "example.com";
        request.target = std::move(target);
        return request;
    };
    auto first = client.openRequest(makeRequest("/first"));
    auto second = client.openRequest(makeRequest("/second"));
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_TRUE(first->request.finish());
    EXPECT_TRUE(second->request.finish());
    EXPECT_EQ(client.activeStreams(), 2u);

    auto attach = [&completed](http::OutgoingRequest &out)
    {
        auto resp = std::make_shared<http::Response>();
        out.response.setEvents({
            .onHeaders = [resp](const http::ResponseHead &h) { resp->statusCode = h.statusCode; },
            .onBodyChunk = [resp](std::string_view c) { resp->body.append(c); },
            .onComplete = [resp, &completed] { completed.push_back(*resp); },
        });
    };
    attach(*first);
    attach(*second);

    client.handle();
    std::string outbound;
    while (client.hasResponse())
    {
        outbound += client.takeResponse();
    }
    ASSERT_TRUE(outbound.starts_with(Http2Parser::kClientPreface));
    RequestBuffer requestBuffer;
    ASSERT_TRUE(requestBuffer.append(std::string_view(outbound).substr(Http2Parser::kClientPreface.size())));
    FrameDecoder frameDecoder;
    std::vector<uint32_t> requestStreamIds;
    while (requestBuffer.readableBytes() >= frame::kHeaderBytes)
    {
        auto parsed = frameDecoder.next(requestBuffer);
        ASSERT_TRUE(parsed && parsed->has_value());
        if ((**parsed).type == FRAME_TYPE::HEADERS)
        {
            requestStreamIds.push_back((**parsed).streamId);
        }
    }
    EXPECT_EQ(requestStreamIds, (std::vector<uint32_t>{1, 3}));

    http::Response firstResponse;
    firstResponse.statusCode = 200;
    http::Response secondResponse;
    secondResponse.statusCode = 201;
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 3,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(secondResponse))});
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(firstResponse))});
    appendFrame(
        inbound,
        FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = FrameFlags::kEndStream, .payload = "first"});
    appendFrame(
        inbound,
        FrameView{.streamId = 3, .type = FRAME_TYPE::DATA, .flags = FrameFlags::kEndStream, .payload = "second"});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    ASSERT_EQ(completed.size(), 2u);
    EXPECT_EQ(completed[0].statusCode, 200);
    EXPECT_EQ(completed[0].body, "first");
    EXPECT_EQ(completed[1].statusCode, 201);
    EXPECT_EQ(completed[1].body, "second");
    EXPECT_EQ(client.activeStreams(), 0u);
}

TEST(HandlerOutboundHttp2, QueuesStreamsUntilPeerConcurrencyLimitAllowsThem)
{
    handler::HandlerOutboundHttp2 client;
    http::RequestHead request;
    request.method = "GET";
    request.scheme = "https";
    request.authority = "example.com";
    request.target = "/";
    const auto first = client.openRequest(request);
    ASSERT_TRUE(first.has_value());
    EXPECT_TRUE(first->request.finish());
    client.handle();
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    std::string settingsFrame;
    appendFrame(settingsFrame,
                FrameView{.streamId = 0,
                          .type = FRAME_TYPE::SETTINGS,
                          .flags = 0,
                          .payload = setting(std::to_underlying(http2::SETTINGS_ID::MAX_CONCURRENT_STREAMS), 1)});
    ASSERT_TRUE(client.appendRequest(settingsFrame));
    client.handle();
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    const auto second = client.openRequest(request);
    ASSERT_TRUE(second.has_value());
    EXPECT_TRUE(second->request.finish());
    EXPECT_EQ(client.activeStreams(), 2u);
    client.handle();
    EXPECT_FALSE(client.hasResponse());

    http::Response response;
    response.statusCode = 200;
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(response))});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    std::string outbound;
    while (client.hasResponse())
    {
        outbound += client.takeResponse();
    }
    RequestBuffer requestBuffer;
    ASSERT_TRUE(requestBuffer.append(outbound));
    FrameDecoder frameDecoder;
    bool sawSecondHeaders = false;
    while (requestBuffer.readableBytes() >= frame::kHeaderBytes)
    {
        auto parsed = frameDecoder.next(requestBuffer);
        ASSERT_TRUE(parsed && parsed->has_value());
        sawSecondHeaders =
            sawSecondHeaders || ((**parsed).type == FRAME_TYPE::HEADERS && (**parsed).streamId == 3u);
    }
    EXPECT_TRUE(sawSecondHeaders);
    EXPECT_EQ(client.activeStreams(), 1u);
}

TEST(HandlerInboundHttp2, FirstProcessAnnouncesSettings)
{
    ProbeMux mux;
    mux.handle();
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::SETTINGS);
    EXPECT_EQ(frames[0].streamId, 0u);
    EXPECT_EQ(frames[0].flags, 0);
    ASSERT_EQ(frames[0].payload.size() % 6, 0u);
    EXPECT_EQ(frames[0].payload.size(), 24u); // 包含 4 项设置（每项 6 字节）

    bool sawStreams = false;
    bool sawWindow = false;
    bool sawFrameSize = false;
    bool sawHeaderList = false;
    for (size_t off = 0; off + 6 <= frames[0].payload.size(); off += 6)
    {
        const uint16_t id = settingIdAt(frames[0].payload, off);
        const uint32_t value = frame::readBigEndian32(frames[0].payload.data() + off + 2);
        if (id == http2::settings::kMaxConcurrentStreamsId)
        {
            sawStreams = true;
            EXPECT_EQ(value, static_cast<uint32_t>(mux.maxConcurrentStreams()));
        }
        if (id == http2::settings::kInitialWindowSizeId)
        {
            sawWindow = true;
            EXPECT_EQ(value, http2::settings::kInitialWindowSize);
        }
        if (id == http2::settings::kMaxFrameSizeId)
        {
            sawFrameSize = true;
            EXPECT_EQ(value, frame::kDefaultMaxFrameSize);
        }
        if (id == http2::settings::kMaxHeaderListSizeId)
        {
            sawHeaderList = true;
            // 宣告值必须与解码侧真正执行的上限一致，否则对端按宣告发送仍会被拒
            EXPECT_EQ(value, static_cast<uint32_t>(http2::hpack::kMaxHeaderListBytes));
        }
    }
    EXPECT_TRUE(sawStreams);
    EXPECT_TRUE(sawWindow);
    EXPECT_TRUE(sawFrameSize);
    EXPECT_TRUE(sawHeaderList);

    mux.handle(); // 设置帧仅宣告一次，而非每次调用都重复宣告
    EXPECT_FALSE(mux.hasResponse());
}

TEST(HandlerInboundHttp2, StreamHttp2ImplementsTheSharedByteStreamInterface)
{
    StreamInterfaceMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));

    bool readReady = false;
    auto *stream = mux.stream(1);
    ASSERT_NE(stream, nullptr);
    EXPECT_EQ(stream->id(), 1u);
    EXPECT_TRUE(stream->isOpen());
    EXPECT_EQ(stream->fd(), -1);
    stream->setReadReadyCallback([&readReady] { readReady = true; });

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "request"));
    EXPECT_TRUE(readReady);
    std::array<uint8_t, 16> buffer{};
    auto read = stream->readBytes(buffer);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(*read, 7u);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(buffer.data()), *read), "request");

    http::Response responseMessage;
    responseMessage.statusCode = 200;
    const std::string responseHeaders = HpackEncoder::encode(http::responseToHeaderBlock(responseMessage));
    ASSERT_TRUE(mux.sendHeaders(1, responseHeaders));
    const auto headerFrames = mux.takeFrames();
    ASSERT_EQ(headerFrames.size(), 1u);
    EXPECT_EQ(headerFrames.front().type, FRAME_TYPE::HEADERS);

    constexpr std::string_view response = "response";
    auto written = stream->writeBytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t *>(response.data()), response.size()));
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(*written, response.size());
    const auto frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames.front().type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames.front().payload, response);

    stream->closeChannel();
    EXPECT_EQ(mux.openStreams(), 0u);
    const auto closeFrames = mux.takeFrames();
    ASSERT_EQ(closeFrames.size(), 1u);
    EXPECT_EQ(closeFrames.front().type, FRAME_TYPE::RESET);
    EXPECT_EQ(closeFrames.front().streamId, 1u);
}

TEST(AcceptorHttp2, DispatchesRequestsToTheSharedStreamingHandler)
{
    bool requestHandled = false;
    AcceptorHttp2 acceptor("http2-test", "127.0.0.1", 0,
                                 [&requestHandled](http::IncomingRequest request)
                                 {
                                     requestHandled = true;
                                     EXPECT_EQ(request.head.method, "GET");
                                     EXPECT_EQ(request.head.target, "/");
                                     http::ResponseHead head;
                                     head.statusCode = 200;
                                     ASSERT_TRUE(request.response.begin(std::move(head)));
                                     ASSERT_EQ(request.response.write("ok"), http::WriteStatus::OK);
                                     ASSERT_TRUE(request.response.finish());
                                 });

    const std::string_view preface = HandlerInboundHttp2<>::kClientPreface;
    const auto initialBytes = std::span(reinterpret_cast<const uint8_t *>(preface.data()), preface.size());
    ASSERT_TRUE(acceptor.match(initialBytes));
    auto handler = acceptor.createHandler();
    auto *http2Handler = dynamic_cast<mynet::handler::HandlerInboundHttp2<> *>(handler.get());
    ASSERT_NE(http2Handler, nullptr);

    std::string input(preface);
    appendFrame(input, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
    appendFrame(input, FrameView{.streamId = 1,
                                 .type = FRAME_TYPE::HEADERS,
                                 .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                 .payload = kGetHeadersBlock});
    ASSERT_TRUE(http2Handler->appendRequest(input));
    http2Handler->handle();
    EXPECT_TRUE(requestHandled);

    std::string output;
    while (http2Handler->hasResponse())
    {
        output += http2Handler->takeResponse();
    }
    RequestBuffer responseBuffer;
    ASSERT_TRUE(responseBuffer.append(output));
    FrameDecoder decoder;
    bool sawResponseHeaders = false;
    bool sawResponseBody = false;
    bool sawEndStream = false;
    while (responseBuffer.readableBytes() > 0)
    {
        auto parsed = decoder.next(responseBuffer);
        ASSERT_TRUE(parsed);
        ASSERT_TRUE(parsed->has_value());
        const Frame &frame = **parsed;
        if (frame.streamId != 1)
        {
            continue;
        }
        sawResponseHeaders = sawResponseHeaders || frame.type == FRAME_TYPE::HEADERS;
        sawResponseBody = sawResponseBody || (frame.type == FRAME_TYPE::DATA && frame.payload == "ok");
        sawEndStream = sawEndStream || (frame.type == FRAME_TYPE::DATA && frame.hasFlag(FrameFlags::kEndStream));
    }
    EXPECT_TRUE(sawResponseHeaders);
    EXPECT_TRUE(sawResponseBody);
    EXPECT_TRUE(sawEndStream);
}

TEST(HandlerInboundHttp2, SettingsFromThePeerIsAcknowledgedAndNothingElseIsSent)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxConcurrentStreamsId, 8)));
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::SETTINGS);
    EXPECT_TRUE(frames[0].hasFlag(FrameFlags::kAck));
    EXPECT_TRUE(frames[0].payload.empty());
}

TEST(HandlerInboundHttp2, SettingsAckWithAPayloadIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, FrameFlags::kAck, std::string(1, 'x')));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
    EXPECT_EQ(countOfType(mux.takeFrames(), FRAME_TYPE::GOAWAY), 1u);
}

TEST(HandlerInboundHttp2, HeadersOpenAStreamAndItsDataEchoesBack)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.openStreams(), 1u);
    EXPECT_EQ(mux.lastPeerStreamId(), 1u);
    ASSERT_EQ(mux.opens.size(), 1u);
    EXPECT_EQ(mux.opens[0], 1u);
    ASSERT_EQ(mux.headers.size(), 1u);
    EXPECT_EQ(mux.headers[0].first, 1u);
    EXPECT_EQ(mux.headers[0].second, kGetHeadersBlock);
    ASSERT_EQ(mux.requests.size(), 1u);
    EXPECT_EQ(mux.requests[0].majorVersion, 2u);
    EXPECT_EQ(mux.requests[0].method, "GET");
    EXPECT_EQ(mux.requests[0].target, "/");
    EXPECT_TRUE(mux.takeFrames().empty()); // 仅收到首部帧时不产生回复帧

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "ping"));
    ASSERT_EQ(mux.data.size(), 1u);
    EXPECT_EQ(mux.data[0].first, 1u);
    EXPECT_EQ(mux.data[0].second, "ping");

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frames[0].payload, "ping");
    EXPECT_FALSE(frames[0].hasFlag(FrameFlags::kEndStream));
    EXPECT_EQ(mux.openStreams(), 1u);
    EXPECT_EQ(mux.connectionSendWindow(), http2::settings::kInitialWindowSize - 4u);
    EXPECT_TRUE(mux.closes.empty());
}

TEST(HandlerInboundHttp2, EndStreamAfterTheEchoClosesTheStream)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "bye"));

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 2u);
    EXPECT_EQ(frames[0].payload, "bye");
    EXPECT_FALSE(frames[0].hasFlag(FrameFlags::kEndStream));
    EXPECT_TRUE(frames[1].payload.empty());
    EXPECT_EQ(frames[1].type, FRAME_TYPE::DATA);
    EXPECT_TRUE(frames[1].hasFlag(FrameFlags::kEndStream));
    EXPECT_EQ(frames[1].streamId, 1u);
    EXPECT_EQ(mux.openStreams(), 0u);
    ASSERT_EQ(mux.closes.size(), 1u);
    EXPECT_EQ(mux.closes[0], 1u);
}

TEST(HandlerInboundHttp2, HeadersWithEndStreamCloseAnIdleStream)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, kGetHeadersBlock));
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_TRUE(frames[0].hasFlag(FrameFlags::kEndStream));
    EXPECT_TRUE(frames[0].payload.empty());
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, AReusedTombstoneSlotStartsWithCleanStreamFlags)
{
    ProbeMux mux;
    mux.setMaxConcurrentStreams(1);
    mux.warmUp();

    // 流 1 开启，完成一轮交互并关闭。其流表槽位
    // 变为带有历史状态（remoteEnded/finalSent）的墓碑标记。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "bye"));
    mux.takeFrames();
    ASSERT_EQ(mux.openStreams(), 0u);

    // 后续流 ID 更大、探测序列起始于同一槽位的流
    // （在 8 槽位表中流 ID 1 与 17 哈希值相同）复用该墓碑槽位。
    // 复用的槽位必须表现得如全新流一般：HEADERS 之后的 DATA 正常回显，
    // 不会误判为 END_STREAM 之后的非法流量，最终的 DATA 帧仍可顺利发送。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 17, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.push(makeFrame(FRAME_TYPE::DATA, 17, 0, "again"));
    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    mux.push(makeFrame(FRAME_TYPE::DATA, 17, FrameFlags::kEndStream, ""));

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 2u);
    EXPECT_EQ(frames[0].payload, "again");
    EXPECT_FALSE(frames[0].hasFlag(FrameFlags::kEndStream));
    EXPECT_EQ(frames[1].streamId, 17u);
    EXPECT_TRUE(frames[1].hasFlag(FrameFlags::kEndStream));
    EXPECT_EQ(mux.openStreams(), 0u);
    ASSERT_EQ(mux.opens.size(), 2u);
    EXPECT_EQ(mux.opens[1], 17u);
    ASSERT_EQ(mux.closes.size(), 2u);
    EXPECT_EQ(mux.closes[1], 17u);
}

TEST(HandlerInboundHttp2, PingIsAcknowledgedWithTheSamePayload)
{
    ProbeMux mux;
    mux.warmUp();

    const std::string opaque(8, '\x2a');
    mux.push(makeFrame(FRAME_TYPE::PING, 0, 0, opaque));
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::PING);
    EXPECT_TRUE(frames[0].hasFlag(FrameFlags::kAck));
    EXPECT_EQ(frames[0].payload, opaque);

    // 收到对端的 ACK 即宣告此轮 PING 结束，不应再次回复 PING。
    mux.push(makeFrame(FRAME_TYPE::PING, 0, FrameFlags::kAck, opaque));
    EXPECT_TRUE(mux.takeFrames().empty());
}

TEST(HandlerInboundHttp2, PingWithTheWrongPayloadLengthIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::PING, 0, 0, "short"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
}

TEST(HandlerInboundHttp2, AnEvenStreamIdIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 2, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
    EXPECT_FALSE(mux.goawayReceived());

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(countOfType(frames, FRAME_TYPE::GOAWAY), 1u);
    EXPECT_NE(mux.why.find("the peer may not open"), std::string::npos);
    EXPECT_TRUE(mux.opens.empty());
}

TEST(HandlerInboundHttp2, DataOnAStreamThatWasNeverOpenedIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "bytes"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_EQ(countOfType(mux.takeFrames(), FRAME_TYPE::GOAWAY), 1u);
}

TEST(HandlerInboundHttp2, ResetOnAFinishedStreamIsOnlyAReset)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, kGetHeadersBlock));
    mux.takeFrames(); // 流 1 已关闭，且编号小于等于 lastPeerStreamId_
    ASSERT_EQ(mux.openStreams(), 0u);

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "late"));
    EXPECT_FALSE(mux.error.has_value()); // 属于对端可自行恢复的竞态，非连接级错误
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::STREAM_CLOSED));
}

TEST(HandlerInboundHttp2, DataBiggerThanTheReceiveWindowIsAFlowControlError)
{
    // SETTINGS_MAX_FRAME_SIZE 只约束本端出站分片。要注入超过默认 16 KiB 的
    // 入站帧，必须抬高本端的接收上限（配置 -> applyHttp2Config）。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.http2.maxFrameSize = 1 << 20;
    mynet::publishMynetConfig(cfg);

    ProbeMux mux;
    mux.applyHttp2Config();
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(http2::settings::kInitialWindowSize + 1, 'x')));
    const bool closed = mux.closeAfterResponse();
    const auto goaways = countOfType(mux.takeFrames(), FRAME_TYPE::GOAWAY);
    mynet::publishMynetConfig(saved);

    EXPECT_EQ(mux.error, STREAM_ERROR::FLOW_CONTROL_ERROR);
    EXPECT_TRUE(closed);
    EXPECT_EQ(goaways, 1u);
}

TEST(HandlerInboundHttp2, WindowUpdateForTheConnectionGrowsTheSendWindow)
{
    ProbeMux mux;
    mux.warmUp();

    std::string increment;
    frame::appendBigEndian32(increment, 4 << 10);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, increment));
    EXPECT_EQ(mux.connectionSendWindow(), http2::settings::kInitialWindowSize + (4 << 10));

    std::string zero;
    frame::appendBigEndian32(zero, 0);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, zero));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
}

TEST(HandlerInboundHttp2, PushPromiseIsAProtocolErrorOnAServer)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::PUSH_PROMISE, 1, 0, "h"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_NE(mux.why.find("PUSH_PROMISE"), std::string::npos);
}

TEST(HandlerInboundHttp2, PriorityIsIgnoredAndLeavesTheConnectionAlone)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::PRIORITY, 1, 0, std::string(5, '\0')));
    EXPECT_FALSE(mux.error.has_value());
    EXPECT_FALSE(mux.closeAfterResponse());
    EXPECT_FALSE(mux.hasResponse());
    EXPECT_TRUE(mux.opens.empty()); // 优先级提示帧不构成新流
}

TEST(HandlerInboundHttp2, GoawayFromThePeerRefusesNewStreams)
{
    ProbeMux mux;
    mux.warmUp();

    std::string payload;
    frame::appendBigEndian32(payload, 1u);
    frame::appendBigEndian32(payload, 0u);
    mux.push(makeFrame(FRAME_TYPE::GOAWAY, 0, 0, payload));
    EXPECT_TRUE(mux.goawayReceived());
    EXPECT_TRUE(mux.takeFrames().empty());

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.openStreams(), 0u);
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 3u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::REFUSED_STREAM));
}

TEST(HandlerInboundHttp2, ShortGoawayPayloadIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::GOAWAY, 0, 0, "abc"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
}

TEST(HandlerInboundHttp2, MaxConcurrentStreamsBoundsTheStreamTable)
{
    ProbeMux mux;
    mux.setMaxConcurrentStreams(2);
    EXPECT_EQ(mux.maxConcurrentStreams(), 2u);
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.openStreams(), 2u);
    mux.takeFrames();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 5, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.openStreams(), 2u);
    EXPECT_FALSE(mux.error.has_value()); // 仅拒绝该流，不破坏连接
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 5u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::REFUSED_STREAM));
    ASSERT_EQ(mux.opens.size(), 2u);
}

TEST(HandlerInboundHttp2, AZeroStreamLimitIsClampedToOne)
{
    ProbeMux mux;
    mux.setMaxConcurrentStreams(0);
    EXPECT_EQ(mux.maxConcurrentStreams(), 1u);
    EXPECT_EQ(mux.streamPoolCapacity(), 1u);
}

TEST(HandlerInboundHttp2, AFrameSplitAcrossAppendsIsBufferedUntilWhole)
{
    ProbeMux mux;
    mux.warmUp();

    std::string bytes;
    appendFrame(bytes, makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    ASSERT_GT(bytes.size(), size_t{5});

    [[maybe_unused]] auto _ = mux.appendRequest(bytes.data(), 5);
    mux.handle();
    EXPECT_EQ(mux.openStreams(), 0u);
    EXPECT_TRUE(mux.headers.empty());

    [[maybe_unused]] auto _ = mux.appendRequest(bytes.data() + 5, static_cast<ssize_t>(bytes.size() - 5));
    mux.handle();
    EXPECT_EQ(mux.openStreams(), 1u);
    ASSERT_EQ(mux.headers.size(), 1u);
    EXPECT_EQ(mux.headers[0].second, kGetHeadersBlock);
}

TEST(HandlerInboundHttp2, AFrameLongerThanTheCeilingEndsTheConnection)
{
    ProbeMux mux;
    mux.warmUp();

    // 16385 字节比默认上限多 1 字节，帧结构本身合法：报错点在于其声明的载荷超长。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(frame::kDefaultMaxFrameSize + 1, 'x')));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(countOfType(frames, FRAME_TYPE::GOAWAY), 1u);
}

TEST(HandlerInboundHttp2, ResetReturnsTheConnectionToAFreshState)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    ASSERT_EQ(mux.openStreams(), 1u);

    mux.reset();
    EXPECT_EQ(mux.openStreams(), 0u);
    EXPECT_EQ(mux.lastPeerStreamId(), 0u);
    EXPECT_EQ(mux.connectionSendWindow(), http2::settings::kInitialWindowSize);
    EXPECT_FALSE(mux.goawayReceived());

    mux.handle(); // 重置后的连接重新对外宣告自身的设置帧
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::SETTINGS);
}

TEST(HandlerInboundHttp2, PaddedDataHasItsPaddingRemovedBeforeTheHandlerSeesIt)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    std::string payload;
    payload.push_back('\x03'); // 载荷内容之后紧跟 3 字节填充
    payload += "body";
    payload.append(3, '\0');
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kPadded, payload));

    ASSERT_EQ(mux.data.size(), 1u);
    EXPECT_EQ(mux.data[0].second, "body");
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].payload, "body");
}

TEST(HandlerInboundHttp2, PaddingLongerThanThePayloadIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    std::string payload;
    payload.push_back('\x7f'); // 1 字节载荷却声明含有 127 字节填充（越界）
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kPadded, payload));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_NE(mux.why.find("padding"), std::string::npos);
}

TEST(HandlerInboundHttp2, WindowUpdateConnectionOverflowIsFlowControlError)
{
    ProbeMux mux;
    mux.warmUp();

    std::string increment;
    frame::appendBigEndian32(increment, 0x7fffffffu);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, increment));
    EXPECT_EQ(mux.error, STREAM_ERROR::FLOW_CONTROL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, WindowUpdateStreamOverflowIsReset)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    std::string increment;
    frame::appendBigEndian32(increment, 0x7fffffffu);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, increment));

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::FLOW_CONTROL_ERROR));
    EXPECT_EQ(mux.stream(1), nullptr); // 流发生流控错误后必须被关闭回收，防止槽位泄漏
}

TEST(HandlerInboundHttp2, StreamWindowUpdateZeroIncrementResetsAndClosesStream)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    ASSERT_NE(mux.stream(1), nullptr);

    std::string zero;
    frame::appendBigEndian32(zero, 0);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, zero));

    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::PROTOCOL_ERROR));
    EXPECT_EQ(mux.stream(1), nullptr); // 增量为 0 的流控错误同样必须关闭回收流槽位
}

TEST(HandlerInboundHttp2, PriorityFrameWrongPayloadLengthSendsFrameSizeError)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    // PRIORITY 帧载荷必须精确为 5 字节，若不符则应发送 FRAME_SIZE_ERROR 重置流
    mux.push(makeFrame(FRAME_TYPE::PRIORITY, 1, 0, "1234")); // 4 字节
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::FRAME_SIZE_ERROR));
}

TEST(HandlerInboundHttp2, RstStreamOnIdleStreamIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    std::string errCode;
    frame::appendBigEndian32(errCode, std::to_underlying(STREAM_ERROR::CANCEL));
    mux.push(makeFrame(FRAME_TYPE::RESET, 99, 0, errCode));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, SettingsInitialWindowSizeOverflowIsFlowControlError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kInitialWindowSizeId, 0x80000000u)));
    EXPECT_EQ(mux.error, STREAM_ERROR::FLOW_CONTROL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, SettingsInvalidMaxFrameSizeIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    // HTTP/2 规范中最大帧大小小于 16384 是非法的
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxFrameSizeId, 1024)));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, DataOnConnectionStreamIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::DATA, 0, 0, "payload"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, PriorityOnConnectionStreamIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::PRIORITY, 0, 0, "12345"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, WindowUpdateOnIdleStreamIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    std::string increment;
    frame::appendBigEndian32(increment, 1024);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 77, 0, increment));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, UnexpectedContinuationFrameIsProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, 0, "headerblock"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, InitialWindowReductionPausesStreamUntilWindowUpdate)
{
    ProbeMux mux;
    mux.warmUp();

    // 发送 HEADERS 开启流 1
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    // 将初始流控窗口大小缩小至 0
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kInitialWindowSizeId, 0)));
    mux.takeFrames();

    // 向流 1 发送数据——因 sendWindow <= 0，数据应排队挂起
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "hello"));
    EXPECT_TRUE(mux.takeFrames().empty()); // 不应发出 DATA 帧

    // 发送 WINDOW_UPDATE 恢复发送窗口
    std::string increment;
    frame::appendBigEndian32(increment, 1000);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, increment));

    // 此时挂起的数据应被正常推送发送
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].payload, "hello");
}

TEST(HandlerInboundHttp2, StreamWithMultipleResponsesSendsAllPartsBeforeEndStream)
{
    TwoPartMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    [[maybe_unused]] auto _ = mux.takeFrames();

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "ping"));
    const std::vector<Frame> frames = mux.takeFrames();

    ASSERT_EQ(frames.size(), 3u);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].payload, "part1_");

    EXPECT_EQ(frames[1].streamId, 1u);
    EXPECT_EQ(frames[1].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[1].payload, "part2");

    EXPECT_EQ(frames[2].streamId, 1u);
    EXPECT_EQ(frames[2].type, FRAME_TYPE::DATA);
    EXPECT_TRUE(frames[2].hasFlag(FrameFlags::kEndStream));
    EXPECT_TRUE(frames[2].payload.empty());
}

TEST(HandlerInboundHttp2, SettingsInitialWindowDeltaOverflowIsFlowControlError)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    [[maybe_unused]] auto _ = mux.takeFrames();

    std::string increment;
    frame::appendBigEndian32(increment, 1000);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, increment));

    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kInitialWindowSizeId, 0x7fffffff)));

    EXPECT_EQ(mux.error, STREAM_ERROR::FLOW_CONTROL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, RapidResetFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    std::string resetPayload;
    frame::appendBigEndian32(resetPayload, std::to_underlying(STREAM_ERROR::CANCEL));

    for (uint32_t i = 1; i <= 205; i += 2)
    {
        mux.push(makeFrame(FRAME_TYPE::HEADERS, i, FrameFlags::kEndHeaders, kGetHeadersBlock));
        mux.push(makeFrame(FRAME_TYPE::RESET, i, 0, resetPayload));
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, PingFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    for (int i = 0; i < 70; ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::PING, 0, 0, "12345678"));
        // 连接层在每次 handle() 之后搬运响应；这里同样每轮取走 ACK，
        // 否则出站背压会先停住解码，PING 泛洪就无从累积。
        mux.takeFrames();
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, HeadersAreAssembledAcrossContinuations)
{
    ProbeMux mux;
    mux.warmUp();

    // 首部块拆成 HEADERS + 两片 CONTINUATION，只有最后一片带 END_HEADERS。
    // 分片边界可以落在 HPACK 字段中间，重组后必须能正常解码。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, kGetHeadersBlock.substr(0, 1)));
    EXPECT_FALSE(mux.error.has_value());
    EXPECT_TRUE(mux.headers.empty()); // 未收齐前不通知应用

    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, 0, kGetHeadersBlock.substr(1, 1)));
    EXPECT_FALSE(mux.error.has_value());

    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, FrameFlags::kEndHeaders, ""));
    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    ASSERT_EQ(mux.headers.size(), 1u);
    EXPECT_EQ(mux.headers[0].second, kGetHeadersBlock);
    EXPECT_EQ(mux.openStreams(), 1u);
}

TEST(HandlerInboundHttp2, APriorityFlagSurvivesHeaderBlockFragmentation)
{
    ProbeMux mux;
    mux.warmUp();

    // HEADERS 带 PRIORITY(0x20) 时开头是 5 字节优先级字段，重组前必须先剥离。
    std::string first = std::string(5, '\0') + std::string(kGetHeadersBlock.substr(0, 1));
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kPriority, first));
    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, FrameFlags::kEndHeaders, kGetHeadersBlock.substr(1)));

    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    ASSERT_EQ(mux.headers.size(), 1u);
    EXPECT_EQ(mux.headers[0].second, kGetHeadersBlock);
}

TEST(HandlerInboundHttp2, AnInterleavedFrameEndsTheConnection)
{
    ProbeMux mux;
    mux.warmUp();

    // RFC 9113 §6.2：首部块分片期间不允许插入任何其他帧（其他流或连接级都不行）。
    // 这也是 CVE-2024-27983 的防线：不能靠穿插廉价帧重置首部累积状态。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, kGetHeadersBlock.substr(0, 1)));
    mux.push(makeFrame(FRAME_TYPE::PING, 0, 0, "12345678"));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
    EXPECT_NE(mux.why.find("fragmented header block"), std::string::npos);
}

TEST(HandlerInboundHttp2, ContinuationOnAnotherStreamEndsTheConnection)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, kGetHeadersBlock.substr(0, 1)));
    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 3, FrameFlags::kEndHeaders, kGetHeadersBlock.substr(1)));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, ContinuationFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    // 零长 CONTINUATION 洪水：字节上限拦不住，由专门的空帧计数上限拦截
    // （总片数上限只是兜底，不应用来误杀"片小而合规"的客户端）。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, kGetHeadersBlock.substr(0, 1)));
    for (int i = 0; i < 300 && !mux.error.has_value(); ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, 0, ""));
    }
    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

namespace
{
    // 增量索引字面量（新名称）：D. huffman 关闭，便于精确控制字节数
    [[nodiscard]] std::string indexedLiteral(std::string_view name, std::string_view value)
    {
        std::string out;
        out.push_back('\x40');
        http2::hpack::encodeInteger(out, 7, 0x00, name.size());
        out += name;
        http2::hpack::encodeInteger(out, 7, 0x00, value.size());
        out += value;
        return out;
    }
} // namespace

TEST(HandlerInboundHttp2, AnOversizedFragmentedHeaderBlockResetsOnlyThatStream)
{
    ProbeMux mux;
    mux.warmUp();

    // 合法 HPACK、但解压后列表规模超过 64 KiB 的首部块，分 4 片送到。
    // 块本身必须真的被解码：跳过它会让动态表与对端失步。超限只能重置该流。
    std::string block(3, '\0');
    block[0] = static_cast<char>(0x82); // :method GET
    block[1] = static_cast<char>(0x86); // :scheme http
    block[2] = static_cast<char>(0x84); // :path /
    const std::string value(200, 'v');
    for (int i = 0; i < 300; ++i) // 300 * (7+200+32) ≈ 71 KiB 列表开销
    {
        block += indexedLiteral("x-f" + std::to_string(i), value);
    }
    ASSERT_GT(block.size(), size_t{0});

    constexpr size_t kChunk = 16384;
    const size_t fragments = (block.size() + kChunk - 1) / kChunk;
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, block.substr(0, kChunk)));
    for (size_t i = 1; i < fragments; ++i)
    {
        const bool last = (i + 1 == fragments);
        mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, last ? FrameFlags::kEndHeaders : 0,
                           block.substr(i * kChunk, kChunk)));
    }

    EXPECT_FALSE(mux.error.has_value()) << "an oversized header list is a stream error, not a connection one: "
                                        << mux.why;
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));

    // 连接仍然可用：解码器已完整走过该块，动态表保持同步
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_FALSE(mux.error.has_value()) << mux.why;
    EXPECT_EQ(mux.openStreams(), 1u);
}

TEST(HandlerInboundHttp2, ThePeerHeaderListLimitBoundsResponseHeaders)
{
    ProbeMux mux;
    mux.warmUp();
    EXPECT_TRUE(mux.sendHeaders(1, "h", false) == false); // 流尚不存在

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    // 对端宣告 64 字节的首部列表上限：超限的响应首部应在本地就被拒绝，
    // 而不是发出去等对方用 GOAWAY/ENHANCE_YOUR_CALM 拆连接。
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxHeaderListSizeId, 64)));
    mux.takeFrames();

    http::ResponseHead oversized;
    oversized.headers.push_back({"x-big", std::string(200, 'a')});
    EXPECT_FALSE(mux.sendResponseHead(1, oversized));

    // 绝不能静默丢响应：那会在对端留下"没有 HEADERS 的 END_STREAM"，
    // 只能按连接级协议错误处理。显式 RST 才是可恢复结果。
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, SettingsFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    // CVE-2019-9515 Settings Flood 防御验证：连续未确认的 SETTINGS 帧触发限流
    for (int i = 0; i < 20; ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, {}));
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, EmptyFrameFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    // CVE-2019-9518 Empty Frame Flood 防御验证：连续空 DATA 帧触发限流
    for (int i = 0; i < 40; ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, ""));
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, WindowUpdateFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    std::string increment;
    frame::appendBigEndian32(increment, 1);

    // CVE-2019-9511 / CVE-2019-9513 Window Update Flood 防御验证
    for (int i = 0; i < 110; ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, increment));
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, PriorityFloodTriggersEnhanceYourCalm)
{
    ProbeMux mux;
    mux.warmUp();

    // CVE-2019-9513 Priority Flood 防御验证
    for (int i = 0; i < 70; ++i)
    {
        mux.push(makeFrame(FRAME_TYPE::PRIORITY, 1, 0, std::string(5, '\0')));
        if (mux.error.has_value())
            break;
    }

    EXPECT_EQ(mux.error, STREAM_ERROR::ENHANCE_YOUR_CALM);
    EXPECT_TRUE(mux.closeAfterResponse());
}

TEST(HandlerInboundHttp2, PaddedDataDeductsEntirePayloadFromWindow)
{
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    const uint32_t connWinBefore = mux.connRecvWindow_;
    const uint32_t streamWinBefore = mux.stream(1)->recvWindow;

    // 载荷构成: 1 字节 padlen(=10) + 4 字节数据("data") + 10 字节填充 = 15 字节
    std::string payload;
    payload.push_back('\x0a'); // 10 字节填充
    payload += "data";
    payload.append(10, '\0');

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kPadded, payload));

    // RFC 7540 §6.1 要求扣减全部 15 字节，而非剥离后的 4 字节
    EXPECT_EQ(connWinBefore - mux.connRecvWindow_, 15u);
    EXPECT_EQ(streamWinBefore - mux.stream(1)->recvWindow, 15u);
}

TEST(HandlerInboundHttp2, GoawayClosesStreamsAboveLastStreamId)
{
    ProbeMux mux;
    mux.warmUp();

    // 开启流 1 和流 3
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    EXPECT_EQ(mux.openStreams(), 2u);

    // 对端发送 GOAWAY，lastStreamId = 1
    std::string goawayPayload;
    frame::appendBigEndian32(goawayPayload, 1); // lastStreamId = 1
    frame::appendBigEndian32(goawayPayload, std::to_underlying(STREAM_ERROR::NO_ERROR));
    mux.push(makeFrame(FRAME_TYPE::GOAWAY, 0, 0, goawayPayload));

    // RFC 7540 §6.8: 流 3 (> lastStreamId) 必须已被关闭
    EXPECT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(3), nullptr);
    EXPECT_EQ(mux.openStreams(), 1u);
}

// ---- 慢读背压（readPaused）：出站响应未排空时暂停流级窗口信用恢复 ----

// handle() 一次性产出 128KiB 响应：超出对端默认发送窗口（65535），
// 迫使出站数据驻留在流槽位（pending / handler 队列）中，模拟慢读对端。
class BigReplyHandler : public Handler
{
public:
    void handle()
    {
        if (requestBytes() > 0)
        {
            requestClear();
            [[maybe_unused]] auto _ = pushResponse(std::string(69632, 'r')); // 65535+4097：必驻留且一轮可排空
        }
    }
};

class BigReplyMux : public HandlerInboundHttp2<BigReplyHandler>
{
public:
    using HandlerInboundHttp2<BigReplyHandler>::connRecvWindow_;
    using HandlerInboundHttp2<BigReplyHandler>::stream;

    std::optional<STREAM_ERROR> error;
    std::string why;

    void onProtocolError(STREAM_ERROR code, std::string_view reason) noexcept override
    {
        error = code;
        why.assign(reason);
    }

    void push(const Frame &frame)
    {
        std::string bytes;
        appendFrame(bytes, frame);
        [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
        handle();
    }

    std::vector<Frame> takeFrames()
    {
        std::string bytes;
        while (hasResponse())
            bytes += takeResponse();
        std::vector<Frame> frames;
        RequestBuffer in;
        if (!bytes.empty())
        {
            [[maybe_unused]] auto _ = in.append(bytes);
        }
        // 本地解码上限对齐测试注入的 SETTINGS_MAX_FRAME_SIZE（1MiB）：
        // mux 按协商上限发送大 DATA 帧（65535/69632 字节），默认 16KiB 解码上限会误判 FRAME_TOO_LARGE。
        FrameDecoder decoder;
        decoder.setMaxFrameSize(1u << 20);
        while (in.readableBytes() > 0)
        {
            auto parsed = decoder.next(in);
            if (!parsed || !parsed->has_value())
                break;
            frames.push_back(std::move(parsed->value()));
        }
        return frames;
    }

    void warmUp()
    {
        [[maybe_unused]] auto preface = appendRequest(kClientPreface);
        handle();
        [[maybe_unused]] auto _ = takeFrames();
        push(makeFrame(FRAME_TYPE::SETTINGS, 0, FrameFlags::kAck, {}));
    }
};

TEST(HandlerInboundHttp2, SlowReaderPausesStreamLevelWindowCredit)
{
    // 本端接收上限抬到 1 MiB：测试注入 40 KiB 的 DATA 帧，超过默认 16 KiB
    // 会被（正确地）判为超长帧。对端 SETTINGS 只影响本端出站分片。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.http2.maxFrameSize = 1 << 20;
    mynet::publishMynetConfig(cfg);

    BigReplyMux mux;
    mux.applyHttp2Config();
    mux.warmUp();

    // 对端宣告 1 MiB 的接收上限，允许本端以单帧发出 69632 字节响应。
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxFrameSizeId, 1 << 20)));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    auto countStreamWindowUpdates = [&mux]
    {
        size_t n = 0;
        for (const Frame &f : mux.takeFrames())
        {
            if (f.type == FRAME_TYPE::WINDOW_UPDATE && f.streamId == 1u)
                ++n;
        }
        return n;
    };

    // 第一轮注入：响应 69632 > 对端发送窗口 65535，出站驻留 → 置 readPaused。
    // 本轮窗口信用照常恢复（对已收数据负责），流级 WINDOW_UPDATE 正常发出。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(40u * 1024u, 'a')));
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->recvWindow, http2::settings::kInitialWindowSize);
    EXPECT_EQ(countStreamWindowUpdates(), 1u);

    // 第二轮注入（readPaused 生效）：窗口跌破阈值但不再恢复、不发流级 WINDOW_UPDATE。
    // 修复前此处会恢复到 65535 并发 WINDOW_UPDATE —— 慢读放大正是从这一步开始。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(40u * 1024u, 'b')));
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->recvWindow, http2::settings::kInitialWindowSize - 40u * 1024u);
    EXPECT_EQ(countStreamWindowUpdates(), 0u);

    // 榨干剩余流级窗口（24575）：窗口归零且依然不被恢复。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(24575u, 'c')));
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->recvWindow, 0u);
    EXPECT_EQ(countStreamWindowUpdates(), 0u);

    // 窗口为 0 后再注入即触发流控错误：对端被真正阻断，放大链路被切断。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "x"));
    mynet::publishMynetConfig(saved);
    EXPECT_EQ(mux.error, STREAM_ERROR::FLOW_CONTROL_ERROR);
}

TEST(HandlerInboundHttp2, DrainingOutboundRestoresPausedStreamWindow)
{
    // 本端接收上限抬到 1 MiB：测试注入 40 KiB 的 DATA 帧，超过默认 16 KiB
    // 会被（正确地）判为超长帧。对端 SETTINGS 只影响本端出站分片。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.http2.maxFrameSize = 1 << 20;
    mynet::publishMynetConfig(cfg);

    BigReplyMux mux;
    mux.applyHttp2Config();
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxFrameSizeId, 1 << 20)));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    // 第一轮注入：出站驻留 4097 字节，readPaused 置位，流级窗口恢复到 65535。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(40u * 1024u, 'a')));
    ASSERT_NE(mux.stream(1), nullptr);
    ASSERT_EQ(mux.stream(1)->recvWindow, http2::settings::kInitialWindowSize);
    mux.takeFrames();

    // 第二轮注入：readPaused 生效，流级窗口停在 24575。
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(40u * 1024u, 'b')));
    ASSERT_NE(mux.stream(1), nullptr);
    ASSERT_EQ(mux.stream(1)->recvWindow, http2::settings::kInitialWindowSize - 40u * 1024u);
    mux.takeFrames();

    // 对端补发送侧信用（连接级先恢复 pumpAll 的推进条件，流级随后真正推进发送），
    // 多路复用器把驻留响应（4097 + 69632）全部排空。
    std::string connInc;
    frame::appendBigEndian32(connInc, 1u << 20);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, connInc));
    std::string streamInc;
    frame::appendBigEndian32(streamInc, 1u << 20);
    mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, streamInc));

    // 出站排空后补发流级窗口恢复：increment = 65535 - 24575 = 40960。
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 3u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].payload.size(), 4097u);
    EXPECT_EQ(frames[1].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[1].payload.size(), 69632u);
    EXPECT_EQ(frames[2].type, FRAME_TYPE::WINDOW_UPDATE);
    EXPECT_EQ(frames[2].streamId, 1u);
    const auto *p = reinterpret_cast<const unsigned char *>(frames[2].payload.data());
    const uint32_t increment = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    EXPECT_EQ(increment, 40u * 1024u);
    mynet::publishMynetConfig(saved);
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->recvWindow, http2::settings::kInitialWindowSize);
}

TEST(HandlerInboundHttp2, LifecycleAndFd)
{
    HandlerInboundHttp2 mux;
    EXPECT_EQ(mux.fd(), -1);

    mux.onConnect(55);
    EXPECT_EQ(mux.fd(), 55);

    mux.reset();
    EXPECT_EQ(mux.fd(), -1);
}

TEST(HandlerInboundHttp2, SendHeadersDataAndResponse)
{
    TwoPartMux mux;
    mux.warmUp();
    // 建立流 1
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames(); // 清空初始化响应

    // 1. sendHeaders 发送首部块
    EXPECT_TRUE(mux.sendHeaders(1, "custom-headers", false));
    auto frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::HEADERS);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frames[0].payload, "custom-headers");

    // 2. sendData 发送数据
    EXPECT_TRUE(mux.sendData(1, "custom-data", false));
    frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frames[0].payload, "custom-data");

    // 3. 分块发送共享响应首部与 body
    http::ResponseHead response;
    response.statusCode = 202;
    response.headers.push_back({"x-test", "yes"});
    EXPECT_TRUE(mux.sendResponseHead(1, response));
    frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::HEADERS);
    http2::HpackDecoder decoder;
    auto headers = decoder.decode(frames[0].payload);
    ASSERT_TRUE(headers.has_value());
    EXPECT_EQ(http::findHeader(*headers, ":status"), "202");
    EXPECT_EQ(http::findHeader(*headers, "x-test"), "yes");
    EXPECT_TRUE(mux.sendData(1, "body2"));
    frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[0].payload, "body2");
    EXPECT_FALSE(frames[0].hasFlag(FrameFlags::kEndStream));
    EXPECT_TRUE(mux.sendData(1, {}, true));
    frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::DATA);
    EXPECT_TRUE(frames[0].payload.empty());
    EXPECT_TRUE(frames[0].hasFlag(FrameFlags::kEndStream));

    // 4. 对不存在的流发送失败
    EXPECT_FALSE(mux.sendHeaders(99, "h", false));
    EXPECT_FALSE(mux.sendData(99, "d", false));
}

TEST(HandlerInboundHttp2, DeferredResponseUsesExistingStreamUntilFinish)
{
    ProbeMux mux;
    http::ResponseSink deferred;
    mux.setRequestHandler([&deferred](http::IncomingRequest req) { deferred = std::move(req.response); });
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, kGetHeadersBlock));
    EXPECT_EQ(mux.openStreams(), 1u);
    EXPECT_TRUE(mux.takeFrames().empty());

    http::ResponseHead head;
    head.headers.push_back({"x-stream", "yes"});
    EXPECT_TRUE(deferred.begin(std::move(head)));
    EXPECT_EQ(deferred.write("part-1"), http::WriteStatus::OK);
    EXPECT_EQ(deferred.write("part-2"), http::WriteStatus::OK);
    EXPECT_TRUE(deferred.finish());

    const auto frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 4u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::HEADERS);
    EXPECT_EQ(frames[1].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[1].payload, "part-1");
    EXPECT_EQ(frames[2].type, FRAME_TYPE::DATA);
    EXPECT_EQ(frames[2].payload, "part-2");
    EXPECT_TRUE(frames[3].hasFlag(FrameFlags::kEndStream));
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, ConfiguredInitialWindowIsAdvertisedAndApplied)
{
    // initialWindowSize 不是"配了就算"：它必须同时出现在 SETTINGS 里、
    // 真正提升 connection 级接收窗口、并成为新流的接收窗口初值。
    // 漏掉任何一环，配置都可能让上传在 64 KiB 处卡死或越过对端额度。
    const mynet::MynetConfig saved = mynet::getMynetConfig();

    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 131072;
    mynet::publishMynetConfig(cfg);

    WindowMux mux;
    mux.applyHttp2Config();
    mux.handle();
    const std::vector<Frame> frames = mux.takeFrames();

    // 1) SETTINGS 必须宣告配置值
    bool advertised = false;
    for (const Frame &frame : frames)
    {
        if (frame.type != FRAME_TYPE::SETTINGS)
        {
            continue;
        }
        for (size_t off = 0; off + 6 <= frame.payload.size(); off += 6)
        {
            if (settingIdAt(frame.payload, off) == http2::settings::kInitialWindowSizeId)
            {
                advertised = true;
                EXPECT_EQ(settingValueAt(frame.payload, off), 131072u);
            }
        }
    }
    EXPECT_TRUE(advertised) << "SETTINGS must advertise the configured initial window";

    // 2) connection 级窗口只能靠 WINDOW_UPDATE 提升（SETTINGS 只管 stream 级）
    bool raisedConnectionWindow = false;
    for (const Frame &frame : frames)
    {
        if (frame.type == FRAME_TYPE::WINDOW_UPDATE && frame.streamId == 0)
        {
            const auto *p = reinterpret_cast<const unsigned char *>(frame.payload.data());
            const uint32_t increment = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                                       (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
            EXPECT_EQ(increment, 131072u - http2::settings::kInitialWindowSize);
            raisedConnectionWindow = true;
        }
    }
    EXPECT_TRUE(raisedConnectionWindow) << "a connection-level WINDOW_UPDATE must raise stream-0 credit";
    EXPECT_EQ(mux.connRecvWindow_, 131072u);

    mynet::publishMynetConfig(saved);
}

TEST(HandlerInboundHttp2, ConfiguredInitialWindowDoesNotInflateTheSendWindow)
{
    // connSendWindow_ 是对端给我们的额度，connection 级只受 WINDOW_UPDATE 影响。
    // 用本端接收配置去初始化它，会让服务器越过对端窗口直接触发 FLOW_CONTROL_ERROR。
    const mynet::MynetConfig saved = mynet::getMynetConfig();

    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 131072;
    mynet::publishMynetConfig(cfg);

    WindowMux mux;
    mux.applyHttp2Config();
    EXPECT_EQ(mux.connectionSendWindow(), http2::settings::kInitialWindowSize)
        << "outbound credit must start from the protocol default, not our receive configuration";

    mynet::publishMynetConfig(saved);
}

TEST(HandlerInboundHttp2, SmallInitialWindowDoesNotShrinkConnectionLevelCredit)
{
    // connection 级窗口在 RFC 9113 里无法被"缩小"：对端始终以 65535 起算，
    // SETTINGS_INITIAL_WINDOW_SIZE 只作用于 stream 级。若本端把连接级记账值
    // 也设成小值，回补阈值就会算错，且与对端的实际视角不一致。
    const mynet::MynetConfig saved = mynet::getMynetConfig();

    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 4096;
    mynet::publishMynetConfig(cfg);

    WindowMux mux;
    mux.applyHttp2Config();
    mux.handle();
    const std::vector<Frame> frames = mux.takeFrames();

    EXPECT_EQ(mux.connRecvWindow_, http2::settings::kInitialWindowSize)
        << "connection-level credit must stay at the protocol default when the configured window is smaller";

    // 配置值不大于 65535 时不应发连接级 WINDOW_UPDATE（没有可提升的额度）。
    for (const Frame &frame : frames)
    {
        EXPECT_FALSE(frame.type == FRAME_TYPE::WINDOW_UPDATE && frame.streamId == 0)
            << "no connection-level WINDOW_UPDATE is needed when the configured window is below the default";
    }

    // 但 SETTINGS 必须宣告缩小后的 stream 级窗口。
    bool advertised = false;
    for (const Frame &frame : frames)
    {
        if (frame.type != FRAME_TYPE::SETTINGS)
        {
            continue;
        }
        for (size_t off = 0; off + 6 <= frame.payload.size(); off += 6)
        {
            if (settingIdAt(frame.payload, off) == http2::settings::kInitialWindowSizeId)
            {
                EXPECT_EQ(settingValueAt(frame.payload, off), 4096u);
                advertised = true;
            }
        }
    }
    EXPECT_TRUE(advertised);

    mynet::publishMynetConfig(saved);
}

TEST(HandlerInboundHttp2, SmallInitialWindowDoesNotRejectCompliantPeerDataFrames)
{
    // SETTINGS_INITIAL_WINDOW_SIZE 可以调小，但只在对端**收到并处理我们的 SETTINGS**
    // 之后生效。在此之前对端仍按协议默认 65535 发送；若本地流级窗口一开始就是
    // 4096，一个完整的 16 KiB DATA 帧会被判成 FLOW_CONTROL_ERROR 并触发 GOAWAY。
    const mynet::MynetConfig saved = mynet::getMynetConfig();

    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 4096;
    mynet::publishMynetConfig(cfg);

    ProbeMux mux;
    mux.applyHttp2Config();
    mux.warmUp();

    EXPECT_EQ(mux.streamRecvLimit(), http2::settings::kInitialWindowSize)
        << "stream credit must not drop below the protocol default before the peer sees our SETTINGS";

    // 打开一条流，然后推入一个超过 4096 但不超过 65535 的 DATA 帧。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    ASSERT_EQ(mux.openStreams(), 1u);

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(16384, 'a')));
    EXPECT_FALSE(mux.error.has_value()) << "a compliant peer's 16 KiB frame must not be rejected";
    EXPECT_FALSE(mux.closeAfterResponse());

    mynet::publishMynetConfig(saved);
}

// ---- 真实客户端字节序列回归：前言 + HPACK(Huffman) + DATA -> 200 响应 ----

namespace
{
    // 不自动回显的流处理器：请求体留在 RequestBuffer 中由 onStreamEnd 统一响应。
    class QuietStream : public Handler
    {
    public:
        void handle() noexcept {}
    };

    class EchoMux : public HandlerInboundHttp2<QuietStream>
    {
    public:
        std::optional<STREAM_ERROR> error;
        std::string why;

        EchoMux()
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

        void onProtocolError(STREAM_ERROR code, std::string_view reason) noexcept override
        {
            error = code;
            why.assign(reason);
        }

        void feed(std::string_view wire)
        {
            [[maybe_unused]] auto _ = appendRequest(wire);
            handle();
        }

        [[nodiscard]] std::vector<Frame> drain()
        {
            std::string bytes;
            while (hasResponse())
                bytes += takeResponse();
            std::vector<Frame> frames;
            RequestBuffer in;
            if (!bytes.empty())
            {
                [[maybe_unused]] auto _ = in.append(bytes);
            }
            FrameDecoder decoder;
            while (in.readableBytes() > 0)
            {
                auto parsed = decoder.next(in);
                if (!parsed || !parsed->has_value())
                    break;
                frames.push_back(std::move(parsed->value()));
            }
            return frames;
        }
    };
} // namespace

TEST(HandlerInboundHttp2, ARealClientRequestGetsAnHttp2Response)
{
    EchoMux mux;

    // RFC 7541 Appendix C.4.1 的首部块（curl/nghttp2 实际发送形状）：
    // :method GET, :scheme http, :path /, :authority www.example.com（Huffman）
    const unsigned char rawHeaders[] = {0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
                                        0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    const std::string headers(reinterpret_cast<const char *>(rawHeaders), sizeof(rawHeaders));

    std::string wire(EchoMux::kClientPreface);
    appendFrame(wire, makeFrame(FRAME_TYPE::SETTINGS, 0, 0, {}));
    appendFrame(wire, makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, headers));
    appendFrame(wire, makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "hello"));

    mux.feed(wire);
    ASSERT_FALSE(mux.error.has_value()) << mux.why;

    const std::vector<Frame> frames = mux.drain();

    bool sawStatus = false;
    bool sawBody = false;
    bool sawEnd = false;
    for (const Frame &frame : frames)
    {
        if (frame.type == FRAME_TYPE::HEADERS && frame.streamId == 1)
        {
            auto decoded = http2::HpackDecoder().decode(frame.payload);
            ASSERT_TRUE(decoded.has_value());
            ASSERT_FALSE(decoded->empty());
            EXPECT_EQ((*decoded)[0].name, ":status");
            EXPECT_EQ((*decoded)[0].value, "200");
            sawStatus = true;
        }
        if (frame.type == FRAME_TYPE::DATA && frame.streamId == 1)
        {
            if (frame.payload == "hello")
            {
                sawBody = true;
            }
            if (frame.hasFlag(FrameFlags::kEndStream) && frame.payload.empty())
            {
                sawEnd = true;
            }
        }
    }
    EXPECT_TRUE(sawStatus) << "a standard client requires an HPACK-encoded :status header";
    EXPECT_TRUE(sawBody);
    EXPECT_TRUE(sawEnd);
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, PrefaceIsValidatedAndMayArriveInPieces)
{
    EchoMux mux;
    // 分两段到达的前言：仍未收齐时既不解帧也不报错
    mux.feed(std::string_view(EchoMux::kClientPreface).substr(0, 10));
    EXPECT_FALSE(mux.error.has_value());
    mux.feed(std::string_view(EchoMux::kClientPreface).substr(10));
    EXPECT_FALSE(mux.error.has_value());

    // 收齐后正常解帧
    std::string wire;
    appendFrame(wire, makeFrame(FRAME_TYPE::SETTINGS, 0, 0, {}));
    mux.feed(wire);
    EXPECT_FALSE(mux.error.has_value());
}

TEST(HandlerInboundHttp2, AMalformedPrefaceEndsTheConnection)
{
    EchoMux mux;
    std::string wire("PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n", 24);
    mux.feed(wire);
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_NE(mux.why.find("preface"), std::string::npos);
}

// ---- 复核回归：每流缓冲上限 / 小窗口回补 / 窗口更新进展 / 连接复用状态 ----

TEST(HandlerInboundHttp2, OversizedStreamRequestBodyIsRefused)
{
    // connection.maxRequestBytes 只管连接级 handler；HTTP/2 的请求体驻留在
    // per-stream handler 里，必须由多路复用器显式拦截，否则单个上传可吃满内存。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.connection.maxRequestBytes = 1024;
    mynet::publishMynetConfig(cfg);

    ProbeMux mux;
    mux.applyHttp2Config();
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(2048, 'x')));
    const std::vector<Frame> frames = mux.takeFrames();
    mynet::publishMynetConfig(saved);

    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));
    EXPECT_EQ(mux.openStreams(), 0u);
}

class BufferedProbeMux : public HandlerInboundHttp2<QuietStream>
{
public:
    using HandlerInboundHttp2<QuietStream>::stream;
    using HandlerInboundHttp2<QuietStream>::connRecvWindow_;

    void push(const Frame &frame)
    {
        std::string bytes;
        appendFrame(bytes, frame);
        [[maybe_unused]] auto _ = this->appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
        this->handle();
    }

    std::vector<Frame> takeFrames()
    {
        std::string bytes;
        while (this->hasResponse())
            bytes += this->takeResponse();
        std::vector<Frame> frames;
        RequestBuffer in;
        if (!bytes.empty())
        {
            [[maybe_unused]] auto _ = in.append(bytes);
        }
        FrameDecoder decoder;
        while (in.readableBytes() > 0)
        {
            auto parsed = decoder.next(in);
            if (!parsed || !parsed->has_value())
                break;
            frames.push_back(std::move(parsed->value()));
        }
        return frames;
    }

    void warmUp()
    {
        this->appendRequest(HandlerInboundHttp2<QuietStream>::kClientPreface);
        this->handle();
        [[maybe_unused]] auto _ = takeFrames();
    }
};

TEST(HandlerInboundHttp2, AggregateStreamRequestBodyLimitIsEnforced)
{
    // 验证连接级聚合上限：即使单流未达到 maxRequestBytes，多流并发累积
    // 超过连接级总配额时，超出预算的流将被 ENHANCE_YOUR_CALM 拒绝，
    // 而已缓冲的正常流与连接级流控记账完好无损。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.connection.maxRequestBytes = 2048;
    mynet::publishMynetConfig(cfg);

    BufferedProbeMux mux;
    mux.applyHttp2Config();
    mux.warmUp();

    // 流 1：打开并写入 1200 字节（单流合规：1200 <= 2048；聚合合规：1200 <= 2048）
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(1200, 'a')));
    EXPECT_TRUE(mux.takeFrames().empty());
    EXPECT_EQ(mux.openStreams(), 1u);
    EXPECT_EQ(mux.aggregateStreamRequestBytes(), 1200u);

    // 流 3：打开并尝试写入 1200 字节（单流合规：1200 <= 2048；但聚合 1200 + 1200 = 2400 > 2048）
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 3, 0, std::string(1200, 'b')));
    const std::vector<Frame> frames = mux.takeFrames();

    // 流 3 必须被 RST_STREAM(ENHANCE_YOUR_CALM) 拒绝并关闭
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 3u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));

    // 流 1 仍然完好在线，聚合驻留字节仍为流 1 的 1200 字节
    EXPECT_EQ(mux.openStreams(), 1u);
    EXPECT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.aggregateStreamRequestBytes(), 1200u);

    mynet::publishMynetConfig(saved);
}

TEST(HandlerInboundHttp2, SetMaxRequestBytesHotReloadPropagatesToStreams)
{
    // 验证配置热更与动态 setMaxRequestBytes 能穿透到每流处理器与聚合判定：
    // 对象池构造时是 4 MiB 默认值，动态设置为 1024 后，新开流与当前连接立即受新限约束。
    BufferedProbeMux mux;
    mux.warmUp();
    EXPECT_GT(mux.maxRequestBytes(), 1024u);

    // 动态将连接与流上限下调为 1024
    mux.setMaxRequestBytes(1024);
    EXPECT_EQ(mux.maxRequestBytes(), 1024u);

    // 打开流 1 并发送 1500 字节：超过 1024，必须立即被拒
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(1500, 'x')));
    const std::vector<Frame> frames = mux.takeFrames();

    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 1u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, SmallAdvertisedWindowStillGrantsCredit)
{
    // 宣告 16 KiB 时，对端发满 16 KiB 后本端必须回补：若回补阈值仍按本地
    // 记账基准 65535 的一半计算，窗口会停在 49151 且永不再涨，上传直接挂死。
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 16384;
    mynet::publishMynetConfig(cfg);

    ProbeMux mux;
    mux.applyHttp2Config();
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();

    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, std::string(9216, 'a'))); // 超过 16384/2
    const std::vector<Frame> frames = mux.takeFrames();
    mynet::publishMynetConfig(saved);

    bool sawStreamUpdate = false;
    for (const Frame &frame : frames)
    {
        if (frame.type == FRAME_TYPE::WINDOW_UPDATE && frame.streamId == 1u)
        {
            sawStreamUpdate = true;
            EXPECT_EQ(frame::readBigEndian32(frame.payload.data()), 9216u);
        }
    }
    EXPECT_TRUE(sawStreamUpdate) << "credit must be returned once half of the advertised window is consumed";
}

// 2 MiB 响应：足以让连续 WINDOW_UPDATE 每次都推进出站发送。
class LargeReplyHandler : public Handler
{
public:
    void handle()
    {
        if (requestBytes() > 0)
        {
            requestClear();
            [[maybe_unused]] auto _ = pushResponse(std::string(2u << 20, 'r'));
        }
    }
};

class LargeReplyMux : public HandlerInboundHttp2<LargeReplyHandler>
{
public:
    std::optional<STREAM_ERROR> error;
    void onProtocolError(STREAM_ERROR code, std::string_view) noexcept override { error = code; }

    void push(const Frame &frame)
    {
        std::string bytes;
        appendFrame(bytes, frame);
        [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
        handle();
    }

    [[nodiscard]] std::vector<Frame> takeFrames()
    {
        std::string bytes;
        while (hasResponse())
            bytes += takeResponse();
        std::vector<Frame> frames;
        RequestBuffer in;
        if (!bytes.empty())
        {
            [[maybe_unused]] auto _ = in.append(bytes);
        }
        FrameDecoder decoder;
        decoder.setMaxFrameSize(1u << 20);
        while (in.readableBytes() > 0)
        {
            auto parsed = decoder.next(in);
            if (!parsed || !parsed->has_value())
                break;
            frames.push_back(std::move(parsed->value()));
        }
        return frames;
    }

    void warmUp()
    {
        [[maybe_unused]] auto preface = appendRequest(kClientPreface);
        handle();
        [[maybe_unused]] auto _ = takeFrames();
        push(makeFrame(FRAME_TYPE::SETTINGS, 0, FrameFlags::kAck, {}));
    }
};

TEST(HandlerInboundHttp2, WindowUpdatesThatMakeProgressAreNotAFlood)
{
    // 真实下载里对端每补一次信用，服务端就推进一次发送。这类 WINDOW_UPDATE
    // 连续出现数百次是正常的；把"连续帧数"当洪水判据会在约 1.6 MB 处误杀连接。
    LargeReplyMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxFrameSizeId, 1 << 20)));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "go"));
    mux.takeFrames();

    // 真实客户端在连接级与流级各补一次信用（两级的窗口都在消耗）。
    std::string increment;
    frame::appendBigEndian32(increment, 4096);
    for (int i = 0; i < 150; ++i) // 远超 kMaxConsecutiveWindowUpdates = 100
    {
        mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, increment));
        mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, increment));
        mux.takeFrames();
    }

    EXPECT_FALSE(mux.error.has_value()) << "window updates that advance the response are not a flood";
}

TEST(HandlerInboundHttp2, ResetDropsThePeerInitialSendWindow)
{
    // 连接对象来自对象池，会跨连接复用：reset() 漏复位 initialSendWindow_
    // 会让新连接的流沿用上一条连接对端宣告的初始窗口。
    ProbeMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kInitialWindowSizeId, 131072)));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->sendWindow, 131072);

    mux.reset();
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    ASSERT_NE(mux.stream(1), nullptr);
    EXPECT_EQ(mux.stream(1)->sendWindow, http2::settings::kInitialWindowSize);
}

TEST(HandlerInboundHttp2, LargeResponseResumesAfterTheResponseQueueDrains)
{
    // 响应 2 MiB 远超响应队列容量（64 项 × 16 KiB）。多路复用器在队列压满时停泵，
    // 必须能在连接层搬空队列后继续，否则客户端只会收到约 1 MiB 就永久停住。
    LargeReplyMux mux;
    mux.warmUp();
    mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0, setting(http2::settings::kMaxFrameSizeId, 1 << 20)));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.takeFrames();
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, FrameFlags::kEndStream, "go"));

    std::string increment;
    frame::appendBigEndian32(increment, 32u * 1024u);

    size_t received = 0;
    bool ended = false;
    for (int guard = 0; guard < 4096 && !ended; ++guard)
    {
        for (const Frame &frame : mux.takeFrames()) // 模拟连接层的 collectResponses
        {
            if (frame.type == FRAME_TYPE::DATA && frame.streamId == 1u)
            {
                received += frame.payload.size();
                ended = frame.hasFlag(FrameFlags::kEndStream);
            }
        }
        // 模拟客户端补窗口（连接级与流级）
        mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 0, 0, increment));
        mux.push(makeFrame(FRAME_TYPE::WINDOW_UPDATE, 1, 0, increment));
        if (!mux.needsHandle() && !ended)
        {
            mux.handle();
        }
    }

    EXPECT_EQ(received, 2u << 20);
    EXPECT_TRUE(ended) << "the terminal DATA frame must not be stranded in the outbound scratch";
}

TEST(HandlerInboundHttp2, ManySmallContinuationFragmentsAreAccepted)
{
    ProbeMux mux;
    mux.warmUp();

    // 合规客户端可以用任意小的分片。40 KB 首部块按 1 KiB 切分需要 40 片，
    // 不能因为"片数多"就判成洪水——洪水判据必须留给零长帧。
    const std::string value(40u * 1024u, 'v');
    std::string block;
    block.push_back('\x82');                        // :method GET
    block.push_back('\x86');                        // :scheme http
    block.push_back('\x84');                        // :path /
    http2::hpack::encodeInteger(block, 4, 0x00, 0); // 不索引字面量 + 新名称
    http2::hpack::encodeInteger(block, 7, 0x00, 7);
    block += "x-large";
    http2::hpack::encodeInteger(block, 7, 0x00, value.size());
    block += value;

    constexpr size_t kChunk = 1024;
    const size_t fragments = (block.size() + kChunk - 1) / kChunk;
    ASSERT_GT(fragments, size_t{32});

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndStream, block.substr(0, kChunk)));
    for (size_t i = 1; i < fragments; ++i)
    {
        const std::string piece = block.substr(i * kChunk, kChunk);
        const bool last = (i + 1 == fragments);
        mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, last ? FrameFlags::kEndHeaders : 0, piece));
    }

    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    ASSERT_EQ(mux.headers.size(), 1u);
    EXPECT_EQ(mux.headers[0].second, block);
}

TEST(HandlerInboundHttp2, ARefusedFragmentedHeadersDoesNotBreakTheConnection)
{
    ProbeMux mux;
    mux.setMaxConcurrentStreams(1);
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    ASSERT_EQ(mux.openStreams(), 1u);
    mux.takeFrames();

    // 并发已满，流 3 的首部又是分片的：必须先无条件进入 CONTINUATION 等待状态，
    // 收齐后只拒绝该流。少记这一步就会把随后的同流 CONTINUATION 判成连接级错误，
    // 把流 1 上正在进行的交互一起拆掉。
    std::string block(3, '\0');
    block[0] = static_cast<char>(0x82);
    block[1] = static_cast<char>(0x86);
    block[2] = static_cast<char>(0x84);
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, 0, block.substr(0, 1)));
    mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 3, FrameFlags::kEndHeaders, block.substr(1)));

    EXPECT_FALSE(mux.error.has_value()) << mux.why;
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frames[0].streamId, 3u);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::REFUSED_STREAM));
    EXPECT_EQ(mux.openStreams(), 1u); // 流 1 不受影响
}

TEST(HandlerInboundHttp2, InFlightFramesAfterARefusedStreamDoNotEndTheConnection)
{
    ProbeMux mux;
    mux.warmUp();

    // 超限首部被 RST 之后，对端在本流上仍未落地的 DATA / RST_STREAM 会接踵而至。
    // 若拒绝路径没有推进"已见流标识"，这些帧会被判成 idle-stream 连接错误，
    // 一次超限请求就拖垮同连接上的所有其他流。
    const std::string value(200, 'v');
    std::string block;
    block.push_back('\x83'); // :method POST
    block.push_back('\x86'); // :scheme http
    block.push_back('\x84'); // :path /
    for (int i = 0; i < 300; ++i)
    {
        block += indexedLiteral("x-f" + std::to_string(i), value);
    }
    constexpr size_t kChunk = 16384;
    const size_t fragments = (block.size() + kChunk - 1) / kChunk;
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, 0, block.substr(0, kChunk)));
    for (size_t i = 1; i < fragments; ++i)
    {
        const bool last = (i + 1 == fragments);
        mux.push(makeFrame(FRAME_TYPE::CONTINUATION, 1, last ? FrameFlags::kEndHeaders : 0,
                           block.substr(i * kChunk, kChunk)));
    }
    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    mux.takeFrames(); // 取走 RST_STREAM

    // 对端在途的请求体
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "late-body"));
    EXPECT_FALSE(mux.error.has_value()) << mux.why;
    const std::vector<Frame> frames = mux.takeFrames();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, FRAME_TYPE::RESET);
    EXPECT_EQ(frame::readBigEndian32(frames[0].payload.data()), std::to_underlying(STREAM_ERROR::STREAM_CLOSED));

    // 对端随后取消
    std::string cancel;
    frame::appendBigEndian32(cancel, std::to_underlying(STREAM_ERROR::CANCEL));
    mux.push(makeFrame(FRAME_TYPE::RESET, 1, 0, cancel));
    EXPECT_FALSE(mux.error.has_value()) << mux.why;

    // 同连接上的新流照常可用
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 3, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_FALSE(mux.error.has_value()) << mux.why;
    EXPECT_EQ(mux.openStreams(), 1u);
}

TEST(HandlerInboundHttp2, HeadersOnAClosedStreamIsAProtocolError)
{
    ProbeMux mux;
    mux.warmUp();

    // 流 1 完整走完并关闭（墓碑槽位）。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, kGetHeadersBlock));
    ASSERT_FALSE(mux.error.has_value()) << mux.why;
    mux.takeFrames();
    ASSERT_EQ(mux.openStreams(), 0u);

    // 对端用同一 id 重开：标识不递增，属于协议违约。
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_NE(mux.why.find("does not increase"), std::string::npos);
}

TEST(HandlerInboundHttp2, ASecondHeadersMustEndTheStreamAsTrailers)
{
    ProbeMux mux;
    mux.warmUp();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    ASSERT_EQ(mux.headers.size(), 1u);
    mux.takeFrames();

    // 不带 END_STREAM 的第二个 HEADERS：不是 trailers，必须拒绝
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    EXPECT_EQ(mux.error, STREAM_ERROR::PROTOCOL_ERROR);
    EXPECT_NE(mux.why.find("second HEADERS"), std::string::npos);
}

TEST(HandlerInboundHttp2, TrailersEndTheStreamWithoutLookingLikeASecondRequest)
{
    class TrailerMux : public HandlerInboundHttp2<Handler>
    {
    public:
        size_t requests = 0;
        size_t trailers = 0;

        void onHttpRequestHeaders(uint32_t, const http::Request &) noexcept override { ++requests; }
        void onStreamTrailers(uint32_t, const std::vector<http2::Header> &) noexcept override { ++trailers; }

        void push(const Frame &frame)
        {
            std::string bytes;
            appendFrame(bytes, frame);
            [[maybe_unused]] auto _ = appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size()));
            handle();
        }
    };

    TrailerMux mux;
    [[maybe_unused]] auto preface = mux.appendRequest(TrailerMux::kClientPreface);
    mux.handle();
    while (mux.hasResponse())
        mux.takeResponse();

    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders, kGetHeadersBlock));
    mux.push(makeFrame(FRAME_TYPE::DATA, 1, 0, "body"));
    mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, kGetHeadersBlock));

    EXPECT_FALSE(mux.closeAfterResponse());
    EXPECT_EQ(mux.requests, 1u) << "trailers must not be reported as a second request";
    EXPECT_EQ(mux.trailers, 1u);
    EXPECT_EQ(mux.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, ProxyModeHandlesControlFramesAndContinuation)
{
    HandlerInboundHttp2<handler::HandlerInboundProxy> server;

    std::string wire;
    wire.append(HandlerInboundHttp2<>::kClientPreface);
    // Valid SETTINGS + PING
    appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
    appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::PING, .flags = 0, .payload = "12345678"});

    // Fragmented CONNECT HEADERS + CONTINUATION
    http::Request connectReq;
    connectReq.method = "CONNECT";
    connectReq.authority = "example.com:443";
    connectReq.majorVersion = 2;
    const std::string block = HpackEncoder::encode(http::requestToHeaderBlock(connectReq));
    ASSERT_GT(block.size(), 2u);
    const size_t split = block.size() / 2;
    appendFrame(wire, FrameView{.streamId = 1,
                                .type = FRAME_TYPE::HEADERS,
                                .flags = 0,
                                .payload = std::string_view(block).substr(0, split)});
    appendFrame(wire, FrameView{.streamId = 1,
                                .type = FRAME_TYPE::CONTINUATION,
                                .flags = FrameFlags::kEndHeaders,
                                .payload = std::string_view(block).substr(split)});

    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    EXPECT_EQ(server.inboundStage(), handler::InboundStage::STREAMING);
    ASSERT_NE(server.dataHandler(), nullptr);
    EXPECT_EQ(server.dataHandler()->target().toString(), "example.com:443");

    // Verify SETTINGS ACK, PING ACK, and 200 HEADERS were sent
    std::string out;
    while (server.hasResponse())
        out += server.takeResponse();
    RequestBuffer outBuf;
    ASSERT_TRUE(outBuf.append(out));
    FrameDecoder dec;
    bool gotSettingsAck = false;
    bool gotPingAck = false;
    bool gotHeaders = false;
    while (outBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(outBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::SETTINGS && (**f).hasFlag(FrameFlags::kAck))
            gotSettingsAck = true;
        if ((**f).type == FRAME_TYPE::PING && (**f).hasFlag(FrameFlags::kAck) && (**f).payload == "12345678")
            gotPingAck = true;
        if ((**f).type == FRAME_TYPE::HEADERS && (**f).streamId == 1)
            gotHeaders = true;
    }
    EXPECT_TRUE(gotSettingsAck);
    EXPECT_TRUE(gotPingAck);
    EXPECT_TRUE(gotHeaders);

    // Post-200 control frames: PING ACK still works, RST_STREAM transitions to ERROR
    std::string post;
    appendFrame(post, FrameView{.streamId = 0, .type = FRAME_TYPE::PING, .flags = 0, .payload = "abcdefgh"});
    ASSERT_TRUE(server.appendRequest(post));
    server.handle();
    EXPECT_EQ(server.inboundStage(), handler::InboundStage::STREAMING);
    std::string pingOut;
    while (server.hasResponse())
        pingOut += server.takeResponse();
    EXPECT_FALSE(pingOut.empty());

    std::string rst;
    std::string rstPayload;
    frame::appendBigEndian32(rstPayload, std::to_underlying(http2::STREAM_ERROR::CANCEL));
    appendFrame(rst, FrameView{.streamId = 1, .type = FRAME_TYPE::RESET, .flags = 0, .payload = rstPayload});
    ASSERT_TRUE(server.appendRequest(rst));
    server.handle();
    EXPECT_EQ(server.inboundStage(), handler::InboundStage::ERROR);
}

TEST(HandlerInboundHttp2, ProxyModeRejectsInvalidSettingsWithGoaway)
{
    HandlerInboundHttp2<handler::HandlerInboundProxy> server;

    std::string wire;
    wire.append(HandlerInboundHttp2<>::kClientPreface);
    std::string badSettings;
    badSettings.push_back(0x00);
    badSettings.push_back(static_cast<char>(std::to_underlying(http2::SETTINGS_ID::MAX_FRAME_SIZE)));
    frame::appendBigEndian32(badSettings, 1000); // below 16384 minimum
    appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = badSettings});

    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    EXPECT_EQ(server.inboundStage(), handler::InboundStage::ERROR);
    std::string out;
    while (server.hasResponse())
        out += server.takeResponse();
    RequestBuffer outBuf;
    ASSERT_TRUE(outBuf.append(out));
    FrameDecoder dec;
    bool gotGoaway = false;
    while (outBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(outBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::GOAWAY)
            gotGoaway = true;
    }
    EXPECT_TRUE(gotGoaway);
}

TEST(HandlerOutboundHttp2, ProxyModeHandlesControlFramesAndContinuation)
{
    handler::HandlerOutboundHttp2 client("user", "pass", Address::fromHostPort("example.com", 443));
    client.handle();
    while (client.hasResponse())
        (void)client.takeResponse();

    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
    appendFrame(inbound, FrameView{.streamId = 0, .type = FRAME_TYPE::PING, .flags = 0, .payload = "87654321"});

    http::Response ok;
    ok.statusCode = 200;
    const std::string block = HpackEncoder::encode(http::responseToHeaderBlock(ok));
    const size_t split = block.size() > 1 ? block.size() / 2 : 1;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = 0,
                                   .payload = std::string_view(block).substr(0, split)});
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::CONTINUATION,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = std::string_view(block).substr(split)});

    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();
    EXPECT_EQ(client.outboundStage(), handler::OutboundStage::STREAMING);

    std::string out;
    while (client.hasResponse())
        out += client.takeResponse();
    RequestBuffer outBuf;
    ASSERT_TRUE(outBuf.append(out));
    FrameDecoder dec;
    bool gotSettingsAck = false;
    bool gotPingAck = false;
    while (outBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(outBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::SETTINGS && (**f).hasFlag(FrameFlags::kAck))
            gotSettingsAck = true;
        if ((**f).type == FRAME_TYPE::PING && (**f).hasFlag(FrameFlags::kAck) && (**f).payload == "87654321")
            gotPingAck = true;
    }
    EXPECT_TRUE(gotSettingsAck);
    EXPECT_TRUE(gotPingAck);

    // Post-200 GOAWAY with lastStreamId=0 should error the active proxy stream
    std::string goaway;
    frame::appendBigEndian32(goaway, 0);
    frame::appendBigEndian32(goaway, 0);
    std::string wire;
    appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::GOAWAY, .flags = 0, .payload = goaway});
    ASSERT_TRUE(client.appendRequest(wire));
    client.handle();
    EXPECT_EQ(client.outboundStage(), handler::OutboundStage::ERROR);
}

TEST(HandlerOutboundHttp2, DeliversTrailersAndNotifiesErrorsOnEof)
{
    handler::HandlerOutboundHttp2 client;
    bool gotTrailers = false;
    bool completed = false;
    bool errored = false;

    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/trail";

    auto req1 = client.openRequest(req);
    ASSERT_TRUE(req1.has_value());
    EXPECT_TRUE(req1->request.finish());
    req1->response.setEvents({
        .onTrailers = [&](const std::vector<http::Header> &trailers) { gotTrailers = !trailers.empty(); },
        .onComplete = [&] { completed = true; },
    });

    http::Response resp;
    resp.statusCode = 200;
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(resp))});
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::DATA,
                                   .flags = 0,
                                   .payload = "hi"});
    std::vector<http::Header> tr{{"grpc-status", "0"}};
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                   .payload = HpackEncoder::encode(tr)});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();
    EXPECT_TRUE(gotTrailers);
    EXPECT_TRUE(completed);

    // Second request aborted by EOF
    auto req2 = client.openRequest(req);
    ASSERT_TRUE(req2.has_value());
    req2->response.setEvents({.onError = [&](const char *) { errored = true; }});
    client.onEof();
    EXPECT_TRUE(errored);
}

TEST(HandlerOutboundHttp2, StreamHttp2ImplementsStreamAndSupportsStreamingUpload)
{
    static_assert(std::derived_from<handler::HandlerOutboundHttp2::OutboundStream, mynet::Stream>);

    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "POST";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/stream-upload";

    auto opened = client.openRequest(req);
    ASSERT_TRUE(opened.has_value());

    constexpr uint32_t kFirstStreamId = 1;
    auto *st = client.stream(kFirstStreamId);
    ASSERT_NE(st, nullptr);
    EXPECT_TRUE(st->isOpen());
    EXPECT_EQ(st->id(), kFirstStreamId);

    // HEADERS must NOT carry END_STREAM yet
    std::string out;
    while (client.hasResponse())
        out += client.takeResponse();
    ASSERT_TRUE(out.starts_with(Http2Parser::kClientPreface));
    RequestBuffer buf;
    ASSERT_TRUE(buf.append(out.data() + Http2Parser::kClientPreface.size(),
                           out.size() - Http2Parser::kClientPreface.size()));
    FrameDecoder dec;
    auto settings = dec.next(buf);
    auto headers = dec.next(buf);
    ASSERT_TRUE(settings && settings->has_value());
    ASSERT_TRUE(headers && headers->has_value());
    EXPECT_EQ((**headers).type, FRAME_TYPE::HEADERS);
    EXPECT_FALSE((**headers).hasFlag(FrameFlags::kEndStream));

    // Upload two chunks via mynet::Stream::writeBytes and finish via closeChannel()
    const std::string c1 = "hello ";
    const std::string c2 = "stream";
    auto w1 = st->writeBytes(std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(c1.data()), c1.size()));
    ASSERT_TRUE(w1.has_value());
    EXPECT_EQ(*w1, c1.size());
    auto w2 = st->writeBytes(std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(c2.data()), c2.size()));
    ASSERT_TRUE(w2.has_value());
    EXPECT_EQ(*w2, c2.size());
    st->closeChannel();

    std::string dataWire;
    while (client.hasResponse())
        dataWire += client.takeResponse();
    RequestBuffer dataBuf;
    ASSERT_TRUE(dataBuf.append(dataWire));
    std::string uploaded;
    bool gotEndStream = false;
    while (dataBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(dataBuf);
        ASSERT_TRUE(f && f->has_value());
        ASSERT_EQ((**f).type, FRAME_TYPE::DATA);
        uploaded.append((**f).payload);
        if ((**f).hasFlag(FrameFlags::kEndStream))
            gotEndStream = true;
    }
    EXPECT_EQ(uploaded, "hello stream");
    EXPECT_TRUE(gotEndStream);
}

TEST(HandlerOutboundHttp2, EnforcesPeerMaxHeaderListSize)
{
    handler::HandlerOutboundHttp2 client;
    http::RequestHead warmup;
    warmup.method = "GET";
    warmup.scheme = "https";
    warmup.authority = "example.com";
    warmup.target = "/ok";
    const auto first = client.openRequest(warmup);
    ASSERT_TRUE(first.has_value());
    EXPECT_TRUE(first->request.finish());
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    // 对端宣告较小的 MAX_HEADER_LIST_SIZE 与并发上限 1
    std::string settings;
    appendFrame(settings,
                FrameView{.streamId = 0,
                          .type = FRAME_TYPE::SETTINGS,
                          .flags = 0,
                          .payload = setting(http2::settings::kMaxHeaderListSizeId, 256) +
                                     setting(http2::settings::kMaxConcurrentStreamsId, 1)});
    ASSERT_TRUE(client.appendRequest(settings));
    client.handle();
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    // 先让一条小请求占用并发槽位，同时排入一条超限请求
    http::RequestHead oversized = warmup;
    oversized.headers.push_back({"x-big", std::string(200, 'a')});
    bool queuedErrored = false;
    const auto queued = client.openRequest(oversized);
    ASSERT_TRUE(queued.has_value());
    queued->response.setEvents({.onError = [&](const char *) { queuedErrored = true; }});
    EXPECT_FALSE(queuedErrored);

    // 结束第一条流：排队的超限请求应在本地被拒绝且不会发出 HEADERS 帧
    http::Response ok;
    ok.statusCode = 200;
    std::string done;
    appendFrame(done, FrameView{.streamId = 1,
                                .type = FRAME_TYPE::HEADERS,
                                .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                .payload = HpackEncoder::encode(http::responseToHeaderBlock(ok))});
    ASSERT_TRUE(client.appendRequest(done));
    client.handle();
    EXPECT_TRUE(queuedErrored);
    EXPECT_EQ(client.activeStreams(), 0u);
    while (client.hasResponse())
    {
        const std::string wire = client.takeResponse();
        RequestBuffer buf;
        ASSERT_TRUE(buf.append(wire));
        FrameDecoder dec;
        while (buf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(buf);
            ASSERT_TRUE(f && f->has_value());
            EXPECT_NE((**f).type, FRAME_TYPE::HEADERS);
        }
    }

    // 直接提交超限请求：应立即失败，且不影响后续正常请求
    const auto rejected = client.openRequest(oversized);
    EXPECT_FALSE(rejected.has_value());
    EXPECT_EQ(client.activeStreams(), 0u);

    const auto nextOk = client.openRequest(warmup);
    EXPECT_TRUE(nextOk.has_value());
    EXPECT_EQ(client.activeStreams(), 1u);
}

TEST(HandlerOutboundHttp2, SettingsFloodTriggersEnhanceYourCalm)
{
    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/";
    ASSERT_TRUE(client.openRequest(req).has_value());
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    std::string flood;
    for (int i = 0; i < 20; ++i)
    {
        appendFrame(flood, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
    }
    ASSERT_TRUE(client.appendRequest(flood));
    client.handle();

    std::string out;
    while (client.hasResponse())
    {
        out += client.takeResponse();
    }
    RequestBuffer buf;
    ASSERT_TRUE(buf.append(out));
    FrameDecoder dec;
    bool sawEnhanceYourCalm = false;
    while (buf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(buf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8)
        {
            const uint32_t code = frame::readBigEndian32((**f).payload.data() + 4);
            if (code == std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM))
            {
                sawEnhanceYourCalm = true;
            }
        }
    }
    EXPECT_TRUE(sawEnhanceYourCalm);
}

TEST(HandlerOutboundHttp2, EmitsConnectionWindowUpdateWhenInitialWindowExceedsDefault)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    mynet::MynetConfig cfg = saved;
    cfg.http2.initialWindowSize = 131072;
    mynet::publishMynetConfig(cfg);

    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/";
    ASSERT_TRUE(client.openRequest(req).has_value());

    std::string out;
    while (client.hasResponse())
    {
        out += client.takeResponse();
    }
    ASSERT_TRUE(out.starts_with(Http2Parser::kClientPreface));
    RequestBuffer buf;
    ASSERT_TRUE(buf.append(std::string_view(out).substr(Http2Parser::kClientPreface.size())));
    FrameDecoder dec;
    bool advertisedWindow = false;
    bool raisedConnWindow = false;
    while (buf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(buf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::SETTINGS)
        {
            for (size_t off = 0; off + 6 <= (**f).payload.size(); off += 6)
            {
                if (settingIdAt((**f).payload, off) == http2::settings::kInitialWindowSizeId)
                {
                    advertisedWindow = true;
                    EXPECT_EQ(settingValueAt((**f).payload, off), 131072u);
                }
            }
        }
        else if ((**f).type == FRAME_TYPE::WINDOW_UPDATE && (**f).streamId == 0)
        {
            raisedConnWindow = true;
            EXPECT_EQ(frame::readBigEndian32((**f).payload.data()), 131072u - http2::settings::kInitialWindowSize);
        }
    }
    EXPECT_TRUE(advertisedWindow);
    EXPECT_TRUE(raisedConnWindow);

    mynet::publishMynetConfig(saved);
}

TEST(HandlerOutboundHttp2, ReplenishesReceiveWindowByThreshold)
{
    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/download";
    const auto opened = client.openRequest(req);
    ASSERT_TRUE(opened.has_value());
    while (client.hasResponse())
    {
        (void)client.takeResponse();
    }

    http::Response ok;
    ok.statusCode = 200;
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(ok))});
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .payload = std::string(1024, 'a')});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();
    EXPECT_FALSE(client.hasResponse()) << "small DATA frame below threshold must not emit WINDOW_UPDATE";

    // 再发 3 次 12000 字节（累计 37024 > 65535/2），触发连接级与流级阈值回补
    std::string more;
    for (int i = 0; i < 3; ++i)
    {
        appendFrame(more, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .payload = std::string(12000, 'b')});
    }
    ASSERT_TRUE(client.appendRequest(more));
    client.handle();

    std::string out;
    while (client.hasResponse())
    {
        out += client.takeResponse();
    }
    RequestBuffer buf;
    ASSERT_TRUE(buf.append(out));
    FrameDecoder dec;
    uint32_t connIncrement = 0;
    uint32_t streamIncrement = 0;
    while (buf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(buf);
        ASSERT_TRUE(f && f->has_value());
        ASSERT_EQ((**f).type, FRAME_TYPE::WINDOW_UPDATE);
        const uint32_t inc = frame::readBigEndian32((**f).payload.data()) & frame::kStreamIdMask;
        if ((**f).streamId == 0)
        {
            connIncrement += inc;
        }
        else if ((**f).streamId == 1)
        {
            streamIncrement += inc;
        }
    }
    EXPECT_EQ(connIncrement, 37024u);
    EXPECT_EQ(streamIncrement, 37024u);
}

TEST(HandlerOutboundHttp2, InvalidSettingsSendsGoaway)
{
    // 1) Server sending ENABLE_PUSH=0 is allowed (RFC 9113 §6.5.2), acknowledged with ACK
    {
        handler::HandlerOutboundHttp2 client;
        http::RequestHead req;
        req.method = "GET";
        req.scheme = "https";
        req.authority = "example.com";
        req.target = "/";
        ASSERT_TRUE(client.openRequest(req).has_value());
        while (client.hasResponse())
            (void)client.takeResponse();

        std::string inbound;
        appendFrame(inbound, FrameView{.streamId = 0,
                                       .type = FRAME_TYPE::SETTINGS,
                                       .flags = 0,
                                       .payload = setting(std::to_underlying(SETTINGS_ID::ENABLE_PUSH), 0)});
        ASSERT_TRUE(client.appendRequest(inbound));
        client.handle();

        std::string out;
        while (client.hasResponse())
            out += client.takeResponse();
        RequestBuffer buf;
        ASSERT_TRUE(buf.append(out));
        FrameDecoder dec;
        auto f = dec.next(buf);
        ASSERT_TRUE(f && f->has_value());
        EXPECT_EQ((**f).type, FRAME_TYPE::SETTINGS);
        EXPECT_TRUE((**f).hasFlag(FrameFlags::kAck));
    }

    // 2) Invalid MAX_FRAME_SIZE (< 16384) must send GOAWAY(PROTOCOL_ERROR)
    {
        handler::HandlerOutboundHttp2 client;
        http::RequestHead req;
        req.method = "GET";
        req.scheme = "https";
        req.authority = "example.com";
        req.target = "/";
        ASSERT_TRUE(client.openRequest(req).has_value());
        while (client.hasResponse())
            (void)client.takeResponse();

        std::string inbound;
        appendFrame(inbound, FrameView{.streamId = 0,
                                       .type = FRAME_TYPE::SETTINGS,
                                       .flags = 0,
                                       .payload = setting(http2::settings::kMaxFrameSizeId, 1000)});
        ASSERT_TRUE(client.appendRequest(inbound));
        client.handle();

        std::string out;
        while (client.hasResponse())
            out += client.takeResponse();
        RequestBuffer buf;
        ASSERT_TRUE(buf.append(out));
        FrameDecoder dec;
        bool sawGoaway = false;
        while (buf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(buf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8)
            {
                sawGoaway = frame::readBigEndian32((**f).payload.data() + 4) ==
                            std::to_underlying(STREAM_ERROR::PROTOCOL_ERROR);
            }
        }
        EXPECT_TRUE(sawGoaway);
        EXPECT_FALSE(client.openRequest(req).has_value());
    }

    // 3) Server sending ENABLE_PUSH=1 must send GOAWAY(PROTOCOL_ERROR)
    {
        handler::HandlerOutboundHttp2 client;
        http::RequestHead req;
        req.method = "GET";
        req.scheme = "https";
        req.authority = "example.com";
        req.target = "/";
        ASSERT_TRUE(client.openRequest(req).has_value());
        while (client.hasResponse())
            (void)client.takeResponse();

        std::string inbound;
        appendFrame(inbound, FrameView{.streamId = 0,
                                       .type = FRAME_TYPE::SETTINGS,
                                       .flags = 0,
                                       .payload = setting(std::to_underlying(SETTINGS_ID::ENABLE_PUSH), 1)});
        ASSERT_TRUE(client.appendRequest(inbound));
        client.handle();

        std::string out;
        while (client.hasResponse())
            out += client.takeResponse();
        RequestBuffer buf;
        ASSERT_TRUE(buf.append(out));
        FrameDecoder dec;
        bool sawGoaway = false;
        while (buf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(buf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8)
            {
                sawGoaway = frame::readBigEndian32((**f).payload.data() + 4) ==
                            std::to_underlying(STREAM_ERROR::PROTOCOL_ERROR);
            }
        }
        EXPECT_TRUE(sawGoaway);
    }
}

TEST(HandlerInboundHttp2, ProxyModeHandlesMaxHeaderListSizeAndSettingsFlood)
{
    // 1) Settings flood in proxy mode
    {
        HandlerInboundHttp2<handler::HandlerInboundProxy> server;
        std::string wire;
        wire.append(HandlerInboundHttp2<>::kClientPreface);
        for (int i = 0; i < 20; ++i)
        {
            appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
        }
        ASSERT_TRUE(server.appendRequest(wire));
        server.handle();
        EXPECT_EQ(server.inboundStage(), handler::InboundStage::ERROR);

        std::string out;
        while (server.hasResponse())
            out += server.takeResponse();
        RequestBuffer outBuf;
        ASSERT_TRUE(outBuf.append(out));
        FrameDecoder dec;
        bool sawEnhance = false;
        while (outBuf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(outBuf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8 &&
                frame::readBigEndian32((**f).payload.data() + 4) == std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM))
            {
                sawEnhance = true;
            }
        }
        EXPECT_TRUE(sawEnhance);
    }

    // 2) MAX_HEADER_LIST_SIZE in proxy mode
    {
        HandlerInboundHttp2<handler::HandlerInboundProxy> server;
        std::string wire;
        wire.append(HandlerInboundHttp2<>::kClientPreface);
        appendFrame(wire, FrameView{.streamId = 0,
                                    .type = FRAME_TYPE::SETTINGS,
                                    .flags = 0,
                                    .payload = setting(http2::settings::kMaxHeaderListSizeId, 16)});
        http::Request connectReq;
        connectReq.method = "CONNECT";
        connectReq.authority = "example.com:443";
        connectReq.majorVersion = 2;
        appendFrame(wire, FrameView{.streamId = 1,
                                    .type = FRAME_TYPE::HEADERS,
                                    .flags = FrameFlags::kEndHeaders,
                                    .payload = HpackEncoder::encode(http::requestToHeaderBlock(connectReq))});
        ASSERT_TRUE(server.appendRequest(wire));
        server.handle();
        EXPECT_EQ(server.inboundStage(), handler::InboundStage::ERROR);

        std::string out;
        while (server.hasResponse())
            out += server.takeResponse();
        RequestBuffer outBuf;
        ASSERT_TRUE(outBuf.append(out));
        FrameDecoder dec;
        bool sawEnhance = false;
        while (outBuf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(outBuf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8 &&
                frame::readBigEndian32((**f).payload.data() + 4) == std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM))
            {
                sawEnhance = true;
            }
        }
        EXPECT_TRUE(sawEnhance);
    }
}

TEST(HandlerOutboundHttp2, EnforcesRequestBodyMemoryLimits)
{
    handler::HandlerOutboundHttp2 client;
    client.setMaxRequestBytes(100);

    http::RequestHead reqHead;
    reqHead.method = "POST";
    reqHead.scheme = "https";
    reqHead.authority = "example.com";
    reqHead.target = "/upload";

    // 先建立连接并把对端流初始窗口设为 0，让后续写入的请求体滞留在内存队列里
    const auto s1 = client.openRequest(reqHead);
    ASSERT_TRUE(s1.has_value());
    while (client.hasResponse())
        (void)client.takeResponse();
    std::string zeroWin;
    appendFrame(zeroWin, FrameView{.streamId = 0,
                                   .type = FRAME_TYPE::SETTINGS,
                                   .flags = 0,
                                   .payload = setting(std::to_underlying(SETTINGS_ID::INITIAL_WINDOW_SIZE), 0)});
    ASSERT_TRUE(client.appendRequest(zeroWin));
    client.handle();
    while (client.hasResponse())
        (void)client.takeResponse();

    // 单流超限被拒
    EXPECT_EQ(s1->request.write(std::string(60, 'a')), http::WriteStatus::OK);
    EXPECT_EQ(s1->request.write(std::string(50, 'a')), http::WriteStatus::WOULD_BLOCK);

    // 连接级聚合超限被拒（60 + 50 > 100），但不超限部分（60 + 40 == 100）可写
    const auto s2 = client.openRequest(reqHead);
    ASSERT_TRUE(s2.has_value());
    EXPECT_EQ(s2->request.write(std::string(50, 'b')), http::WriteStatus::WOULD_BLOCK);
    EXPECT_EQ(s2->request.write(std::string(40, 'b')), http::WriteStatus::OK);

    // 取消 s1 释放 60 字节额度后，s2 可以继续写入
    s1->request.cancel();
    EXPECT_EQ(s2->request.write(std::string(50, 'c')), http::WriteStatus::OK);
}

TEST(HandlerOutboundHttp2, StreamsLargeResponseWithoutRetainedBodyLimit)
{
    handler::HandlerOutboundHttp2 client;
    client.setMaxRequestBytes(100);

    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/data";

    size_t streamedBytes = 0;
    bool completed = false;
    auto opened = client.openRequest(req);
    ASSERT_TRUE(opened.has_value());
    EXPECT_TRUE(opened->request.finish());
    opened->response.setEvents({
        .onBodyChunk = [&](std::string_view chunk) { streamedBytes += chunk.size(); },
        .onComplete = [&] { completed = true; },
    });
    while (client.hasResponse())
        (void)client.takeResponse();

    http::Response ok;
    ok.statusCode = 200;
    const std::string hdr = HpackEncoder::encode(http::responseToHeaderBlock(ok));
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders, .payload = hdr});
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = FrameFlags::kEndStream, .payload = std::string(250, '3')});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    EXPECT_TRUE(completed);
    EXPECT_EQ(streamedBytes, 250u);
    EXPECT_EQ(client.activeStreams(), 0u);
}

TEST(HandlerInboundHttp2, HpackDecoderRespectsConfiguredMaxHeaderListSize)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    struct ConfigRestore
    {
        mynet::MynetConfig cfg;
        ~ConfigRestore() { mynet::publishMynetConfig(cfg); }
    } restore{saved};

    // 1) 配置更小的上限（256 B）：超过 256 B 但远小于 64 KiB 的请求头也应被 RST_STREAM(ENHANCE_YOUR_CALM) 拒绝
    {
        mynet::MynetConfig cfg = saved;
        cfg.http2.maxHeaderListSize = 256;
        mynet::publishMynetConfig(cfg);

        ProbeMux mux;
        mux.warmUp();

        http::Request req;
        req.method = "GET";
        req.scheme = "https";
        req.authority = "example.com";
        req.target = "/";
        req.headers.push_back({"x-small-overflow", std::string(200, 'a')});
        mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders,
                           HpackEncoder::encode(http::requestToHeaderBlock(req))));

        const auto frames = mux.takeFrames();
        ASSERT_FALSE(frames.empty());
        EXPECT_EQ(frames.back().type, FRAME_TYPE::RESET);
        EXPECT_EQ(frames.back().streamId, 1u);
        EXPECT_EQ(frame::readBigEndian32(frames.back().payload.data()),
                  std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM));
        EXPECT_FALSE(mux.error.has_value());
    }

    // 2) 配置更大的上限（128 KiB）：超过默认 64 KiB 的请求头应正常解码打开流
    {
        mynet::MynetConfig cfg = saved;
        cfg.http2.maxHeaderListSize = 128 << 10;
        mynet::publishMynetConfig(cfg);

        ProbeMux mux;
        mux.warmUp();

        http::Request req;
        req.method = "GET";
        req.scheme = "https";
        req.authority = "example.com";
        req.target = "/";
        req.headers.push_back({"x-large-ok", std::string(70000, 'b')});
        const std::string encoded = HpackEncoder::encode(http::requestToHeaderBlock(req));
        std::string wire;
        Http2Serializer<http::HTTP_MODE::REQUEST>::appendHeaderBlock(wire, 1, encoded, true,
                                                                     frame::kDefaultMaxFrameSize);
        ASSERT_TRUE(mux.appendRequest(wire));
        mux.handle();

        EXPECT_FALSE(mux.error.has_value());
        ASSERT_EQ(mux.requests.size(), 1u);
        EXPECT_EQ(mux.requests.front().headers.size(), 1u);
    }
}

TEST(HandlerOutboundHttp2, AdvertisesMaxHeaderListSizeAndDistinguishesHpackErrors)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    struct ConfigRestore
    {
        mynet::MynetConfig cfg;
        ~ConfigRestore() { mynet::publishMynetConfig(cfg); }
    } restore{saved};

    mynet::MynetConfig cfg = saved;
    cfg.http2.maxHeaderListSize = 256;
    mynet::publishMynetConfig(cfg);

    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/";

    bool s1Errored = false;
    bool s2Completed = false;
    const auto s1 = client.openRequest(req);
    const auto s2 = client.openRequest(req);
    ASSERT_TRUE(s1.has_value());
    ASSERT_TRUE(s2.has_value());
    EXPECT_TRUE(s1->request.finish());
    EXPECT_TRUE(s2->request.finish());
    s1->response.setEvents({.onError = [&](const char *) { s1Errored = true; }});
    s2->response.setEvents({
        .onHeaders = [&](const http::ResponseHead &h) { EXPECT_EQ(h.statusCode, 200); },
        .onComplete = [&] { s2Completed = true; },
    });

    // 校验客户端 SETTINGS 宣告了配置的 MAX_HEADER_LIST_SIZE
    std::string initOut;
    while (client.hasResponse())
        initOut += client.takeResponse();
    ASSERT_TRUE(initOut.starts_with(Http2Parser::kClientPreface));
    RequestBuffer initBuf;
    ASSERT_TRUE(initBuf.append(std::string_view(initOut).substr(Http2Parser::kClientPreface.size())));
    FrameDecoder dec;
    bool advertisedLimit = false;
    while (initBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(initBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::SETTINGS)
        {
            for (size_t off = 0; off + 6 <= (**f).payload.size(); off += 6)
            {
                if (settingIdAt((**f).payload, off) == http2::settings::kMaxHeaderListSizeId)
                {
                    advertisedLimit = true;
                    EXPECT_EQ(settingValueAt((**f).payload, off), 256u);
                }
            }
        }
    }
    EXPECT_TRUE(advertisedLimit);

    // sid1 返回超限响应头 -> 仅 RST_STREAM(ENHANCE_YOUR_CALM)，不影响 sid2
    http::Response bigResp;
    bigResp.statusCode = 200;
    bigResp.headers.push_back({"x-big", std::string(300, 'c')});
    http::Response okResp;
    okResp.statusCode = 200;

    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(bigResp))});
    appendFrame(inbound, FrameView{.streamId = 3,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                   .payload = HpackEncoder::encode(http::responseToHeaderBlock(okResp))});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    EXPECT_TRUE(s1Errored);
    EXPECT_TRUE(s2Completed);
    EXPECT_EQ(client.activeStreams(), 0u);

    std::string out;
    while (client.hasResponse())
        out += client.takeResponse();
    RequestBuffer outBuf;
    ASSERT_TRUE(outBuf.append(out));
    bool sawResetOnSid1 = false;
    while (outBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(outBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::RESET && (**f).streamId == 1 && (**f).payload.size() == 4)
        {
            sawResetOnSid1 =
                frame::readBigEndian32((**f).payload.data()) == std::to_underlying(STREAM_ERROR::ENHANCE_YOUR_CALM);
        }
    }
    EXPECT_TRUE(sawResetOnSid1);

    // 真正的 HPACK 解码错误 -> 连接级 GOAWAY(COMPRESSION_ERROR)
    const auto s3 = client.openRequest(req);
    ASSERT_TRUE(s3.has_value());
    while (client.hasResponse())
        (void)client.takeResponse();
    std::string corrupt;
    appendFrame(corrupt, FrameView{.streamId = 5,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                   .payload = std::string("\xff\xff\xff", 3)});
    ASSERT_TRUE(client.appendRequest(corrupt));
    client.handle();

    out.clear();
    while (client.hasResponse())
        out += client.takeResponse();
    RequestBuffer errBuf;
    ASSERT_TRUE(errBuf.append(out));
    bool sawCompressionGoaway = false;
    while (errBuf.readableBytes() >= frame::kHeaderBytes)
    {
        auto f = dec.next(errBuf);
        ASSERT_TRUE(f && f->has_value());
        if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8)
        {
            sawCompressionGoaway =
                frame::readBigEndian32((**f).payload.data() + 4) == std::to_underlying(STREAM_ERROR::COMPRESSION_ERROR);
        }
    }
    EXPECT_TRUE(sawCompressionGoaway);
}

TEST(HandlerOutboundHttp2, HpackDecoderAcceptsResponseHeadersAboveDefaultWhenConfigured)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    struct ConfigRestore
    {
        mynet::MynetConfig cfg;
        ~ConfigRestore() { mynet::publishMynetConfig(cfg); }
    } restore{saved};

    mynet::MynetConfig cfg = saved;
    cfg.http2.maxHeaderListSize = 128 << 10;
    mynet::publishMynetConfig(cfg);

    handler::HandlerOutboundHttp2 client;
    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/";
    bool completed = false;
    auto opened = client.openRequest(req);
    ASSERT_TRUE(opened.has_value());
    EXPECT_TRUE(opened->request.finish());
    opened->response.setEvents({
        .onHeaders =
            [](const http::ResponseHead &r)
        {
            EXPECT_EQ(r.statusCode, 200);
            ASSERT_EQ(r.headers.size(), 1u);
            EXPECT_EQ(r.headers.front().value.size(), 70000u);
        },
        .onComplete = [&] { completed = true; },
    });
    while (client.hasResponse())
        (void)client.takeResponse();

    http::Response largeResp;
    largeResp.statusCode = 200;
    largeResp.headers.push_back({"x-large", std::string(70000, 'd')});
    std::string inbound;
    Http2Serializer<http::HTTP_MODE::RESPONSE>::appendHeaderBlock(
        inbound, 1, HpackEncoder::encode(http::responseToHeaderBlock(largeResp)), true, frame::kDefaultMaxFrameSize);
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    EXPECT_TRUE(completed);
    EXPECT_EQ(client.activeStreams(), 0u);
}

TEST(HandlerInboundHttp2, HeaderTableSizeFollowsLocalConfigNotPeerSettings)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    struct ConfigRestore
    {
        mynet::MynetConfig cfg;
        ~ConfigRestore() { mynet::publishMynetConfig(cfg); }
    } restore{saved};

    // 构造带 HPACK 动态表大小更新（512 字节）的首部块：
    // 0x20 | 5-bit prefix integer(512) + :method GET (0x82) + :path / (0x84)
    std::string blockWith512;
    hpack::encodeInteger(blockWith512, 5, 0x20, 512);
    blockWith512.append(kGetHeadersBlock);

    // 1) 对端发 SETTINGS_HEADER_TABLE_SIZE=0 不得缩小本端 HpackDecoder 上限（本端仍允许 4096）
    {
        ProbeMux mux;
        mux.warmUp();
        mux.push(makeFrame(FRAME_TYPE::SETTINGS, 0, 0,
                           setting(std::to_underlying(SETTINGS_ID::HEADER_TABLE_SIZE), 0)));
        mux.takeFrames();

        mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, blockWith512));
        EXPECT_FALSE(mux.error.has_value());
        ASSERT_EQ(mux.requests.size(), 1u);
    }

    // 2) 本端配置 headerTableSize=256：应宣告 256 并拒绝 512 字节的动态表大小更新（COMPRESSION_ERROR）
    {
        mynet::MynetConfig cfg = saved;
        cfg.http2.headerTableSize = 256;
        mynet::publishMynetConfig(cfg);

        ProbeMux mux;
        mux.handle();
        const auto initFrames = mux.takeFrames();
        bool advertised = false;
        for (const auto &f : initFrames)
        {
            if (f.type != FRAME_TYPE::SETTINGS)
                continue;
            for (size_t off = 0; off + 6 <= f.payload.size(); off += 6)
            {
                if (settingIdAt(f.payload, off) == std::to_underlying(SETTINGS_ID::HEADER_TABLE_SIZE))
                {
                    advertised = true;
                    EXPECT_EQ(settingValueAt(f.payload, off), 256u);
                }
            }
        }
        EXPECT_TRUE(advertised);

        ASSERT_TRUE(mux.appendRequest(ProbeMux::kClientPreface));
        mux.handle();
        mux.takeFrames();
        mux.push(makeFrame(FRAME_TYPE::HEADERS, 1, FrameFlags::kEndHeaders | FrameFlags::kEndStream, blockWith512));
        EXPECT_EQ(mux.error, STREAM_ERROR::COMPRESSION_ERROR);
    }
}

TEST(HandlerOutboundHttp2, HeaderTableSizeFollowsLocalConfigNotPeerSettings)
{
    const mynet::MynetConfig saved = mynet::getMynetConfig();
    struct ConfigRestore
    {
        mynet::MynetConfig cfg;
        ~ConfigRestore() { mynet::publishMynetConfig(cfg); }
    } restore{saved};

    // 构造带 HPACK 动态表大小更新（512 字节）的响应首部块：
    // 0x20 | 5-bit prefix integer(512) + :status 200 (0x88)
    std::string respBlock512;
    hpack::encodeInteger(respBlock512, 5, 0x20, 512);
    respBlock512.push_back(static_cast<char>(0x88));

    http::RequestHead req;
    req.method = "GET";
    req.scheme = "https";
    req.authority = "example.com";
    req.target = "/";

    // 1) 服务端发 SETTINGS_HEADER_TABLE_SIZE=0 不得缩小客户端 HpackDecoder 上限
    {
        handler::HandlerOutboundHttp2 client;
        bool completed = false;
        auto opened = client.openRequest(req);
        ASSERT_TRUE(opened.has_value());
        EXPECT_TRUE(opened->request.finish());
        opened->response.setEvents({
            .onHeaders = [](const http::ResponseHead &r) { EXPECT_EQ(r.statusCode, 200); },
            .onComplete = [&] { completed = true; },
        });
        while (client.hasResponse())
            (void)client.takeResponse();

        std::string inbound;
        appendFrame(inbound, FrameView{.streamId = 0,
                                       .type = FRAME_TYPE::SETTINGS,
                                       .flags = 0,
                                       .payload = setting(std::to_underlying(SETTINGS_ID::HEADER_TABLE_SIZE), 0)});
        appendFrame(inbound, FrameView{.streamId = 1,
                                       .type = FRAME_TYPE::HEADERS,
                                       .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                       .payload = respBlock512});
        ASSERT_TRUE(client.appendRequest(inbound));
        client.handle();
        EXPECT_TRUE(completed);
    }

    // 2) 客户端配置 headerTableSize=256：应宣告 256 并以 COMPRESSION_ERROR 拒绝 512 更新
    {
        mynet::MynetConfig cfg = saved;
        cfg.http2.headerTableSize = 256;
        mynet::publishMynetConfig(cfg);

        handler::HandlerOutboundHttp2 client;
        const auto opened = client.openRequest(req);
        ASSERT_TRUE(opened.has_value());

        std::string initOut;
        while (client.hasResponse())
            initOut += client.takeResponse();
        ASSERT_TRUE(initOut.starts_with(Http2Parser::kClientPreface));
        RequestBuffer initBuf;
        ASSERT_TRUE(initBuf.append(std::string_view(initOut).substr(Http2Parser::kClientPreface.size())));
        FrameDecoder dec;
        bool advertised = false;
        while (initBuf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(initBuf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::SETTINGS)
            {
                for (size_t off = 0; off + 6 <= (**f).payload.size(); off += 6)
                {
                    if (settingIdAt((**f).payload, off) == std::to_underlying(SETTINGS_ID::HEADER_TABLE_SIZE))
                    {
                        advertised = true;
                        EXPECT_EQ(settingValueAt((**f).payload, off), 256u);
                    }
                }
            }
        }
        EXPECT_TRUE(advertised);

        std::string inbound;
        appendFrame(inbound, FrameView{.streamId = 1,
                                       .type = FRAME_TYPE::HEADERS,
                                       .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                       .payload = respBlock512});
        ASSERT_TRUE(client.appendRequest(inbound));
        client.handle();

        std::string out;
        while (client.hasResponse())
            out += client.takeResponse();
        RequestBuffer outBuf;
        ASSERT_TRUE(outBuf.append(out));
        bool sawCompressionGoaway = false;
        while (outBuf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(outBuf);
            ASSERT_TRUE(f && f->has_value());
            if ((**f).type == FRAME_TYPE::GOAWAY && (**f).payload.size() >= 8)
            {
                sawCompressionGoaway =
                    frame::readBigEndian32((**f).payload.data() + 4) == std::to_underlying(STREAM_ERROR::COMPRESSION_ERROR);
            }
        }
        EXPECT_TRUE(sawCompressionGoaway);
    }
}

TEST(Http2Outbound, OpenRequestSinkBackpressureAndLifecycle)
{
    handler::HandlerOutboundHttp2 client;
    client.setMaxRequestBytes(100);

    http::RequestHead head;
    head.method = "POST";
    head.scheme = "https";
    head.authority = "example.com";
    head.target = "/stream-upload";

    bool completed = false;
    bool errored = false;
    int statusCode = 0;
    std::string responseBody;
    auto opened = client.openRequest(head);
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(opened->request);
    opened->response.setEvents({
        .onHeaders = [&statusCode](const http::ResponseHead &resp) { statusCode = resp.statusCode; },
        .onBodyChunk = [&responseBody](std::string_view chunk) { responseBody.append(chunk); },
        .onComplete = [&completed] { completed = true; },
        .onError = [&errored](const char *) { errored = true; },
    });
    while (client.hasResponse())
        (void)client.takeResponse();

    // 令对端初始窗口为 0，触发内存队列背压
    auto setting = [](uint16_t id, uint32_t value)
    {
        std::string payload;
        http2::appendSetting(payload, static_cast<http2::SETTINGS_ID>(id), value);
        return payload;
    };
    std::string zeroWin;
    appendFrame(zeroWin, FrameView{.streamId = 0,
                                   .type = FRAME_TYPE::SETTINGS,
                                   .flags = 0,
                                   .payload = setting(std::to_underlying(SETTINGS_ID::INITIAL_WINDOW_SIZE), 0)});
    ASSERT_TRUE(client.appendRequest(zeroWin));
    client.handle();
    while (client.hasResponse())
        (void)client.takeResponse();

    // write 返回 WOULD_BLOCK 后不应永久进入 FAILED 状态，后续较小写入应仍可成功
    EXPECT_EQ(opened->request.write(std::string(60, 'a')), http::WriteStatus::OK);
    EXPECT_EQ(opened->request.write(std::string(50, 'b')), http::WriteStatus::WOULD_BLOCK);
    EXPECT_EQ(opened->request.write(std::string(40, 'c')), http::WriteStatus::OK);
    EXPECT_TRUE(opened->request.finish());
    EXPECT_EQ(opened->request.write("after-finish"), http::WriteStatus::CLOSED);

    // 服务端返回响应头和 body 后触发 ResponseReader 事件
    const std::string respBlock = HpackEncoder::encode(std::vector<http::Header>{{":status", "201"}});
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = respBlock});
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::DATA,
                                   .flags = FrameFlags::kEndStream,
                                   .payload = "created"});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    EXPECT_TRUE(completed);
    EXPECT_FALSE(errored);
    EXPECT_EQ(statusCode, 201);
    EXPECT_EQ(responseBody, "created");

    // 取消和 reset 之后写入返回 CLOSED，不悬空访问
    auto second = client.openRequest(head);
    ASSERT_TRUE(second.has_value());
    second->request.cancel();
    EXPECT_EQ(second->request.write("x"), http::WriteStatus::CLOSED);

    auto third = client.openRequest(head);
    ASSERT_TRUE(third.has_value());
    client.reset();
    EXPECT_EQ(third->request.write("y"), http::WriteStatus::CLOSED);
}

TEST(Http2Outbound, OpenRequestSinkInvalidatedOnOwnerDestroy)
{
    http::OutgoingRequest dangling;
    {
        handler::HandlerOutboundHttp2 client;
        http::RequestHead head;
        head.method = "POST";
        head.scheme = "https";
        head.authority = "example.com";
        head.target = "/destroy";
        auto opened = client.openRequest(head);
        ASSERT_TRUE(opened.has_value());
        dangling = std::move(*opened);
        EXPECT_EQ(dangling.request.write("ok"), http::WriteStatus::OK);
    }
    EXPECT_EQ(dangling.request.write("after-destroy"), http::WriteStatus::CLOSED);
    EXPECT_FALSE(dangling.request.finish());
    dangling.request.cancel();
    dangling.response.pause();
    dangling.response.resume();
    dangling.response.cancel();
}

TEST(Http2Outbound, ResponseReaderEventsPauseResumeAndCancel)
{
    handler::HandlerOutboundHttp2 client;
    http::RequestHead head;
    head.method = "POST";
    head.scheme = "https";
    head.authority = "example.com";
    head.target = "/reader-stream";

    auto opened = client.openRequest(head);
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(opened->request);
    ASSERT_TRUE(opened->response);

    int statusCode = 0;
    std::string body;
    std::vector<http::Header> trailers;
    bool completed = false;
    bool errored = false;
    std::vector<std::string> order;
    bool rePauseOnce = true;

    opened->response.setEvents({
        .onHeaders =
            [&](const http::ResponseHead &respHead)
        {
            statusCode = respHead.statusCode;
            order.emplace_back("headers");
        },
        .onBodyChunk =
            [&](std::string_view chunk)
        {
            body.append(chunk);
            order.emplace_back("body");
            if (rePauseOnce)
            {
                rePauseOnce = false;
                opened->response.pause();
            }
        },
        .onTrailers =
            [&](const std::vector<http::Header> &hdrs)
        {
            trailers = hdrs;
            order.emplace_back("trailers");
        },
        .onComplete =
            [&]
        {
            completed = true;
            order.emplace_back("complete");
        },
        .onError = [&](const char *) { errored = true; },
    });

    EXPECT_TRUE(opened->request.finish());
    while (client.hasResponse())
        (void)client.takeResponse();

    // 1. 先发送 headers，再暂停消费
    const std::string respHeaders = HpackEncoder::encode(std::vector<http::Header>{{":status", "200"}});
    const std::string respTrailers = HpackEncoder::encode(std::vector<http::Header>{{"x-checksum", "abc"}});
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1,
                                   .type = FRAME_TYPE::HEADERS,
                                   .flags = FrameFlags::kEndHeaders,
                                   .payload = respHeaders});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();
    EXPECT_EQ(statusCode, 200);

    opened->response.pause();
    EXPECT_TRUE(opened->response.isPaused());

    // 2. 暂停期间到达的大块 DATA（分片满足 MAX_FRAME_SIZE，总量 > 初始窗口一半）应缓冲且暂扣 stream WINDOW_UPDATE
    const std::string largeChunk(40000, 'm');
    auto appendDataChunks = [&](std::string &dst, uint32_t streamId, std::string_view payload)
    {
        constexpr size_t kMaxFrame = 16000;
        for (size_t off = 0; off < payload.size(); off += kMaxFrame)
        {
            const size_t n = std::min(kMaxFrame, payload.size() - off);
            appendFrame(dst, FrameView{.streamId = streamId,
                                       .type = FRAME_TYPE::DATA,
                                       .flags = 0,
                                       .payload = payload.substr(off, n)});
        }
    };
    std::string dataInbound;
    appendDataChunks(dataInbound, 1, largeChunk);
    appendFrame(dataInbound, FrameView{.streamId = 1,
                                       .type = FRAME_TYPE::HEADERS,
                                       .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                       .payload = respTrailers});
    ASSERT_TRUE(client.appendRequest(dataInbound));
    client.handle();

    EXPECT_TRUE(body.empty());
    EXPECT_TRUE(trailers.empty());
    EXPECT_FALSE(completed);

    auto hasStreamWindowUpdate = [&](uint32_t targetStreamId)
    {
        std::string out;
        while (client.hasResponse())
            out += client.takeResponse();
        RequestBuffer buf;
        if (!buf.append(out))
            return false;
        FrameDecoder dec;
        while (buf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(buf);
            if (!f || !f->has_value())
                break;
            if ((**f).type == FRAME_TYPE::WINDOW_UPDATE && (**f).streamId == targetStreamId)
                return true;
        }
        return false;
    };
    EXPECT_FALSE(hasStreamWindowUpdate(1));

    // 3. 首次 resume 投递 body，并在 onBodyChunk 中重入 pause()，trailers/complete 应继续等待
    opened->response.resume();
    EXPECT_EQ(body, largeChunk);
    EXPECT_TRUE(opened->response.isPaused());
    EXPECT_TRUE(trailers.empty());
    EXPECT_FALSE(completed);

    // 4. 再次 resume 完成 trailers 和 onComplete 投递
    opened->response.resume();
    EXPECT_FALSE(errored);
    ASSERT_EQ(trailers.size(), 1u);
    EXPECT_EQ(trailers[0].name, "x-checksum");
    EXPECT_EQ(trailers[0].value, "abc");
    EXPECT_TRUE(completed);
    ASSERT_EQ(order.size(), 4u);
    EXPECT_EQ(order[0], "headers");
    EXPECT_EQ(order[1], "body");
    EXPECT_EQ(order[2], "trailers");
    EXPECT_EQ(order[3], "complete");

    // 5. 未结束的流在 pause 期间攒满窗口，resume 时补发 stream WINDOW_UPDATE
    auto second = client.openRequest(head);
    ASSERT_TRUE(second.has_value());
    EXPECT_TRUE(second->request.finish());
    while (client.hasResponse())
        (void)client.takeResponse();

    std::string secondInbound;
    appendFrame(secondInbound, FrameView{.streamId = 3,
                                         .type = FRAME_TYPE::HEADERS,
                                         .flags = FrameFlags::kEndHeaders,
                                         .payload = respHeaders});
    ASSERT_TRUE(client.appendRequest(secondInbound));
    client.handle();
    second->response.pause();

    std::string secondData;
    appendDataChunks(secondData, 3, largeChunk);
    ASSERT_TRUE(client.appendRequest(secondData));
    client.handle();
    EXPECT_FALSE(hasStreamWindowUpdate(3));

    second->response.resume();
    EXPECT_TRUE(hasStreamWindowUpdate(3));

    // 6. cancel() 发送 RST_STREAM 并使 request/response 均失效
    second->response.cancel();
    EXPECT_EQ(second->request.write("after-cancel"), http::WriteStatus::CLOSED);
    EXPECT_EQ(client.activeStreams(), 0u);
}

TEST(HandlerInboundHttp2, RequestReaderStreamsDataTrailersAndPauseResume)
{
    http::RequestHead receivedHead;
    std::string receivedBody;
    std::vector<http::Header> receivedTrailers;
    bool completed = false;
    bool rePauseOnce = true;
    http::RequestReader savedReader;
    http::ResponseSink savedResponse;
    std::vector<std::string> order;

    HandlerInboundHttp2<> server(
        [&](http::IncomingRequest req)
        {
            receivedHead = req.head;
            savedReader = req.body;
            savedResponse = req.response;
            order.emplace_back("headers");
            req.body.setEvents({
                .onBodyChunk =
                    [&](std::string_view chunk)
                {
                    receivedBody.append(chunk);
                    order.emplace_back("body");
                    if (rePauseOnce)
                    {
                        rePauseOnce = false;
                        savedReader.pause();
                    }
                },
                .onTrailers =
                    [&](const std::vector<http::Header> &hdrs)
                {
                    receivedTrailers = hdrs;
                    order.emplace_back("trailers");
                },
                .onComplete =
                    [&]
                {
                    completed = true;
                    order.emplace_back("complete");
                    http::ResponseHead resp;
                    resp.statusCode = 200;
                    EXPECT_TRUE(savedResponse.begin(std::move(resp)));
                    EXPECT_EQ(savedResponse.write(receivedBody), http::WriteStatus::OK);
                    EXPECT_TRUE(savedResponse.finish());
                },
            });
        });

    std::string wire(HandlerInboundHttp2<>::kClientPreface);
    const std::string reqHdr = HpackEncoder::encode(std::vector<http::Header>{
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", "example.com"},
        {":path", "/upload"},
    });
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders, .payload = reqHdr});
    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    // HEADERS 到达时即派发 IncomingRequest，不等待 END_STREAM
    EXPECT_EQ(receivedHead.method, "POST");
    EXPECT_EQ(receivedHead.target, "/upload");
    EXPECT_FALSE(completed);
    while (server.hasResponse())
        (void)server.takeResponse();

    // pause 后发大块 DATA（超过窗口一半）和 trailers，应缓冲且暂扣 stream WINDOW_UPDATE
    savedReader.pause();
    EXPECT_TRUE(savedReader.isPaused());
    const std::string payload(40000, 'r');
    std::string dataWire;
    constexpr size_t kMaxFrame = 16000;
    for (size_t off = 0; off < payload.size(); off += kMaxFrame)
    {
        const size_t n = std::min(kMaxFrame, payload.size() - off);
        appendFrame(dataWire, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = 0, .payload = std::string_view(payload).substr(off, n)});
    }
    const std::string trHdr = HpackEncoder::encode(std::vector<http::Header>{{"x-end", "1"}});
    appendFrame(dataWire, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream, .payload = trHdr});
    ASSERT_TRUE(server.appendRequest(dataWire));
    server.handle();

    EXPECT_TRUE(receivedBody.empty());
    EXPECT_TRUE(receivedTrailers.empty());
    EXPECT_FALSE(completed);
    while (server.hasResponse())
    {
        const std::string out = server.takeResponse();
        RequestBuffer buf;
        ASSERT_TRUE(buf.append(out));
        FrameDecoder dec;
        while (buf.readableBytes() >= frame::kHeaderBytes)
        {
            auto f = dec.next(buf);
            ASSERT_TRUE(f && f->has_value());
            EXPECT_FALSE((**f).type == FRAME_TYPE::WINDOW_UPDATE && (**f).streamId == 1);
        }
    }

    // 首次 resume 消费 body，回调内重入 pause，trailers/complete 继续等待
    savedReader.resume();
    EXPECT_EQ(receivedBody, payload);
    EXPECT_TRUE(savedReader.isPaused());
    EXPECT_TRUE(receivedTrailers.empty());
    EXPECT_FALSE(completed);

    // 再次 resume 完成 trailers + onComplete 并回显响应
    savedReader.resume();
    EXPECT_TRUE(completed);
    ASSERT_EQ(receivedTrailers.size(), 1u);
    EXPECT_EQ(receivedTrailers[0].name, "x-end");
    EXPECT_EQ(receivedTrailers[0].value, "1");
    ASSERT_EQ(order.size(), 4u);
    EXPECT_EQ(order[0], "headers");
    EXPECT_EQ(order[1], "body");
    EXPECT_EQ(order[2], "trailers");
    EXPECT_EQ(order[3], "complete");
}

TEST(HandlerInboundHttp2, BuffersBodyTrailersAndEndStreamBeforeQueuedSetEvents)
{
    std::vector<std::function<void()>> queued;
    bool inLoopThread = false;
    std::vector<std::string> order;
    std::string receivedBody;
    std::vector<http::Header> receivedTrailers;
    bool completed = false;
    http::ResponseSink savedSink;

    HandlerInboundHttp2<> server(
        [&](http::IncomingRequest request)
        {
            order.push_back("headers");
            savedSink = request.response;
            request.body.setEvents({
                .onBodyChunk = [&](std::string_view chunk)
                {
                    order.push_back("body");
                    receivedBody.append(chunk);
                },
                .onTrailers = [&](const std::vector<http::Header> &trailers)
                {
                    order.push_back("trailers");
                    receivedTrailers = trailers;
                },
                .onComplete = [&]
                {
                    order.push_back("complete");
                    completed = true;
                },
            });
        });
    server.setLoopScheduler([&](std::function<void()> task) { queued.push_back(std::move(task)); }, [] {},
                            [&]() { return inLoopThread; });

    std::string wire(HandlerInboundHttp2<>::kClientPreface);
    const std::string reqHdr = HpackEncoder::encode(std::vector<http::Header>{
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", "example.com"},
        {":path", "/queued"},
    });
    const std::string trHdr = HpackEncoder::encode(std::vector<http::Header>{{"x-queued", "1"}});
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders, .payload = reqHdr});
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = 0, .payload = "hello "});
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = 0, .payload = "world"});
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream, .payload = trHdr});
    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    // setEvents 仍在队列中时，DATA/trailers/END_STREAM 应已缓冲而非丢弃
    EXPECT_FALSE(queued.empty());
    EXPECT_TRUE(receivedBody.empty());
    EXPECT_TRUE(receivedTrailers.empty());
    EXPECT_FALSE(completed);

    // 排空队列后，事件按顺序完整回放
    while (!queued.empty())
    {
        auto task = std::move(queued.front());
        queued.erase(queued.begin());
        task();
    }
    EXPECT_EQ(receivedBody, "hello world");
    ASSERT_EQ(receivedTrailers.size(), 1u);
    EXPECT_EQ(receivedTrailers[0].name, "x-queued");
    EXPECT_EQ(receivedTrailers[0].value, "1");
    EXPECT_TRUE(completed);
    ASSERT_EQ(order.size(), 4u);
    EXPECT_EQ(order[0], "headers");
    EXPECT_EQ(order[1], "body");
    EXPECT_EQ(order[2], "trailers");
    EXPECT_EQ(order[3], "complete");

    // 完成后发送响应可正常关闭流
    inLoopThread = true;
    http::ResponseHead resp;
    resp.statusCode = 200;
    EXPECT_TRUE(savedSink.begin(std::move(resp)));
    EXPECT_TRUE(savedSink.finish());
    while (!queued.empty())
    {
        auto task = std::move(queued.front());
        queued.erase(queued.begin());
        task();
    }
    EXPECT_EQ(server.openStreams(), 0u);
}

TEST(HandlerInboundHttp2, IgnoringRequestBodyOnGetStillClosesStream)
{
    HandlerInboundHttp2<> server(
        [](http::IncomingRequest request)
        {
            http::ResponseHead resp;
            resp.statusCode = 200;
            (void)request.response.begin(std::move(resp));
            (void)request.response.finish();
        });

    std::string wire(HandlerInboundHttp2<>::kClientPreface);
    const std::string reqHdr = HpackEncoder::encode(std::vector<http::Header>{
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "example.com"},
        {":path", "/models"},
    });
    appendFrame(wire, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream, .payload = reqHdr});
    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    EXPECT_EQ(server.openStreams(), 0u);
}

TEST(Http2Outbound, LoopThreadDirectWriteAndQueuedResponseReaderBuffering)
{
    std::vector<std::function<void()>> queued;
    bool inLoopThread = true;

    handler::HandlerOutboundHttp2 client;
    client.setMaxRequestBytes(64);
    client.setLoopScheduler([&](std::function<void()> task) { queued.push_back(std::move(task)); }, [] {},
                            [&]() { return inLoopThread; });

    http::RequestHead head;
    head.method = "POST";
    head.scheme = "https";
    head.authority = "example.com";
    head.target = "/loop-and-queued";

    auto opened = client.openRequest(head);
    ASSERT_TRUE(opened.has_value());
    while (client.hasResponse())
        (void)client.takeResponse();

    // 在 loop 线程内即使设置了 postTask，write() 也应同步返回真实的 WOULD_BLOCK
    EXPECT_EQ(opened->request.write(std::string(80, 'x')), http::WriteStatus::WOULD_BLOCK);
    EXPECT_TRUE(queued.empty());

    // 切到非 loop 线程模拟异步注册 ResponseReader
    inLoopThread = false;
    std::vector<std::string> order;
    int statusCode = 0;
    std::string responseBody;
    std::vector<http::Header> responseTrailers;
    bool completed = false;
    opened->response.setEvents({
        .onHeaders = [&](const http::ResponseHead &resp)
        {
            order.push_back("headers");
            statusCode = resp.statusCode;
        },
        .onBodyChunk = [&](std::string_view chunk)
        {
            order.push_back("body");
            responseBody.append(chunk);
        },
        .onTrailers = [&](const std::vector<http::Header> &trailers)
        {
            order.push_back("trailers");
            responseTrailers = trailers;
        },
        .onComplete = [&]
        {
            order.push_back("complete");
            completed = true;
        },
    });
    ASSERT_EQ(queued.size(), 1u);

    // setEvents 尚未执行时响应 HEADERS/DATA/trailers/END_STREAM 到达
    const std::string respHdr = HpackEncoder::encode(std::vector<http::Header>{{":status", "200"}});
    const std::string trHdr = HpackEncoder::encode(std::vector<http::Header>{{"x-resp-end", "yes"}});
    std::string inbound;
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders, .payload = respHdr});
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::DATA, .flags = 0, .payload = "abc"});
    appendFrame(inbound, FrameView{.streamId = 1, .type = FRAME_TYPE::HEADERS, .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream, .payload = trHdr});
    ASSERT_TRUE(client.appendRequest(inbound));
    client.handle();

    EXPECT_FALSE(completed);
    EXPECT_EQ(statusCode, 0);
    EXPECT_TRUE(responseBody.empty());

    // 排空队列后，响应事件完整按序回放并清理流
    while (!queued.empty())
    {
        auto task = std::move(queued.front());
        queued.erase(queued.begin());
        task();
    }
    EXPECT_TRUE(completed);
    EXPECT_EQ(statusCode, 200);
    EXPECT_EQ(responseBody, "abc");
    ASSERT_EQ(responseTrailers.size(), 1u);
    EXPECT_EQ(responseTrailers[0].name, "x-resp-end");
    EXPECT_EQ(responseTrailers[0].value, "yes");
    ASSERT_EQ(order.size(), 4u);
    EXPECT_EQ(order[0], "headers");
    EXPECT_EQ(order[1], "body");
    EXPECT_EQ(order[2], "trailers");
    EXPECT_EQ(order[3], "complete");
    EXPECT_EQ(client.activeStreams(), 0u);
}

TEST(HandlerInboundHttp2, ResponseSinkWriteReportsWouldBlockWithoutClosingStream)
{
    http::ResponseSink sink;
    HandlerInboundHttp2<> server(
        [&](http::IncomingRequest request) { sink = std::move(request.response); });

    std::string wire(HandlerInboundHttp2<>::kClientPreface);
    auto setting = [](uint16_t id, uint32_t value)
    {
        std::string payload;
        http2::appendSetting(payload, static_cast<http2::SETTINGS_ID>(id), value);
        return payload;
    };
    appendFrame(wire, FrameView{.streamId = 0,
                                .type = FRAME_TYPE::SETTINGS,
                                .flags = 0,
                                .payload = setting(std::to_underlying(SETTINGS_ID::INITIAL_WINDOW_SIZE), 0)});
    const std::string reqHdr = HpackEncoder::encode(std::vector<http::Header>{
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "example.com"},
        {":path", "/backpressure"},
    });
    appendFrame(wire, FrameView{.streamId = 1,
                                .type = FRAME_TYPE::HEADERS,
                                .flags = FrameFlags::kEndHeaders | FrameFlags::kEndStream,
                                .payload = reqHdr});
    ASSERT_TRUE(server.appendRequest(wire));
    server.handle();

    http::ResponseHead head;
    head.statusCode = 200;
    ASSERT_TRUE(sink.begin(std::move(head)));
    while (server.hasResponse())
        (void)server.takeResponse();

    // 窗口为 0 时响应块滞留在 per-stream 队列中，填满后应返回 WOULD_BLOCK 且不关流
    bool sawWouldBlock = false;
    for (int i = 0; i < 4096; ++i)
    {
        const auto st = sink.write("x");
        if (st == http::WriteStatus::WOULD_BLOCK)
        {
            sawWouldBlock = true;
            break;
        }
        ASSERT_EQ(st, http::WriteStatus::OK);
    }
    EXPECT_TRUE(sawWouldBlock);
    EXPECT_EQ(server.openStreams(), 1u);

    // 释放窗口后可继续写入并正常完成
    std::string winUpdate;
    std::string inc;
    frame::appendBigEndian32(inc, 1024 * 1024);
    appendFrame(winUpdate, FrameView{.streamId = 0, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = inc});
    appendFrame(winUpdate, FrameView{.streamId = 1, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = inc});
    ASSERT_TRUE(server.appendRequest(winUpdate));
    server.handle();
    EXPECT_EQ(sink.write("recovered"), http::WriteStatus::OK);
    EXPECT_TRUE(sink.finish());
    EXPECT_EQ(sink.write("after-finish"), http::WriteStatus::CLOSED);
}
