#include "http/message.hpp"
#include "http3/control.hpp"
#include "http3/inbound_.hpp"
#include "quic/quic.hpp"
#include "quic/varint.hpp"
#include "test_config_support.hpp"
#include <gtest/gtest.h>

using namespace mynet;
using namespace mynet::quic;
using namespace mynet::http3;

TEST(HttpMessage, HTTP3ExtendedConnectMapsToSharedRequest)
{
    const std::vector<http::Header> headerBlock = {
        {":method", "CONNECT"},
        {":protocol", "connect-udp"},
        {":scheme", "https"},
        {":authority", "proxy.example:443"},
        {":path", "/.well-known/masque/udp/example.com/443/"},
        {"capsule-protocol", "?1"},
    };

    const auto request = http::requestFromHeaderBlock(3, headerBlock);
    EXPECT_EQ(request.majorVersion, 3u);
    EXPECT_EQ(request.method, "CONNECT");
    EXPECT_EQ(request.protocol, "connect-udp");
    EXPECT_EQ(request.scheme, "https");
    EXPECT_EQ(request.authority, "proxy.example:443");
    EXPECT_EQ(request.target, "/.well-known/masque/udp/example.com/443/");
    ASSERT_EQ(request.headers.size(), 1u);
    EXPECT_EQ(request.headers[0].name, "capsule-protocol");
}

// ============================================================================
// 1. Varint Tests (RFC 9000 Section 16)
// ============================================================================

TEST(Http3Varint, RoundTripVariousLengths)
{
    const std::vector<uint64_t> testValues = {
        0,
        1,
        25,
        63, // 1-byte
        64,
        100,
        1000,
        16383, // 2-byte
        16384,
        65536,
        1000000,
        1073741823, // 4-byte
        1073741824ULL,
        1ULL << 32,
        1ULL << 40,
        (1ULL << 62) - 1 // 8-byte
    };

    for (uint64_t val : testValues)
    {
        std::string buf;
        appendVarint(buf, val);
        EXPECT_EQ(buf.size(), varintLength(val));

        const auto *ptr = reinterpret_cast<const uint8_t *>(buf.data());
        size_t rem = buf.size();
        auto res = readVarint(ptr, rem);
        ASSERT_TRUE(res.has_value()) << "Failed to decode val=" << val;
        EXPECT_EQ(*res, val);
        EXPECT_EQ(rem, 0u);
    }
}

TEST(Http3Varint, DecodeVarintFromBuffer)
{
    RequestBuffer buf;
    std::string s;
    appendVarint(s, 15213);
    [[maybe_unused]] auto _ = buf.append(s.data(), s.size());

    auto res = decodeVarint(buf);
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(res->has_value());
    EXPECT_EQ(**res, 15213u);
    EXPECT_EQ(buf.readableBytes(), 0u);
}

TEST(Http3Varint, IncompleteBytesReturnsNullopt)
{
    RequestBuffer buf;
    // 写入一个需要 4 字节的数字的前 2 字节
    std::string full;
    appendVarint(full, 100000);
    ASSERT_EQ(full.size(), 4u);

    [[maybe_unused]] auto _ = buf.append(full.data(), 2);
    auto res = decodeVarint(buf);
    ASSERT_TRUE(res.has_value());
    EXPECT_FALSE(res->has_value()); // 字节不足一完整变长整数
    EXPECT_EQ(buf.readableBytes(), 2u);
}

// ============================================================================
// 2. HTTP/3 Frame Tests (RFC 9114 Section 7)
// ============================================================================

TEST(Http3Frame, AppendAndDecodeSingleFrame)
{
    std::string frameBytes;
    appendFrame(frameBytes, std::to_underlying(FRAME_TYPE::DATA), "hello http3 data");

    RequestBuffer buf;
    [[maybe_unused]] auto _ = buf.append(frameBytes.data(), frameBytes.size());

    FrameDecoder decoder;
    auto res = decoder.next(buf);
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(res->has_value());

    const Frame &f = **res;
    EXPECT_EQ(f.type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ(f.payload, "hello http3 data");
    EXPECT_EQ(buf.readableBytes(), 0u);
}

TEST(Http3Frame, ReservedGreaseDetection)
{
    EXPECT_TRUE(isReservedGreaseFrame(0x21));
    EXPECT_TRUE(isReservedGreaseFrame(0x21 + 0x1f));
    EXPECT_TRUE(isReservedGreaseFrame(0x21 + 2 * 0x1f));
    EXPECT_FALSE(isReservedGreaseFrame(0x00));
    EXPECT_FALSE(isReservedGreaseFrame(0x01));
    EXPECT_FALSE(isReservedGreaseFrame(0x04));
}

TEST(Http3Frame, FrameTooLargeReturnsError)
{
    std::string frameBytes;
    appendFrame(frameBytes, std::to_underlying(FRAME_TYPE::DATA), "payload");

    RequestBuffer buf;
    [[maybe_unused]] auto _ = buf.append(frameBytes.data(), frameBytes.size());

    FrameDecoder decoder;
    decoder.setMaxFrameSize(3); // 限制小于 payload 尺寸 (7)
    auto res = decoder.next(buf);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), FRAME_DECODE_ERROR::FRAME_TOO_LARGE);
}

// ============================================================================
// 3. Settings Tests (RFC 9114 Section 7.2.4)
// ============================================================================

TEST(Http3Settings, EncodeAndDecodeSettings)
{
    Settings s;
    s.maxFieldSectionSize = 131072;
    s.qpackMaxTableCapacity = 4096;
    s.qpackBlockedStreams = 16;

    std::string payload;
    s.encode(payload);

    auto decodedRes = Settings::decode(payload);
    ASSERT_TRUE(decodedRes.has_value());
    EXPECT_EQ(decodedRes->maxFieldSectionSize, 131072u);
    EXPECT_EQ(decodedRes->qpackMaxTableCapacity, 4096u);
    EXPECT_EQ(decodedRes->qpackBlockedStreams, 16u);
}

// ============================================================================
// 4. QPACK Tests (RFC 9204)
// ============================================================================

TEST(Http3Qpack, StaticTableIndexedAndLiteralRoundtrip)
{
    std::vector<Header> headers = {{":method", "GET"},
                                   {":scheme", "https"},
                                   {":path", "/index.html"},
                                   {":status", "200"},
                                   {"custom-header", "custom-value"}};

    std::string encoded;
    encodeHeaders(encoded, headers);

    auto decodedRes = decodeHeaders(encoded);
    ASSERT_TRUE(decodedRes.has_value());
    const auto &decoded = *decodedRes;
    ASSERT_EQ(decoded.size(), 5u);

    EXPECT_EQ(decoded[0].name, ":method");
    EXPECT_EQ(decoded[0].value, "GET");

    EXPECT_EQ(decoded[1].name, ":scheme");
    EXPECT_EQ(decoded[1].value, "https");

    EXPECT_EQ(decoded[2].name, ":path");
    EXPECT_EQ(decoded[2].value, "/index.html");

    EXPECT_EQ(decoded[3].name, ":status");
    EXPECT_EQ(decoded[3].value, "200");

    EXPECT_EQ(decoded[4].name, "custom-header");
    EXPECT_EQ(decoded[4].value, "custom-value");
}

// ============================================================================
// 5. QUIC Primitives Tests (RFC 9000)
// ============================================================================

TEST(Http3Quic, ConnectionIdToHexAndComparison)
{
    const uint8_t rawCid[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
    ConnectionId cid = ConnectionId::fromBytes(rawCid, sizeof(rawCid));
    EXPECT_EQ(cid.length, 8u);
    EXPECT_EQ(cid.toHex(), "0123456789abcdef");

    ConnectionId cid2 = ConnectionId::fromBytes(rawCid, sizeof(rawCid));
    EXPECT_EQ(cid, cid2);
}

TEST(Http3Quic, StreamFrameSerializationAndParsing)
{
    std::string out;
    appendStreamFrame(out, 4, 1024, "stream data payload", true);

    const auto *ptr = reinterpret_cast<const uint8_t *>(out.data());
    size_t rem = out.size();

    auto sfRes = parseStreamFrame(ptr, rem);
    ASSERT_TRUE(sfRes.has_value());
    const StreamFrame &sf = *sfRes;

    EXPECT_EQ(sf.streamId, 4u);
    EXPECT_EQ(sf.offset, 1024u);
    EXPECT_TRUE(sf.fin);
    EXPECT_EQ(sf.data, "stream data payload");
    EXPECT_EQ(rem, 0u);
}

TEST(Http3Quic, ShortHeaderPacketRoundtrip)
{
    const uint8_t rawCid[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    ConnectionId dcid = ConnectionId::fromBytes(rawCid, sizeof(rawCid));

    std::string pkt;
    appendShortHeaderPacket(pkt, dcid, 42, "quic frames payload");

    auto shpRes = parseShortHeaderPacket(pkt, 8);
    ASSERT_TRUE(shpRes.has_value());
    const ShortHeaderPacket &shp = *shpRes;

    EXPECT_EQ(shp.dcid, dcid);
    EXPECT_EQ(shp.packetNumber, 42u);
    EXPECT_EQ(shp.payload, "quic frames payload");
}

// ============================================================================
// 6. HandlerInboundHttp3 Tests
// ============================================================================

TEST(HandlerInboundHttp3, ConceptConformance)
{
    static_assert(MandatoryMethodDatagram<HandlerInboundHttp3<>>);
    static_assert(HandlerConstraint<HandlerInboundHttp3<>>);
    static_assert(DerivedFromHandlerDatagram<HandlerInboundHttp3<>>);
    static_assert(Resettable<HandlerInboundHttp3<>>);
    EXPECT_TRUE(MandatoryMethodDatagram<HandlerInboundHttp3<>>);
    EXPECT_TRUE(HandlerConstraint<HandlerInboundHttp3<>>);
    EXPECT_TRUE(DerivedFromHandlerDatagram<HandlerInboundHttp3<>>);
    EXPECT_TRUE(Resettable<HandlerInboundHttp3<>>);
}

TEST(HandlerInboundHttp3, ProcessStreamFramesGeneratesResponse)
{
    HandlerInboundHttp3 handler;

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(54321);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::vector<Header> reqHeaders = {{":method", "GET"}, {":path", "/test"}};
    std::string headerBytes;
    encodeHeaders(headerBytes, reqHeaders);

    std::string frames;
    appendFrame(frames, std::to_underlying(FRAME_TYPE::HEADERS), headerBytes);
    appendFrame(frames, std::to_underlying(FRAME_TYPE::DATA), "request payload");

    handler.onDatagram(peer, frames.data(), frames.size());

    ASSERT_TRUE(handler.hasOutgoing());
    std::string resp;
    while (handler.hasOutgoing())
    {
        resp.append(handler.takeOutgoing().bytes);
    }
    EXPECT_FALSE(resp.empty());

    // 解析响应帧
    RequestBuffer respBuf;
    [[maybe_unused]] auto _2 = respBuf.append(resp.data(), resp.size());

    FrameDecoder decoder;
    auto f1Res = decoder.next(respBuf);
    ASSERT_TRUE(f1Res.has_value() && f1Res->has_value());
    EXPECT_EQ((*f1Res)->type, std::to_underlying(FRAME_TYPE::HEADERS));

    auto decodedHeadersRes = decodeHeaders((*f1Res)->payload);
    ASSERT_TRUE(decodedHeadersRes.has_value());
    bool foundStatus = false;
    for (const auto &h : *decodedHeadersRes)
    {
        if (h.name == ":status")
        {
            foundStatus = true;
            EXPECT_EQ(h.value, "200");
        }
    }
    EXPECT_TRUE(foundStatus);

    auto f2Res = decoder.next(respBuf);
    ASSERT_TRUE(f2Res.has_value() && f2Res->has_value());
    EXPECT_EQ((*f2Res)->type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ((*f2Res)->payload, "request payload"); // 回显了请求体
}

TEST(HandlerInboundHttp3, OnDatagramProcessesQuicPacketAndReplies)
{
    HandlerInboundHttp3 handler;

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(54321);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    // 1. 构造客户端 HTTP/3 请求帧
    std::vector<Header> reqHeaders = {{":method", "POST"}, {":path", "/api/echo"}};
    std::string headerPayload;
    encodeHeaders(headerPayload, reqHeaders);

    std::string h3Frames;
    appendFrame(h3Frames, std::to_underlying(FRAME_TYPE::HEADERS), headerPayload);
    appendFrame(h3Frames, std::to_underlying(FRAME_TYPE::DATA), "ping udp quic");

    // 2. 封装为 QUIC STREAM 帧 (streamId = 0, fin = true)
    std::string quicStream;
    appendStreamFrame(quicStream, 0, 0, h3Frames, true);

    // 3. 封装为 1-RTT 短首部数据报
    const uint8_t rawCid[] = {1, 2, 3, 4, 5, 6, 7, 8};
    ConnectionId dcid = ConnectionId::fromBytes(rawCid, sizeof(rawCid));
    std::string packet;
    appendShortHeaderPacket(packet, dcid, 1, quicStream);

    // 4. 输入给 onDatagram
    EXPECT_FALSE(handler.hasOutgoing());
    handler.onDatagram(peer, packet.data(), packet.size());
    EXPECT_TRUE(handler.hasOutgoing());

    // 5. 校验回复
    std::string responseStream;
    while (handler.hasOutgoing())
    {
        auto reply = handler.takeOutgoing();
        EXPECT_EQ(reply.peer.sin_port, htons(54321));
        auto shpRes = parseShortHeaderPacket(reply.bytes, 8);
        ASSERT_TRUE(shpRes.has_value());
        EXPECT_EQ(shpRes->dcid, dcid);
        const auto *p = reinterpret_cast<const uint8_t *>(shpRes->payload.data());
        size_t rem = shpRes->payload.size();
        auto sfRes = parseStreamFrame(p, rem);
        ASSERT_TRUE(sfRes.has_value());
        EXPECT_EQ(sfRes->streamId, 0u);
        responseStream.append(sfRes->data);
    }

    // 解析内部的 HTTP/3 帧
    RequestBuffer respBuf;
    [[maybe_unused]] auto _ = respBuf.append(responseStream);
    FrameDecoder decoder;
    auto h1Res = decoder.next(respBuf);
    ASSERT_TRUE(h1Res.has_value() && h1Res->has_value());
    EXPECT_EQ((*h1Res)->type, std::to_underlying(FRAME_TYPE::HEADERS));

    auto h2Res = decoder.next(respBuf);
    ASSERT_TRUE(h2Res.has_value() && h2Res->has_value());
    EXPECT_EQ((*h2Res)->type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ((*h2Res)->payload, "ping udp quic");
}

TEST(Http3Qpack, RejectsHeaderBomb)
{
    std::string block;
    block.push_back('\0');
    block.push_back('\0');

    // 尝试解码超出上限 (256 项) 的海量首部，触发防 DoS 截断
    for (int i = 0; i < 300; ++i)
    {
        encodePrefixedInt(block, 6, 0xc0, 17); // :method GET (静态表项 17)
    }

    auto res = decodeHeaders(block);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_EXCESSIVE_LOAD);
}

TEST(Http3Qpack, RejectsHeaderAccordionsOverheadInflation)
{
    std::string block;
    block.push_back('\0');
    block.push_back('\0');

    // CVE-2025-64702 Header Accordions 防御验证：
    // 每项首部计入 32 字节 RFC 9114 标准开销，防止海量小首部利用展开后内存膨胀进行 DoS 攻击
    // 构造足够多的字面量首部使得总开销越过 64 KiB
    for (int i = 0; i < 200; ++i)
    {
        // 模式: 0 0 1 0 N 0 NameLen
        encodePrefixedInt(block, 3, 0x20, 10);
        block.append("x-cust-hdr");
        // 写入 300 字节的值
        appendStringLiteral(block, std::string(300, 'x'));
    }

    auto res = decodeHeaders(block);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_EXCESSIVE_LOAD);
}

TEST(Http3Qpack, PrefixedIntDecodeOverflowRejected)
{
    // 构造持续置最高位、数值超出 64 位整数表示上限的前缀整数序列
    std::string malformed;
    malformed.push_back(static_cast<char>(0x7f)); // 7-bit prefix all 1s
    for (int i = 0; i < 11; ++i)
    {
        malformed.push_back(static_cast<char>(0xff));
    }
    const auto *ptr = reinterpret_cast<const uint8_t *>(malformed.data());
    size_t rem = malformed.size();
    auto res = decodePrefixedInt(ptr, rem, 7);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_EXCESSIVE_LOAD);
}

TEST(Http3Qpack, PrefixedIntDecodeRejectsAtLimit)
{
    // 首字节 0x7f 后跟 9 个 0xff：m 恰好走到 63，下一轮迭代触发 m > 62 拒绝。
    // 锁定"m == 63 一刀切拒绝"的边界契约，防止未来把溢出检查放宽或挪位。
    std::string malformed;
    malformed.push_back(static_cast<char>(0x7f));
    for (int i = 0; i < 9; ++i)
    {
        malformed.push_back(static_cast<char>(0xff));
    }
    malformed.push_back(static_cast<char>(0x00)); // 第 10 个字节，进入 m == 63 分支
    const auto *ptr = reinterpret_cast<const uint8_t *>(malformed.data());
    size_t rem = malformed.size();
    auto res = decodePrefixedInt(ptr, rem, 7);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_EXCESSIVE_LOAD);
}

TEST(Http3Qpack, RejectsHuffmanEncodedLiterals)
{
    // 构造首部块：前缀 + 字面量首部（H=1 表示 Huffman 编码，但数据非法）
    std::string block;
    block.push_back('\0');
    block.push_back('\0');

    // 模式: 0 0 1 0 N 0 NameLen
    encodePrefixedInt(block, 3, 0x20, 6);
    block.append("custom");
    // 写入一个 H=1 的值字面量: 0x80 | 4
    block.push_back(static_cast<char>(0x84));
    block.append("test"); // 非法 Huffman 码字

    auto res = decodeHeaders(block);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_FRAME_ERROR);
}

TEST(Http3Qpack, DecodesValidHuffmanEncodedLiterals)
{
    // 构造首部块：前缀 + 字面量首部（H=1 合法 Huffman 编码）
    std::string block;
    block.push_back('\0');
    block.push_back('\0');

    // 模式: 0 0 1 0 N 0 NameLen
    encodePrefixedInt(block, 3, 0x20, 10);
    block.append("user-agent");
    // "curl/8.22.0" 的合法 Huffman 编码: 8 字节
    const uint8_t huff[] = {0x25, 0xb6, 0x50, 0xc3, 0xcb, 0x88, 0x4b, 0x83};
    encodePrefixedInt(block, 7, 0x80, sizeof(huff));
    block.append(reinterpret_cast<const char *>(huff), sizeof(huff));

    auto res = decodeHeaders(block);
    ASSERT_TRUE(res.has_value());
    ASSERT_EQ(res->size(), 1u);
    EXPECT_EQ((*res)[0].name, "user-agent");
    EXPECT_EQ((*res)[0].value, "curl/8.22.0");
}

TEST(Http3Qpack, TruncatedLiteralReturnsFrameError)
{
    std::string block;
    block.push_back('\0');
    block.push_back('\0');

    // 模式: 0 0 1 0 N 0 NameLen (声明 10 字节，实际只给 3 字节)
    encodePrefixedInt(block, 3, 0x20, 10);
    block.append("abc"); // 截断

    auto res = decodeHeaders(block);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), H3_ERROR::H3_FRAME_ERROR);
}

TEST(HandlerInboundHttp3, RejectsServerInitiatedStreamIdFromClient)
{
    HandlerInboundHttp3 handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(12345);

    // 构造 QUIC 报文：携带服务端发起的流编号 (streamId = 1, RFC 9000 规定客户端不得主动发起奇数流)
    std::string quicPayload;
    appendStreamFrame(quicPayload, 1, 0, "illegal server-initiated stream", true);

    ConnectionId dcid = ConnectionId::fromBytes("12345678", 8);
    std::string pkt;
    appendShortHeaderPacket(pkt, dcid, 1, quicPayload);

    handler.onDatagram(peer, pkt.data(), pkt.size());
    EXPECT_EQ(handler.activeStreams(), 0u);
    EXPECT_FALSE(handler.hasOutgoing());
}

class LargeResponseHttp3Handler : public HandlerInboundHttp3<>
{
public:
    void onHttpRequestStream([[maybe_unused]] uint64_t streamId, http::IncomingRequest request) override
    {
        // 返回 1000 字节响应，远超 50 字节请求的 3 倍反弹阈值 (~150 字节)
        http::ResponseHead head;
        (void)request.response.begin(std::move(head));
        (void)request.response.write(std::string(1000, 'X'));
        (void)request.response.finish();
    }
};

TEST(HandlerInboundHttp3, AntiAmplificationLimitBlocksReflectedAmplificationUntilValidated)
{
    LargeResponseHttp3Handler handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(11223);
    inet_pton(AF_INET, "192.0.2.1", &peer.sin_addr);

    std::vector<Header> reqHeaders = {{":method", "GET"}, {":path", "/amplified"}};
    std::string headerPayload;
    encodeHeaders(headerPayload, reqHeaders);

    std::string h3Frames;
    appendFrame(h3Frames, std::to_underlying(FRAME_TYPE::HEADERS), headerPayload);

    std::string quicStream;
    appendStreamFrame(quicStream, 0, 0, h3Frames, true);

    ConnectionId dcid = ConnectionId::fromBytes("11112222", 8);
    std::string packet;
    appendShortHeaderPacket(packet, dcid, 1, quicStream);

    // 报文长度约 40-50 字节，未通过地址验证前服务端最多允许回复 3x 字节 (~150 字节)
    ASSERT_LT(packet.size(), 60u);

    // 输入给 onDatagram：触发 onRequest 生成 1000 字节响应，但被 RFC 9000 Section 8.1 抗放大防护阻断
    handler.onDatagram(peer, packet.data(), packet.size());
    EXPECT_TRUE(handler.hasOutgoing()); // HEADERS may fit within the anti-amplification budget
    while (handler.hasOutgoing())
    {
        (void)handler.takeOutgoing();
    }

    // 对该 peer 实施地址验证后，抗放大限制解除
    handler.validateAddress(peer);
    EXPECT_TRUE(handler.hasOutgoing());
    size_t responseBytes = 0;
    while (handler.hasOutgoing())
    {
        responseBytes += handler.takeOutgoing().bytes.size();
    }
    EXPECT_GT(responseBytes, 1000u);
}

TEST(HandlerInboundHttp3, PerConnectionSessionIsolationPreventsCrosstalk)
{
    HandlerInboundHttp3 handler;

    sockaddr_in peerA{};
    peerA.sin_family = AF_INET;
    peerA.sin_port = htons(10001);
    inet_pton(AF_INET, "10.0.0.1", &peerA.sin_addr);
    ConnectionId dcidA = ConnectionId::fromBytes("AAAA1111", 8);

    sockaddr_in peerB{};
    peerB.sin_family = AF_INET;
    peerB.sin_port = htons(10002);
    inet_pton(AF_INET, "10.0.0.2", &peerB.sin_addr);
    ConnectionId dcidB = ConnectionId::fromBytes("BBBB2222", 8);

    // 客户端 A：发送 stream 0 的 HEADERS (无 FIN，headersComplete = false)
    std::vector<Header> headersA = {{":method", "GET"}, {":path", "/alice"}};
    std::string hpA;
    encodeHeaders(hpA, headersA);
    std::string h3A;
    appendFrame(h3A, std::to_underlying(FRAME_TYPE::HEADERS), hpA);
    std::string qsA;
    appendStreamFrame(qsA, 0, 0, h3A, false); // fin = false
    std::string pktA;
    appendShortHeaderPacket(pktA, dcidA, 1, qsA);

    handler.onDatagram(peerA, pktA.data(), pktA.size());
    EXPECT_FALSE(handler.hasOutgoing());

    // 客户端 B：发送同 stream 0 的 HEADERS + DATA (fin = true)
    std::vector<Header> headersB = {{":method", "POST"}, {":path", "/bob"}};
    std::string hpB;
    encodeHeaders(hpB, headersB);
    std::string h3B;
    appendFrame(h3B, std::to_underlying(FRAME_TYPE::HEADERS), hpB);
    appendFrame(h3B, std::to_underlying(FRAME_TYPE::DATA), "bob-body");
    std::string qsB;
    appendStreamFrame(qsB, 0, 0, h3B, true); // fin = true
    std::string pktB;
    appendShortHeaderPacket(pktB, dcidB, 1, qsB);

    handler.onDatagram(peerB, pktB.data(), pktB.size());
    // 客户端 B 收到应答，且应答发往 peerB，携带 dcidB
    ASSERT_TRUE(handler.hasOutgoing());
    auto replyB = handler.takeOutgoing();
    EXPECT_EQ(replyB.peer.sin_port, htons(10002));
    auto shpB = parseShortHeaderPacket(replyB.bytes, 8);
    ASSERT_TRUE(shpB.has_value());
    EXPECT_EQ(shpB->dcid, dcidB);

    // 验证客户端 A 的流不受客户端 B 影响
    while (handler.hasOutgoing())
    {
        EXPECT_EQ(handler.takeOutgoing().peer.sin_port, htons(10002));
    }
}

TEST(HandlerInboundHttp3, DatagramLifecycleHooks)
{
    HandlerInboundHttp3 handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(5300);
    inet_pton(AF_INET, "192.0.2.9", &peer.sin_addr);

    handler.sendTo(peer, "stale", 5);
    ASSERT_TRUE(handler.hasOutgoing());

    handler.onParseError("dgram-side");
    handler.onMessageComplete();

    handler.reset();
    EXPECT_FALSE(handler.hasOutgoing());
    EXPECT_EQ(handler.activeStreams(), size_t{0});
}

TEST(HandlerInboundHttp3, DatagramForwardAndBroadcast)
{
    HandlerInboundHttp3 handler;

    sockaddr_in upstream{};
    upstream.sin_family = AF_INET;
    upstream.sin_port = htons(9001);
    inet_pton(AF_INET, "10.1.1.1", &upstream.sin_addr);

    // 1. forwardDatagram 报文转发测试
    const char msg[] = "masque-udp-packet";
    handler.forwardDatagram(upstream, msg, sizeof(msg) - 1);
    ASSERT_TRUE(handler.hasOutgoing());
    auto out1 = handler.takeOutgoing();
    EXPECT_EQ(out1.peer.sin_port, htons(9001));
    EXPECT_EQ(out1.bytes, msg);

    // 2. broadcastDatagram 组播测试
    sockaddr_in peer1 = upstream;
    peer1.sin_port = htons(9002);
    sockaddr_in peer2 = upstream;
    peer2.sin_port = htons(9003);

    std::vector<sockaddr_in> targets = {peer1, peer2};
    const char bcastMsg[] = "webtransport-multicast";
    handler.broadcastDatagram(targets, bcastMsg, sizeof(bcastMsg) - 1);

    EXPECT_EQ(handler.outgoingCount(), 2u);
    auto b1 = handler.takeOutgoing();
    auto b2 = handler.takeOutgoing();
    EXPECT_EQ(b1.peer.sin_port, htons(9002));
    EXPECT_EQ(b1.bytes, bcastMsg);
    EXPECT_EQ(b2.peer.sin_port, htons(9003));
    EXPECT_EQ(b2.bytes, bcastMsg);
}

// ============================================================================
// 7. Refactored HTTP/3 Stream & Zero-Copy Tests
// ============================================================================

TEST(Http3Frame, ZeroCopyFrameViewDecodesDirectlyFromBuffer)
{
    std::string frameBytes;
    appendFrame(frameBytes, std::to_underlying(FRAME_TYPE::DATA), "zerocopy-h3-payload");

    RequestBuffer buf;
    [[maybe_unused]] auto _ = buf.append(frameBytes.data(), frameBytes.size());

    FrameDecoder decoder;
    auto res = decoder.nextView(buf);
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(res->has_value());

    const FrameView &fv = **res;
    EXPECT_EQ(fv.type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ(fv.payload, "zerocopy-h3-payload");

    // 验证 Frame 与 FrameView 互相转换
    Frame owningFrame = fv;
    EXPECT_EQ(owningFrame.type, fv.type);
    EXPECT_EQ(owningFrame.payload, fv.payload);
    EXPECT_EQ(owningFrame.view().payload, fv.payload);
}

class TrackingHttp3Stream : public Handler
{
public:
    size_t handleCount = 0;
    void handle() noexcept { ++handleCount; }
};

class HookTrackingHttp3Handler : public HandlerInboundHttp3<TrackingHttp3Stream>
{
public:
    bool openCalled = false;
    bool sharedHeadersCalled = false;
    bool sharedRequestCalled = false;
    bool dataCalled = false;
    bool endCalled = false;
    bool closeCalled = false;
    uint64_t lastStreamId = 999;
    std::string lastData{};
    http::Request sharedRequest{};

    void onStreamOpen(uint64_t id) noexcept override
    {
        openCalled = true;
        lastStreamId = id;
    }

    void onHttpRequestHeaders(uint64_t id, const http::Request &request) noexcept override
    {
        sharedHeadersCalled = true;
        sharedRequest = request;
        EXPECT_EQ(id, lastStreamId);
    }

    void onHttpRequestStream(uint64_t id, http::IncomingRequest request) override
    {
        sharedRequestCalled = true;
        sharedRequest = http::requestFromHead(request.head);
        http::collectRequestBody(request.body,
                                 [this, response = std::move(request.response)](std::string body) mutable
                                 {
                                     sharedRequest.body = body;
                                     http::ResponseHead head;
                                     (void)response.begin(std::move(head));
                                     (void)response.write(std::move(body));
                                     (void)response.finish();
                                 });
        EXPECT_EQ(id, lastStreamId);
    }

    void onStreamData(uint64_t id, std::string_view bytes) noexcept override
    {
        dataCalled = true;
        lastData.assign(bytes);
        EXPECT_EQ(id, lastStreamId);
    }

    void onStreamEnd(uint64_t id) noexcept override
    {
        endCalled = true;
        EXPECT_EQ(id, lastStreamId);
    }

    void onStreamClose(uint64_t id) noexcept override
    {
        closeCalled = true;
        EXPECT_EQ(id, lastStreamId);
    }
};

class DeferredHttp3Handler : public HandlerInboundHttp3<>
{
public:
    http::ResponseSink deferred{};

    void onHttpRequestStream([[maybe_unused]] uint64_t streamId, http::IncomingRequest request) override
    {
        deferred = std::move(request.response);
    }
};

TEST(HandlerInboundHttp3, DeferredResponseKeepsStreamSlotUntilFinish)
{
    DeferredHttp3Handler handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(54323);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::string headerPayload;
    encodeHeaders(headerPayload, std::vector<Header>{{":method", "GET"}, {":path", "/deferred"}});
    std::string request;
    appendFrame(request, std::to_underlying(FRAME_TYPE::HEADERS), headerPayload);
    handler.onDatagram(peer, request.data(), request.size());

    EXPECT_EQ(handler.openStreams(), 1u);
    EXPECT_FALSE(handler.hasOutgoing());
    http::ResponseHead head;
    EXPECT_TRUE(handler.deferred.begin(std::move(head)));
    EXPECT_EQ(handler.deferred.write("first"), http::WriteStatus::OK);
    EXPECT_EQ(handler.deferred.write("-second"), http::WriteStatus::OK);
    EXPECT_TRUE(handler.deferred.finish());
    EXPECT_EQ(handler.openStreams(), 0u);

    std::string responseFrames;
    while (handler.hasOutgoing())
    {
        responseFrames.append(handler.takeOutgoing().bytes);
    }
    RequestBuffer responseBuffer;
    [[maybe_unused]] auto appendResult = responseBuffer.append(responseFrames);
    FrameDecoder decoder;
    auto headers = decoder.next(responseBuffer);
    ASSERT_TRUE(headers.has_value() && headers->has_value());
    EXPECT_EQ((*headers)->type, std::to_underlying(FRAME_TYPE::HEADERS));
    auto body = decoder.next(responseBuffer);
    ASSERT_TRUE(body.has_value() && body->has_value());
    EXPECT_EQ((*body)->type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ((*body)->payload, "first");
    auto nextBody = decoder.next(responseBuffer);
    ASSERT_TRUE(nextBody.has_value() && nextBody->has_value());
    EXPECT_EQ((*nextBody)->type, std::to_underlying(FRAME_TYPE::DATA));
    EXPECT_EQ((*nextBody)->payload, "-second");
}

TEST(HandlerInboundHttp3, CustomStreamHandlerAndLifecycleHooksDispatched)
{
    HookTrackingHttp3Handler handler;

    EXPECT_EQ(handler.openStreams(), 0u);
    EXPECT_GT(handler.streamPoolCapacity(), 0u);

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(54322);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::vector<Header> reqHeaders = {{":method", "POST"}, {":path", "/hook-test"}};
    std::string headerBytes;
    encodeHeaders(headerBytes, reqHeaders);

    std::string frames;
    appendFrame(frames, std::to_underlying(FRAME_TYPE::HEADERS), headerBytes);
    appendFrame(frames, std::to_underlying(FRAME_TYPE::DATA), "stream-data-bytes");

    handler.onDatagram(peer, frames.data(), frames.size());

    EXPECT_TRUE(handler.openCalled);
    EXPECT_TRUE(handler.sharedHeadersCalled);
    EXPECT_TRUE(handler.sharedRequestCalled);
    EXPECT_TRUE(handler.dataCalled);
    EXPECT_TRUE(handler.endCalled);
    EXPECT_TRUE(handler.closeCalled);
    EXPECT_EQ(handler.lastStreamId, 0u);
    EXPECT_EQ(handler.lastData, "stream-data-bytes");
    EXPECT_EQ(handler.sharedRequest.majorVersion, 3u);
    EXPECT_EQ(handler.sharedRequest.method, "POST");
    EXPECT_EQ(handler.sharedRequest.target, "/hook-test");
    EXPECT_EQ(handler.sharedRequest.body, "stream-data-bytes");

    // 流处理完成后流从表中清除，StreamHandler 归还对象池
    EXPECT_EQ(handler.openStreams(), 0u);
    EXPECT_TRUE(handler.hasOutgoing());
}

TEST(QuicPrimitives, FramesAckRttGuardAndHttp3Reuse)
{
    // 1. ACK / RESET_STREAM / STOP_SENDING / MAX_DATA / CONNECTION_CLOSE 编解码
    std::string wire;
    appendAckFrame(wire, AckFrame{.largestAcked = 42, .ackDelay = 5, .ackRangeCount = 0, .firstAckRange = 3});
    appendResetStreamFrame(wire, ResetStreamFrame{.streamId = 4, .errorCode = 0x100, .finalSize = 512});
    appendStopSendingFrame(wire, StopSendingFrame{.streamId = 8, .errorCode = 0x101});
    appendMaxDataFrame(wire, 1048576);
    appendMaxStreamDataFrame(wire, 4, 65536);

    const auto *p = reinterpret_cast<const uint8_t *>(wire.data());
    size_t rem = wire.size();
    auto ack = parseAckFrame(p, rem);
    ASSERT_TRUE(ack.has_value());
    EXPECT_EQ(ack->largestAcked, 42u);
    auto rst = parseResetStreamFrame(p, rem);
    ASSERT_TRUE(rst.has_value());
    EXPECT_EQ(rst->streamId, 4u);
    EXPECT_EQ(rst->finalSize, 512u);
    auto ss = parseStopSendingFrame(p, rem);
    ASSERT_TRUE(ss.has_value());
    EXPECT_EQ(ss->streamId, 8u);
    EXPECT_TRUE(skipFrame(p, rem)); // MAX_DATA
    EXPECT_TRUE(skipFrame(p, rem)); // MAX_STREAM_DATA
    EXPECT_EQ(rem, 0u);

    // 2. AntiAmplificationGuard / AckTracker / RttEstimator
    AntiAmplificationGuard guard;
    guard.recordReceived(100);
    EXPECT_TRUE(guard.canSend(300));
    EXPECT_FALSE(guard.canSend(301));
    guard.markValidated();
    EXPECT_TRUE(guard.canSend(10000));

    AckTracker ackTracker;
    ackTracker.onPacketReceived(7, true);
    auto pendingAck = ackTracker.consumeAckPending(2);
    ASSERT_TRUE(pendingAck.has_value());
    EXPECT_EQ(pendingAck->largestAcked, 7u);
    EXPECT_FALSE(ackTracker.consumeAckPending().has_value());

    RttEstimator rtt;
    rtt.update(20000);
    rtt.update(24000, 1000);
    EXPECT_GT(rtt.ptoUs(), 20000u);

    // 3. HandlerInboundHttp3 在同一个 QUIC 短首部包内先遇到 ACK 帧，仍可正确跳过并解析后续 STREAM 帧
    HandlerInboundHttp3 handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(55555);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::vector<Header> reqHeaders = {{":method", "GET"}, {":path", "/ack-then-stream"}};
    std::string h3Hdr;
    encodeHeaders(h3Hdr, reqHeaders);
    std::string h3Frames;
    http3::appendFrame(h3Frames, std::to_underlying(FRAME_TYPE::HEADERS), h3Hdr);

    std::string quicPayload;
    appendAckFrame(quicPayload, AckFrame{.largestAcked = 1, .ackDelay = 0, .ackRangeCount = 0, .firstAckRange = 0});
    appendStreamFrame(quicPayload, 0, 0, h3Frames, true);

    std::string pkt;
    auto dcid = ConnectionId::fromBytes("12345678", 8);
    appendShortHeaderPacket(pkt, dcid, 10, quicPayload);

    handler.onDatagram(peer, pkt.data(), pkt.size());
    EXPECT_TRUE(handler.hasOutgoing());
}

class QueuedReaderHttp3Handler : public HandlerInboundHttp3<>
{
public:
    std::string body{};
    bool completed{false};

    void onHttpRequestStream([[maybe_unused]] uint64_t streamId, http::IncomingRequest request) override
    {
        request.body.setEvents({
            .onBodyChunk = [this](std::string_view chunk) { body.append(chunk); },
            .onComplete = [this] { completed = true; },
        });
    }
};

TEST(HandlerInboundHttp3, BuffersInitialBodyAndCompleteBeforeQueuedSetEvents)
{
    std::vector<std::function<void()>> queued;
    bool inLoopThread = false;

    QueuedReaderHttp3Handler handler;
    handler.setLoopScheduler([&](std::function<void()> task) { queued.push_back(std::move(task)); }, [] {},
                             [&]() { return inLoopThread; });

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(55556);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::string headerPayload;
    encodeHeaders(headerPayload, std::vector<Header>{{":method", "POST"}, {":path", "/queued"}});
    std::string request;
    appendFrame(request, std::to_underlying(FRAME_TYPE::HEADERS), headerPayload);
    appendFrame(request, std::to_underlying(FRAME_TYPE::DATA), "hello-h3");
    handler.onDatagram(peer, request.data(), request.size());

    EXPECT_FALSE(queued.empty());
    EXPECT_TRUE(handler.body.empty());
    EXPECT_FALSE(handler.completed);

    while (!queued.empty())
    {
        auto task = std::move(queued.front());
        queued.erase(queued.begin());
        task();
    }
    EXPECT_EQ(handler.body, "hello-h3");
    EXPECT_TRUE(handler.completed);
}

TEST(HandlerInboundHttp3, ResponseSinkWriteReportsWouldBlockWithoutClosingStream)
{
    DeferredHttp3Handler handler;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(55557);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

    std::string headerPayload;
    encodeHeaders(headerPayload, std::vector<Header>{{":method", "GET"}, {":path", "/backpressure"}});
    std::string request;
    appendFrame(request, std::to_underlying(FRAME_TYPE::HEADERS), headerPayload);
    handler.onDatagram(peer, request.data(), request.size());

    http::ResponseHead head;
    head.statusCode = 200;
    ASSERT_TRUE(handler.deferred.begin(std::move(head)));
    ASSERT_EQ(handler.openStreams(), 1u);

    const size_t limit = getHttp3Config().maxStreamBufferBytes;
    EXPECT_EQ(handler.deferred.write(std::string(limit + 1, 'z')), http::WriteStatus::WOULD_BLOCK);
    // 流仍保持打开，后续较小写入应仍可成功
    EXPECT_EQ(handler.openStreams(), 1u);
    EXPECT_EQ(handler.deferred.write("ok"), http::WriteStatus::OK);
    EXPECT_TRUE(handler.deferred.finish());
    EXPECT_EQ(handler.deferred.write("after-finish"), http::WriteStatus::CLOSED);
}
