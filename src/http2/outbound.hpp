#pragma once

#include "../encoding.hpp"
#include "../handler.hpp"
#include "../http/common.hpp"
#include "frame.hpp"
#include "hpack.hpp"
#include "parser.hpp"
#include "serializer.hpp"
#include <algorithm>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    /**
     * @brief 单请求 HTTP/2 客户端处理器。
     *
     * 在一条连接上发送一个请求，处理 SETTINGS、流控、响应首部块和响应数据。
     */
    class HandlerOutboundHttp2 : public HandlerOutbound
    {
    public:
        using ResponseHandler = std::function<void(const http::Response &)>;
        using ResponseHeadersHandler = std::function<void(const http::Response &)>;
        using BodyChunkHandler = std::function<void(std::string_view)>;

    private:
        enum class Step : uint8_t
        {
            SEND_REQUEST,
            RECEIVE_RESPONSE,
            DONE,
            ERROR
        };

        static constexpr uint32_t kStreamId = 1;
        static constexpr int64_t kInitialWindowSize = 65535;

        Step step_{Step::SEND_REQUEST};
        http::Request request_{};
        http::Response response_{};
        ResponseHandler responseHandler_{};
        ResponseHeadersHandler responseHeadersHandler_{};
        BodyChunkHandler bodyChunkHandler_{};
        bool retainResponseBody_{true};
        FrameDecoder frameDecoder_{};
        http2::HeaderBlockParser headerBlockParser_{};
        http2::HpackDecoder hpackDecoder_{};
        size_t requestBodyOffset_{0};
        int64_t sendWindow_{kInitialWindowSize};
        int64_t connectionSendWindow_{kInitialWindowSize};
        uint32_t peerInitialWindowSize_{static_cast<uint32_t>(kInitialWindowSize)};
        uint32_t peerMaxFrameSize_{frame::kDefaultMaxFrameSize};
        uint32_t receiveWindow_{65535};
        bool responseHeadersReceived_{false};
        bool responseReady_{false};
        bool proxyMode_{false};
        std::string username_{};
        std::string password_{};

    public:
        HandlerOutboundHttp2() noexcept = default;
        explicit HandlerOutboundHttp2(http::Request request) : request_(std::move(request)) {}
        HandlerOutboundHttp2(std::string_view username, std::string_view password, const Address &target)
            : HandlerOutbound(target),
              proxyMode_(true),
              username_(username),
              password_(password)
        {
        }
        explicit HandlerOutboundHttp2(const Address &target)
            : HandlerOutbound(target),
              proxyMode_(true)
        {
        }

        void setRequest(http::Request request) { request_ = std::move(request); }
        [[nodiscard]] const http::Response &response() const noexcept { return response_; }
        [[nodiscard]] bool responseReady() const noexcept { return responseReady_; }
        void setResponseHandler(ResponseHandler callback) { responseHandler_ = std::move(callback); }
        void setResponseHeadersHandler(ResponseHeadersHandler callback)
        {
            responseHeadersHandler_ = std::move(callback);
        }
        void setBodyChunkHandler(BodyChunkHandler callback, bool retainResponseBody = false)
        {
            bodyChunkHandler_ = std::move(callback);
            retainResponseBody_ = retainResponseBody;
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            step_ = Step::SEND_REQUEST;
            response_ = {};
            frameDecoder_ = {};
            headerBlockParser_.reset();
            hpackDecoder_.reset();
            requestBodyOffset_ = 0;
            sendWindow_ = kInitialWindowSize;
            connectionSendWindow_ = kInitialWindowSize;
            peerInitialWindowSize_ = static_cast<uint32_t>(kInitialWindowSize);
            peerMaxFrameSize_ = frame::kDefaultMaxFrameSize;
            receiveWindow_ = 65535;
            responseHeadersReceived_ = false;
            responseReady_ = false;
        }

        void onParseError(const char *reason) noexcept override
        {
            step_ = Step::ERROR;
            HandlerOutbound::onParseError(reason);
        }

        void handle() override
        {
            if (proxyMode_)
            {
                handleProxy();
                return;
            }
            if (step_ == Step::SEND_REQUEST)
            {
                if (!sendRequest())
                {
                    return;
                }
                step_ = Step::RECEIVE_RESPONSE;
                setStage(OutboundStage::CONNECTING);
            }
            if (step_ != Step::RECEIVE_RESPONSE)
            {
                return;
            }

            while (requestBytes() >= frame::kHeaderBytes)
            {
                auto parsed = frameDecoder_.next(requestBuffer_);
                if (!parsed)
                {
                    onParseError("HandlerOutboundHttp2: invalid HTTP/2 frame");
                    return;
                }
                if (!parsed->has_value())
                {
                    return;
                }
                if (!handleFrame(**parsed))
                {
                    return;
                }
                if (step_ != Step::RECEIVE_RESPONSE)
                {
                    return;
                }
            }
        }

    private:
        [[nodiscard]] bool sendRequest()
        {
            if (request_.method.empty())
            {
                onParseError("HandlerOutboundHttp2: request method is empty");
                return false;
            }

            http::Request request = request_;
            request.majorVersion = 2;
            request.minorVersion = 0;
            if (request.authority.empty())
            {
                if (auto host = http::findHeader(request.headers, "host"))
                {
                    request.authority = *host;
                }
            }
            if (request.authority.empty())
            {
                onParseError("HandlerOutboundHttp2: request authority is empty");
                return false;
            }
            if (request.method != "CONNECT")
            {
                if (request.scheme.empty())
                {
                    request.scheme = "https";
                }
                if (request.target.empty())
                {
                    request.target = "/";
                }
            }

            std::vector<http::Header> headers;
            headers.reserve(request.headers.size() + (request.body.empty() ? 0 : 1));
            bool hasContentLength = false;
            for (auto header : request.headers)
            {
                if (http::iequals(header.name, "proxy-connection") || http::iequals(header.name, "keep-alive") ||
                    http::iequals(header.name, "transfer-encoding") || http::iequals(header.name, "upgrade") ||
                    http::iequals(header.name, "host"))
                {
                    continue;
                }
                if (http::iequals(header.name, "te") && !http::iequals(header.value, "trailers"))
                {
                    continue;
                }
                std::transform(
                    header.name.begin(), header.name.end(), header.name.begin(), [](unsigned char ch)
                    { return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A')) : static_cast<char>(ch); });
                hasContentLength = hasContentLength || header.name == "content-length";
                headers.push_back(std::move(header));
            }
            if (!request.body.empty() && !hasContentLength)
            {
                headers.push_back({"content-length", std::to_string(request.body.size())});
            }
            request.headers = std::move(headers);

            std::string wire;
            wire.append(http2::Http2Parser::kClientPreface);
            std::string settings;
            settings.push_back('\0');
            settings.push_back(static_cast<char>(std::to_underlying(http2::SETTINGS_ID::ENABLE_PUSH)));
            frame::appendBigEndian32(settings, 0);
            appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0,
                                        .payload = settings});

            const std::string headerBlock = http2::HpackEncoder::encode(http::requestToHeaderBlock(request));
            http2::ResponseSerializer::appendHeaderBlock(wire, kStreamId, headerBlock, request.body.empty(),
                                                         peerMaxFrameSize_);

            request_ = std::move(request);
            [[maybe_unused]] auto pushed = pushResponse(std::move(wire));
            pumpRequestBody();
            return true;
        }

        void pumpRequestBody()
        {
            while (requestBodyOffset_ < request_.body.size() && sendWindow_ > 0 && connectionSendWindow_ > 0)
            {
                const size_t count = std::min({request_.body.size() - requestBodyOffset_,
                                               static_cast<size_t>(peerMaxFrameSize_),
                                               static_cast<size_t>(sendWindow_),
                                               static_cast<size_t>(connectionSendWindow_)});
                const bool final = requestBodyOffset_ + count == request_.body.size();
                std::string frameBytes;
                appendFrame(frameBytes, FrameView{
                                            .streamId = kStreamId,
                                            .type = FRAME_TYPE::DATA,
                                            .flags = static_cast<uint8_t>(final ? FrameFlags::kEndStream : 0),
                                            .payload = std::string_view(request_.body).substr(requestBodyOffset_, count)});
                [[maybe_unused]] auto pushed = pushResponse(std::move(frameBytes));
                requestBodyOffset_ += count;
                sendWindow_ -= static_cast<int64_t>(count);
                connectionSendWindow_ -= static_cast<int64_t>(count);
            }
        }

        [[nodiscard]] bool handleFrame(const Frame &frame)
        {
            if (headerBlockParser_.awaitingContinuation())
            {
                auto result = headerBlockParser_.continueWith(frame.view());
                if (!result)
                {
                    onParseError("HandlerOutboundHttp2: invalid response CONTINUATION sequence");
                    return false;
                }
                return processHeaderBlockResult(std::move(result));
            }

            switch (frame.type)
            {
            case FRAME_TYPE::SETTINGS:
                return handleSettings(frame);
            case FRAME_TYPE::PING:
                if (frame.streamId != 0 || frame.payload.size() != 8)
                {
                    onParseError("HandlerOutboundHttp2: invalid PING frame");
                    return false;
                }
                if (!frame.hasFlag(FrameFlags::kAck))
                {
                    std::string ack;
                    appendFrame(ack, FrameView{.streamId = 0,
                                               .type = FRAME_TYPE::PING,
                                               .flags = FrameFlags::kAck,
                                               .payload = frame.payload});
                    [[maybe_unused]] auto pushed = pushResponse(std::move(ack));
                }
                return true;
            case FRAME_TYPE::HEADERS:
            {
                if (frame.streamId != kStreamId)
                {
                    onParseError("HandlerOutboundHttp2: response HEADERS used an unexpected stream");
                    return false;
                }
                auto result = headerBlockParser_.begin(frame.view());
                if (!result)
                {
                    onParseError("HandlerOutboundHttp2: invalid response HEADERS");
                    return false;
                }
                return processHeaderBlockResult(std::move(result));
            }
            case FRAME_TYPE::DATA:
                return handleData(frame);
            case FRAME_TYPE::WINDOW_UPDATE:
                return handleWindowUpdate(frame);
            case FRAME_TYPE::RESET:
                if (frame.streamId != kStreamId || frame.payload.size() != 4)
                {
                    onParseError("HandlerOutboundHttp2: invalid RST_STREAM frame");
                    return false;
                }
                onParseError("HandlerOutboundHttp2: request stream reset by server");
                return false;
            case FRAME_TYPE::GOAWAY:
                if (frame.streamId != 0 || frame.payload.size() < 8)
                {
                    onParseError("HandlerOutboundHttp2: invalid GOAWAY frame");
                    return false;
                }
                if ((frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask) < kStreamId)
                {
                    onParseError("HandlerOutboundHttp2: server refused the request stream");
                    return false;
                }
                return true;
            case FRAME_TYPE::PRIORITY:
            case FRAME_TYPE::PUSH_PROMISE:
            case FRAME_TYPE::CONTINUATION:
                onParseError("HandlerOutboundHttp2: unexpected HTTP/2 frame");
                return false;
            }
            return true;
        }

        [[nodiscard]] bool handleSettings(const Frame &frame)
        {
            if (frame.streamId != 0 || (frame.payload.size() % 6) != 0)
            {
                onParseError("HandlerOutboundHttp2: invalid SETTINGS frame");
                return false;
            }
            if (frame.hasFlag(FrameFlags::kAck))
            {
                if (!frame.payload.empty())
                {
                    onParseError("HandlerOutboundHttp2: SETTINGS acknowledgement has a payload");
                    return false;
                }
                return true;
            }

            for (size_t offset = 0; offset < frame.payload.size(); offset += 6)
            {
                const auto *bytes = reinterpret_cast<const unsigned char *>(frame.payload.data() + offset);
                const uint16_t id = static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
                const uint32_t value = frame::readBigEndian32(frame.payload.data() + offset + 2);
                if (id == std::to_underlying(http2::SETTINGS_ID::ENABLE_PUSH))
                {
                    onParseError("HandlerOutboundHttp2: server sent the client-only ENABLE_PUSH setting");
                    return false;
                }
                if (id == std::to_underlying(http2::SETTINGS_ID::INITIAL_WINDOW_SIZE))
                {
                    if (value > 0x7fffffffu)
                    {
                        onParseError("HandlerOutboundHttp2: invalid initial stream window");
                        return false;
                    }
                    const int64_t updatedWindow = sendWindow_ + static_cast<int64_t>(value) - peerInitialWindowSize_;
                    if (updatedWindow > 0x7fffffff)
                    {
                        onParseError("HandlerOutboundHttp2: stream window overflow after SETTINGS");
                        return false;
                    }
                    sendWindow_ = updatedWindow;
                    peerInitialWindowSize_ = value;
                }
                else if (id == std::to_underlying(http2::SETTINGS_ID::MAX_FRAME_SIZE))
                {
                    if (value < frame::kDefaultMaxFrameSize || value > 0xffffffu)
                    {
                        onParseError("HandlerOutboundHttp2: invalid peer maximum frame size");
                        return false;
                    }
                    peerMaxFrameSize_ = value;
                }
            }

            std::string ack;
            appendFrame(ack, FrameView{.streamId = 0,
                                       .type = FRAME_TYPE::SETTINGS,
                                       .flags = FrameFlags::kAck,
                                       .payload = {}});
            [[maybe_unused]] auto pushed = pushResponse(std::move(ack));
            pumpRequestBody();
            return true;
        }

        [[nodiscard]] bool processHeaderBlockResult(http2::HeaderBlockParser::Result result)
        {
            if (!result->has_value())
            {
                return true;
            }
            const http2::HeaderBlock &block = **result;
            auto decoded = hpackDecoder_.decode(block.block);
            if (!decoded)
            {
                onParseError("HandlerOutboundHttp2: HPACK decode error in response");
                return false;
            }

            if (responseHeadersReceived_)
            {
                if (block.endStream)
                {
                    finishResponse();
                }
            }
            else
            {
                auto parsed = http::responseFromHeaderBlock(*decoded);
                if (!parsed)
                {
                    onParseError("HandlerOutboundHttp2: response has no valid :status");
                    headerBlockParser_.releaseCompletedBlock();
                    return false;
                }
                if (parsed->statusCode < 100 || parsed->statusCode >= 200)
                {
                    response_ = std::move(*parsed);
                    responseHeadersReceived_ = true;
                    if (responseHeadersHandler_)
                    {
                        responseHeadersHandler_(response_);
                    }
                    if (block.endStream)
                    {
                        finishResponse();
                    }
                }
                else if (parsed->statusCode == 101 || block.endStream)
                {
                    onParseError("HandlerOutboundHttp2: invalid informational response");
                    headerBlockParser_.releaseCompletedBlock();
                    return false;
                }
            }
            headerBlockParser_.releaseCompletedBlock();
            return true;
        }

        [[nodiscard]] bool handleData(const Frame &frame)
        {
            if (frame.streamId != kStreamId || !responseHeadersReceived_)
            {
                onParseError("HandlerOutboundHttp2: DATA arrived before response headers");
                return false;
            }

            std::string_view data = frame.payload;
            const uint32_t flowBytes = static_cast<uint32_t>(data.size());
            if (frame.hasFlag(FrameFlags::kPadded))
            {
                if (data.empty())
                {
                    onParseError("HandlerOutboundHttp2: padded DATA frame is empty");
                    return false;
                }
                const size_t padding = static_cast<unsigned char>(data.front());
                data.remove_prefix(1);
                if (padding > data.size())
                {
                    onParseError("HandlerOutboundHttp2: invalid DATA padding");
                    return false;
                }
                data.remove_suffix(padding);
            }
            if (flowBytes > receiveWindow_)
            {
                onParseError("HandlerOutboundHttp2: server exceeded the receive window");
                return false;
            }

            if (bodyChunkHandler_)
            {
                bodyChunkHandler_(data);
                if (step_ != Step::RECEIVE_RESPONSE)
                {
                    return false;
                }
            }
            if (!bodyChunkHandler_ || retainResponseBody_)
            {
                response_.body.append(data);
            }
            receiveWindow_ -= flowBytes;
            if (flowBytes > 0)
            {
                std::string update;
                std::string increment;
                frame::appendBigEndian32(increment, flowBytes);
                appendFrame(
                    update,
                    FrameView{.streamId = 0, .type = FRAME_TYPE::WINDOW_UPDATE, .flags = 0, .payload = increment});
                appendFrame(update, FrameView{.streamId = kStreamId,
                                              .type = FRAME_TYPE::WINDOW_UPDATE,
                                              .flags = 0,
                                              .payload = increment});
                [[maybe_unused]] auto pushed = pushResponse(std::move(update));
                receiveWindow_ += flowBytes;
            }
            if (frame.hasFlag(FrameFlags::kEndStream))
            {
                finishResponse();
            }
            return true;
        }

        [[nodiscard]] bool handleWindowUpdate(const Frame &frame)
        {
            if (frame.payload.size() != 4)
            {
                onParseError("HandlerOutboundHttp2: invalid WINDOW_UPDATE frame");
                return false;
            }
            const uint32_t increment = frame::readBigEndian32(frame.payload.data()) & 0x7fffffffu;
            if (increment == 0)
            {
                onParseError("HandlerOutboundHttp2: zero WINDOW_UPDATE increment");
                return false;
            }
            int64_t *window = nullptr;
            if (frame.streamId == 0)
            {
                window = &connectionSendWindow_;
            }
            else if (frame.streamId == kStreamId)
            {
                window = &sendWindow_;
            }
            else
            {
                return true;
            }
            if (*window + increment > 0x7fffffff)
            {
                onParseError("HandlerOutboundHttp2: flow-control window overflow");
                return false;
            }
            *window += increment;
            pumpRequestBody();
            return true;
        }

        void finishResponse()
        {
            if (responseReady_)
            {
                return;
            }
            responseReady_ = true;
            step_ = Step::DONE;
            setStage(OutboundStage::STREAMING);
            if (responseHandler_)
            {
                responseHandler_(response_);
            }
            onMessageComplete();
        }

        void handleProxy()
        {
            switch (step_)
            {
            case Step::SEND_REQUEST:
            {
                std::string req;
                req.append("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                appendFrame(req, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = ""});

                http::Request request;
                request.method = "CONNECT";
                request.authority = target().toString();
                request.majorVersion = 2;
                request.headers.push_back({"user-agent", "mynet/1.0"});
                if (!username_.empty())
                {
                    std::string cred = username_ + ":" + password_;
                    std::span<const uint8_t> credSpan(reinterpret_cast<const uint8_t *>(cred.data()), cred.size());
                    request.headers.push_back({"proxy-authorization", "Basic " + encoding::base64Encode(credSpan)});
                }

                std::string encodedHeaders = http2::HpackEncoder::encode(http::requestToHeaderBlock(request));
                http2::Http2Serializer<http::HTTP_MODE::REQUEST>::appendHeaderBlock(
                    req, kStreamId, encodedHeaders, false, frame::kDefaultMaxFrameSize);

                [[maybe_unused]] auto _ = pushResponse(std::move(req));
                step_ = Step::RECEIVE_RESPONSE;
                setStage(OutboundStage::CONNECTING);
                break;
            }
            case Step::RECEIVE_RESPONSE:
            {
                while (requestBytes() >= frame::kHeaderBytes)
                {
                    auto frameRes = frameDecoder_.nextView(requestBuffer_);
                    if (!frameRes.has_value())
                    {
                        onParseError("HandlerOutboundHttp2: invalid HTTP/2 frame");
                        return;
                    }
                    if (!frameRes->has_value())
                    {
                        return;
                    }

                    const auto &f = **frameRes;
                    if (f.type == FRAME_TYPE::SETTINGS)
                    {
                        if (!f.hasFlag(FrameFlags::kAck))
                        {
                            std::string ack;
                            appendFrame(ack, FrameView{.streamId = 0,
                                                       .type = FRAME_TYPE::SETTINGS,
                                                       .flags = FrameFlags::kAck,
                                                       .payload = ""});
                            [[maybe_unused]] auto _ = pushResponse(std::move(ack));
                        }
                    }
                    else if (f.type == FRAME_TYPE::HEADERS && f.streamId == kStreamId)
                    {
                        auto decRes = hpackDecoder_.decode(f.payload);
                        if (!decRes.has_value())
                        {
                            onParseError("HandlerOutboundHttp2: HPACK decode error in response");
                            return;
                        }

                        auto response = http::responseFromHeaderBlock(*decRes);
                        if (!response || response->statusCode != 200)
                        {
                            onParseError("HandlerOutboundHttp2: CONNECT rejected by upstream HTTP/2 proxy");
                            return;
                        }

                        step_ = Step::DONE;
                        setStage(OutboundStage::STREAMING);
                        return;
                    }
                }
                break;
            }
            case Step::DONE:
            case Step::ERROR:
                break;
            }
        }
    };

} // namespace mynet::handler
