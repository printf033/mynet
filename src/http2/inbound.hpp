#pragma once

#include "../encoding.hpp"
#include "../handler.hpp"
#include "../http/common.hpp"
#include "frame.hpp"
#include "handler.hpp"
#include "hpack.hpp"
#include <cstdint>
#include <functional>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::handler
{

/**
 * @brief 普通 HTTP/2 入站服务器处理器。
 *
 * 连接级多路复用实现位于 http2::HandlerHttp2；此类型与 HTTP/1 入站处理器保持一致的入口。
 */
class HandlerInboundHttp2 : public http2::HandlerHttp2<>
{
public:
    using RequestHandler = http2::HandlerHttp2<>::RequestCallback;

    HandlerInboundHttp2() noexcept = default;
    explicit HandlerInboundHttp2(RequestHandler requestHandler)
    {
        setRequestHandler(std::move(requestHandler));
    }
};

/**
     * @brief HTTP/2 代理协议服务端入站状态机处理器 (HTTP/2 Proxy Inbound)
     *
     * 接收客户端的 HTTP/2 连接前言与 SETTINGS 帧，并解析 Stream 上的 :method=CONNECT 请求，
     * 提取目标 ProxyAddress，完成鉴权与 200 响应后进入 STREAMING 状态。
     */
    class HandlerInboundHttp2Proxy : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        enum class Step : uint8_t
        {
            PREFACE,
            FRAMES,
            STREAMING,
            ERROR
        };
        Step step_{Step::PREFACE};
        AuthCallback authCallback_{nullptr};
        uint32_t activeStreamId_{1};

    public:
        HandlerInboundHttp2Proxy() noexcept = default;
        ~HandlerInboundHttp2Proxy() noexcept override = default;

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            step_ = Step::PREFACE;
            activeStreamId_ = 1;
        }

        void handle() override
        {
            switch (step_)
            {
            case Step::PREFACE:
            {
                if (requestBytes() < 24)
                {
                    return;
                }
                std::string_view preface(requestBegin(), 24);
                if (preface != "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                {
                    onParseError("HandlerInboundHttp2Proxy: invalid client preface");
                    step_ = Step::ERROR;
                    setStage(InboundStage::ERROR);
                    return;
                }
                requestConsume(24);

                std::string srvSettings;
                appendFrame(srvSettings, FrameView{.streamId = 0,
                                                   .type = FRAME_TYPE::SETTINGS,
                                                   .flags = 0,
                                                   .payload = ""});
                [[maybe_unused]] auto _ = pushResponse(std::move(srvSettings));
                step_ = Step::FRAMES;
                [[fallthrough]];
            }
            case Step::FRAMES:
            {
                FrameDecoder parser;
                while (requestBytes() >= frame::kHeaderBytes)
                {
                    auto frameRes = parser.nextView(requestBuffer_);
                    if (!frameRes.has_value())
                    {
                        onParseError("HandlerInboundHttp2Proxy: frame error");
                        step_ = Step::ERROR;
                        setStage(InboundStage::ERROR);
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
                    else if (f.type == FRAME_TYPE::HEADERS)
                    {
                        activeStreamId_ = f.streamId;
                        http2::HpackDecoder decoder;
                        auto decRes = decoder.decode(f.payload);
                        if (!decRes.has_value())
                        {
                            onParseError("HandlerInboundHttp2Proxy: HPACK decode error");
                            step_ = Step::ERROR;
                            setStage(InboundStage::ERROR);
                            return;
                        }

                        auto request = http::requestFromHeaderBlock(2, *decRes);

                        if (request.method != "CONNECT" || request.authority.empty())
                        {
                            std::string resp;
                            http::Response response;
                            response.statusCode = 405;
                            std::string enc = http2::HpackEncoder::encode(http::responseToHeaderBlock(response));
                            appendFrame(resp, FrameView{.streamId = activeStreamId_,
                                                        .type = FRAME_TYPE::HEADERS,
                                                        .flags = FrameFlags::kEndHeaders,
                                                        .payload = enc});
                            [[maybe_unused]] auto _ = pushResponse(std::move(resp));
                            step_ = Step::ERROR;
                            setStage(InboundStage::ERROR);
                            return;
                        }

                        if (authCallback_ != nullptr)
                        {
                            auto authHeader = http::findHeader(*decRes, "proxy-authorization");
                            bool authorized = false;
                            if (authHeader && authHeader->starts_with("Basic "))
                            {
                                auto b64 = authHeader->substr(6);
                                std::string cred;
                                if (encoding::base64Decode(b64, cred))
                                {
                                    auto colon = cred.find(':');
                                    if (colon != std::string::npos)
                                    {
                                        authorized = authCallback_(cred.substr(0, colon), cred.substr(colon + 1));
                                    }
                                }
                            }
                            if (!authorized)
                            {
                                std::string resp;
                                http::Response response;
                                response.statusCode = 407;
                                response.headers.push_back({"proxy-authenticate", "Basic realm=\"mynet-h2\""});
                                std::string enc = http2::HpackEncoder::encode(http::responseToHeaderBlock(response));
                                appendFrame(resp, FrameView{.streamId = activeStreamId_,
                                                            .type = FRAME_TYPE::HEADERS,
                                                            .flags = FrameFlags::kEndHeaders,
                                                            .payload = enc});
                                [[maybe_unused]] auto _ = pushResponse(std::move(resp));
                                step_ = Step::ERROR;
                                setStage(InboundStage::ERROR);
                                return;
                            }
                        }

                        auto parsed = Address::parseHostPort(request.authority, 443);
                        if (!parsed.has_value())
                        {
                            onParseError("HandlerInboundHttp2Proxy: malformed authority");
                            step_ = Step::ERROR;
                            setStage(InboundStage::ERROR);
                            return;
                        }

                        setTarget(*parsed);
                        setCommand(http::proxy::kCmdConnect);

                        std::string resp;
                        http::Response response;
                        response.statusCode = 200;
                        std::string enc = http2::HpackEncoder::encode(http::responseToHeaderBlock(response));
                        appendFrame(resp, FrameView{.streamId = activeStreamId_,
                                                    .type = FRAME_TYPE::HEADERS,
                                                    .flags = FrameFlags::kEndHeaders,
                                                    .payload = enc});
                        [[maybe_unused]] auto _ = pushResponse(std::move(resp));

                        step_ = Step::STREAMING;
                        setStage(InboundStage::STREAMING);
                        return;
                    }
                }
                break;
            }
            case Step::STREAMING:
            case Step::ERROR:
                break;
            }
        }
    };

} // namespace mynet::handler
