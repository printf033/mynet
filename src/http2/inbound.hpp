#pragma once

#include "../encoding.hpp"
#include "../handler.hpp"
#include "../http/common.hpp"
#include "frame.hpp"
#include "hpack.hpp"
#include "multiplexer.hpp"
#include "parser.hpp"
#include "serializer.hpp"
#include <cstdint>
#include <functional>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::handler
{

    /**
     * @brief 统一 HTTP/2 入站处理器（复用 http2::MultiplexerHttp2 多路复用器与 Http2Parser/Http2Serializer）。
     *
     * 同时支持：
     * - 代理 CONNECT 模式（配置 authenticator 或未设置 requestHandler 时，提取目标地址并进入 STREAMING）；
     * - 普通 HTTP/2 服务端模式（通过 setRequestHandler 派发多路复用请求）。
     */
    class HandlerInboundHttp2 : public http2::MultiplexerHttp2<>
    {
    public:
        using RequestHandler = http2::MultiplexerHttp2<>::RequestCallback;
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        enum class ProxyStep : uint8_t
        {
            PREFACE,
            FRAMES,
            STREAMING,
            ERROR
        };

        AuthCallback authCallback_{nullptr};
        bool serverMode_{false};
        ProxyStep proxyStep_{ProxyStep::PREFACE};
        http2::Http2Parser proxyParser_{};
        uint32_t activeStreamId_{1};

    public:
        HandlerInboundHttp2() noexcept = default;
        explicit HandlerInboundHttp2(RequestHandler requestHandler)
            : serverMode_(true)
        {
            http2::MultiplexerHttp2<>::setRequestHandler(std::move(requestHandler));
        }

        void setRequestHandler(RequestHandler requestHandler)
        {
            serverMode_ = static_cast<bool>(requestHandler);
            http2::MultiplexerHttp2<>::setRequestHandler(std::move(requestHandler));
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        void reset() noexcept override
        {
            http2::MultiplexerHttp2<>::reset();
            proxyStep_ = ProxyStep::PREFACE;
            proxyParser_.reset();
            activeStreamId_ = 1;
        }

        void handle() override
        {
            if (serverMode_)
            {
                http2::MultiplexerHttp2<>::handle();
                return;
            }
            handleProxy();
        }

    private:
        void sendProxyResponse(uint32_t streamId, int statusCode,
                               std::vector<http::Header> extraHeaders = {})
        {
            std::string resp;
            http::Response response;
            response.statusCode = statusCode;
            response.headers = std::move(extraHeaders);
            std::string enc = http2::HpackEncoder::encode(http::responseToHeaderBlock(response));
            http2::Http2Serializer<http::HTTP_MODE::RESPONSE>::appendHeaderBlock(
                resp, streamId, enc, false, frame::kDefaultMaxFrameSize);
            [[maybe_unused]] auto _ = pushResponse(std::move(resp));
        }

        void handleProxy()
        {
            switch (proxyStep_)
            {
            case ProxyStep::PREFACE:
            {
                auto pref = proxyParser_.consumePreface(requestBuffer_);
                if (!pref)
                {
                    onParseError("HandlerInboundHttp2: invalid client preface");
                    proxyStep_ = ProxyStep::ERROR;
                    setStage(InboundStage::ERROR);
                    return;
                }
                if (!*pref)
                {
                    return;
                }

                std::string srvSettings;
                appendFrame(srvSettings, FrameView{.streamId = 0,
                                                   .type = FRAME_TYPE::SETTINGS,
                                                   .flags = 0,
                                                   .payload = ""});
                [[maybe_unused]] auto _ = pushResponse(std::move(srvSettings));
                proxyStep_ = ProxyStep::FRAMES;
                [[fallthrough]];
            }
            case ProxyStep::FRAMES:
            {
                while (requestBytes() >= frame::kHeaderBytes)
                {
                    auto frameRes = proxyParser_.nextFrame(requestBuffer_);
                    if (!frameRes.has_value())
                    {
                        onParseError("HandlerInboundHttp2: frame error");
                        proxyStep_ = ProxyStep::ERROR;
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
                            onParseError("HandlerInboundHttp2: HPACK decode error");
                            proxyStep_ = ProxyStep::ERROR;
                            setStage(InboundStage::ERROR);
                            return;
                        }

                        auto request = http::requestFromHeaderBlock(2, *decRes);

                        if (request.method != "CONNECT" || request.authority.empty())
                        {
                            sendProxyResponse(activeStreamId_, 405);
                            proxyStep_ = ProxyStep::ERROR;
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
                                sendProxyResponse(activeStreamId_, 407,
                                                  {{"proxy-authenticate", "Basic realm=\"mynet-h2\""}});
                                proxyStep_ = ProxyStep::ERROR;
                                setStage(InboundStage::ERROR);
                                return;
                            }
                        }

                        auto parsed = Address::parseHostPort(request.authority, 443);
                        if (!parsed.has_value())
                        {
                            onParseError("HandlerInboundHttp2: malformed authority");
                            proxyStep_ = ProxyStep::ERROR;
                            setStage(InboundStage::ERROR);
                            return;
                        }

                        setTarget(*parsed);
                        setCommand(http::proxy::kCmdConnect);
                        sendProxyResponse(activeStreamId_, 200);
                        proxyStep_ = ProxyStep::STREAMING;
                        setStage(InboundStage::STREAMING);
                        return;
                    }
                }
                break;
            }
            case ProxyStep::STREAMING:
            case ProxyStep::ERROR:
                break;
            }
        }
    };

} // namespace mynet::handler
