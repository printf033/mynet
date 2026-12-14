#pragma once

#include "../handler.hpp"
#include "../http/common.hpp"
#include "frame.hpp"
#include "qpack.hpp"
#include <vector>

namespace mynet::handler
{

    /**
     * @brief HTTP/3 代理协议服务端入站状态机处理器 (HTTP/3 Proxy Inbound)
     *
     * 接收客户端的 HTTP/3 CONNECT / CONNECT-UDP 隧道建立请求，
     * 解析目标 ProxyAddress，并回复 200 响应后进入 STREAMING 状态。
     */
    class HandlerInboundHttp3Proxy : public HandlerInbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        enum class Step : uint8_t
        {
            REQUEST,
            STREAMING,
            ERROR
        };
        Step step_{Step::REQUEST};

    public:
        HandlerInboundHttp3Proxy() noexcept = default;
        ~HandlerInboundHttp3Proxy() noexcept override = default;

        void reset() noexcept override
        {
            HandlerInbound::reset();
            step_ = Step::REQUEST;
        }

        void handle() override
        {
            switch (step_)
            {
            case Step::REQUEST:
            {
                if (requestBytes() < 2)
                {
                    return;
                }
                http3::FrameDecoder decoder;
                while (requestBytes() > 0)
                {
                    auto fRes = decoder.nextView(requestBuffer_);
                    if (!fRes.has_value() || !fRes->has_value())
                    {
                        break;
                    }
                    const auto &f = **fRes;

                    if (f.type == std::to_underlying(http3::FRAME_TYPE::HEADERS))
                    {
                        auto decRes = http3::decodeHeaders(f.payload);
                        if (decRes.has_value())
                        {
                            auto request = http::requestFromHeaderBlock(3, *decRes);
                            if (request.method == "CONNECT" && !request.authority.empty())
                            {
                                auto parsed = Address::parseHostPort(request.authority, 443);
                                if (parsed.has_value())
                                {
                                    setTarget(*parsed);
                                    setCommand(http::proxy::kCmdConnect);

                                    std::string resp;
                                    http::Response response;
                                    response.statusCode = 200;
                                    std::string enc;
                                    http3::encodeHeaders(enc, http::responseToHeaderBlock(response));
                                    http3::appendFrame(resp, std::to_underlying(http3::FRAME_TYPE::HEADERS), enc);
                                    [[maybe_unused]] auto _p = pushResponse(std::move(resp));

                                    step_ = Step::STREAMING;
                                    setStage(InboundStage::STREAMING);
                                    return;
                                }
                            }
                        }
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
