#pragma once

#include "../acceptor.hpp"
#include "inbound.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{
    /**
     * @brief HTTP/2 接收器 (AcceptorHttp2)
     *
     * 统一承载 HTTP/2 代理与普通 HTTP/2 服务端模式：
     * - 代理模式：通过 username/password 配置基础鉴权；
     * - 服务端模式：通过 RequestHandler 回调处理多路复用请求。
     */
    class AcceptorHttp2 : public Acceptor
    {
    public:
        using RequestHandler = handler::HandlerInboundHttp2<>::RequestHandler;
        using ProxyHandler = handler::HandlerInboundProxy;

    private:
        std::string username_{};
        std::string password_{};
        RequestHandler requestHandler_{};

    public:
        AcceptorHttp2(std::string tag = "http2", std::string host = "0.0.0.0", uint16_t port = 8443,
                      std::string username = "", std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "http2", std::move(host), port, enableSniffing),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        AcceptorHttp2(std::string tag, std::string host, uint16_t port, RequestHandler requestHandler,
                      bool enableSniffing = true)
            : Acceptor(std::move(tag), "http2", std::move(host), port, enableSniffing),
              requestHandler_(std::move(requestHandler))
        {
        }

        [[nodiscard]] inline std::string_view username() const noexcept { return username_; }
        [[nodiscard]] inline std::string_view password() const noexcept { return password_; }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            const auto preface = handler::HandlerInboundHttp2<>::kClientPreface;
            if (initialBytes.size() < preface.size())
            {
                return false;
            }
            return std::string_view(reinterpret_cast<const char *>(initialBytes.data()), preface.size()) == preface;
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            if (!requestHandler_)
            {
                auto h = std::make_unique<handler::HandlerInboundHttp2<ProxyHandler>>();
                if (!username_.empty() || !password_.empty())
                {
                    std::string u = username_;
                    std::string p = password_;
                    h->setAuthenticator([u, p](std::string_view user, std::string_view pass)
                                        { return user == u && (p.empty() || pass == p); });
                }
                return h;
            }
            auto h = std::make_unique<handler::HandlerInboundHttp2<>>();
            h->setRequestHandler(requestHandler_);
            return h;
        }
    };

} // namespace mynet
