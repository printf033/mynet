#pragma once

#include "../acceptor.hpp"
#include "handler.hpp"
#include "inbound.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{
    /**
     * @brief HTTP/2 接收器 (AcceptorHttp2)
     */
    class AcceptorHttp2 : public Acceptor
    {
    private:
        std::string username_{};
        std::string password_{};

    public:
        AcceptorHttp2(std::string tag = "http2", std::string host = "0.0.0.0", uint16_t port = 8443,
                      std::string username = "", std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "http2", std::move(host), port, enableSniffing),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        [[nodiscard]] inline std::string_view username() const noexcept { return username_; }
        [[nodiscard]] inline std::string_view password() const noexcept { return password_; }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (initialBytes.size() < 24)
                return false;
            std::string_view sv(reinterpret_cast<const char *>(initialBytes.data()), 24);
            return sv.starts_with("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            auto h = std::make_unique<handler::HandlerInboundHttp2Proxy>();
            if (!username_.empty() || !password_.empty())
            {
                std::string u = username_;
                std::string p = password_;
                h->setAuthenticator([u, p](std::string_view user, std::string_view pass)
                                    { return user == u && (p.empty() || pass == p); });
            }
            return h;
        }
    };

    class AcceptorHttp2Server final : public Acceptor
    {
    public:
        using RequestHandler = handler::HandlerInboundHttp2::RequestHandler;

    private:
        RequestHandler requestHandler_{};

    public:
        AcceptorHttp2Server(std::string tag, std::string host, uint16_t port, RequestHandler requestHandler,
                            bool enableSniffing = true)
            : Acceptor(std::move(tag), "http2", std::move(host), port, enableSniffing),
              requestHandler_(std::move(requestHandler))
        {
        }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            const auto preface = http2::HandlerHttp2<>::kClientPreface;
            if (initialBytes.size() < preface.size())
            {
                return false;
            }
            return std::string_view(reinterpret_cast<const char *>(initialBytes.data()), preface.size()) == preface;
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            auto handler = std::make_unique<handler::HandlerInboundHttp2>();
            handler->setRequestHandler(requestHandler_);
            return handler;
        }
    };

} // namespace mynet
