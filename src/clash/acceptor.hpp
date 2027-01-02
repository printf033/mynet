#pragma once

#include "../acceptor.hpp"
#include "../http/inbound.hpp"
#include "common.hpp"
#include "inbound.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::clash
{
    template <typename CoreT = Core<>, typename HttpInboundT = handler::HandlerInboundHttp>
    class AcceptorController final : public Acceptor
    {
    private:
        std::shared_ptr<Controller<CoreT>> controller_{};

    public:
        AcceptorController(std::shared_ptr<Controller<CoreT>> controller, std::string tag = "controller",
                           std::string host = "127.0.0.1", uint16_t port = 9090)
            : Acceptor(std::move(tag), "controller", std::move(host), port, false),
              controller_(std::move(controller))
        {
        }

        AcceptorController(std::shared_ptr<Controller<CoreT>> controller, std::string host, uint16_t port)
            : AcceptorController(std::move(controller), "controller", std::move(host), port)
        {
        }

        inline void setSocketConfig(int backlog, bool reuseAddr, bool reusePort, bool tcpNoDelay, bool tcpQuickAck,
                                    int idleTimeoutSecs) noexcept
        {
            Acceptor::setSocketConfig(backlog, reuseAddr, reusePort, tcpNoDelay, tcpQuickAck, idleTimeoutSecs);
        }

        [[nodiscard]] bool match(std::span<const uint8_t> initialBytes) const noexcept override
        {
            if (initialBytes.empty())
            {
                return false;
            }
            const std::string_view bytes(reinterpret_cast<const char *>(initialBytes.data()), initialBytes.size());
            if constexpr (requires { HttpInboundT::kClientPreface; })
            {
                const auto preface = HttpInboundT::kClientPreface;
                return bytes.size() >= preface.size() && bytes.starts_with(preface);
            }
            return bytes.starts_with("GET /") || bytes.starts_with("POST /") || bytes.starts_with("PUT /") ||
                   bytes.starts_with("DELETE /") || bytes.starts_with("OPTIONS /");
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            auto h = std::make_unique<HttpInboundT>();
            h->setStreamHandlerFactory([controller = controller_]() -> std::shared_ptr<http::StreamHandler>
            {
                return std::make_shared<HandlerInboundClash<CoreT>>(controller);
            });
            return h;
        }
    };

} // namespace mynet::clash
