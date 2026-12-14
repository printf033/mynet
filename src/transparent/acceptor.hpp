#pragma once

#include "../acceptor.hpp"
#include "protocol.hpp"
#include "inbound.hpp"

namespace mynet
{

/**
     * @brief Linux TProxy 透明代理接收器 (AcceptorTransparent)
     */
    class AcceptorTransparent : public Acceptor
    {
    public:
        AcceptorTransparent(std::string tag, std::string host, uint16_t port, bool enableSniffing = true)
            : Acceptor(std::move(tag), "tproxy", std::move(host), port, enableSniffing)
        {
        }

        Result<> listen(int backlog = 128, bool reuseAddr = true, bool reusePort = true) noexcept override
        {
            if (auto r = Acceptor::listen(backlog, reuseAddr, reusePort); !r)
            {
                return r;
            }

            int transparentOpt = 1;
            if (::setsockopt(socket_.fd(), SOL_IP, IP_TRANSPARENT, &transparentOpt, sizeof(transparentOpt)) < 0)
            {
                LOG_WARN("AcceptorTransparent: setsockopt IP_TRANSPARENT on fd {} failed: {}", socket_.fd(),
                         errnoText(errno));
            }
            return {};
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            auto h = std::make_unique<handler::HandlerInboundTProxy>();
            h->setSniffing(enableSniffing_);
            return h;
        }
    };

} // namespace mynet
