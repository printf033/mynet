#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief 广义代理协议：直连出站处理器 (Direct Outbound Proxy Handler)
     *
     * 初始即处于 STREAMING 状态，建连后可直接通过 Linux splice 桥接入站。
     */
    class HandlerOutboundDirect : public Handler
    {
    public:
        HandlerOutboundDirect() noexcept { setStage(OutboundStage::STREAMING); }
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }

        explicit HandlerOutboundDirect(const Address &target) noexcept
            : Handler(target)
        {
            setStage(OutboundStage::STREAMING);
        }

        void reset() noexcept override
        {
            Handler::reset();
            setStage(OutboundStage::STREAMING);
        }

        void handle() override {}
    };
} // namespace mynet::handler
