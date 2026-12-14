#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief 广义代理协议：拦截阻断出站处理器 (Block Outbound Proxy Handler)
     */
    class HandlerOutboundBlock : public HandlerOutbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

        HandlerOutboundBlock() noexcept
        {
            setCloseAfterResponse(true);
            setStage(OutboundStage::ERROR);
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            setCloseAfterResponse(true);
            setStage(OutboundStage::ERROR);
        }

        void handle() override
        {
            if (requestBytes() > 0)
            {
                requestConsume(requestBytes());
            }
            setCloseAfterResponse(true);
        }
    };
} // namespace mynet::handler
