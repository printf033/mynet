#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief 广义代理协议：拦截阻断入站处理器 (Block Inbound Proxy Handler)
     */
    class HandlerInboundBlock : public HandlerInbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

        HandlerInboundBlock() noexcept
        {
            setCloseAfterResponse(true);
            setStage(InboundStage::ERROR);
        }

        ~HandlerInboundBlock() noexcept override = default;

        HandlerInboundBlock(const HandlerInboundBlock &) = delete;
        HandlerInboundBlock &operator=(const HandlerInboundBlock &) = delete;
        HandlerInboundBlock(HandlerInboundBlock &&) = delete;
        HandlerInboundBlock &operator=(HandlerInboundBlock &&) = delete;

        void reset() noexcept override
        {
            HandlerInbound::reset();
            setCloseAfterResponse(true);
            setStage(InboundStage::ERROR);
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
