#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief 广义代理协议：直连入站直通处理器 (Direct Inbound Proxy Handler)
     */
    class HandlerInboundDirect : public HandlerInbound
    {
    public:
        using DirectRequestCallback = std::function<void(const Address &target)>;

    private:
        DirectRequestCallback directCallback_{nullptr};
        bool triggered_{false};

    public:
        HandlerInboundDirect() noexcept { setStage(InboundStage::STREAMING); }

        explicit HandlerInboundDirect(const Address &target) noexcept
        {
            targetAddress_ = target;
            setStage(InboundStage::STREAMING);
        }

        ~HandlerInboundDirect() noexcept override = default;

        HandlerInboundDirect(const HandlerInboundDirect &) = delete;
        HandlerInboundDirect &operator=(const HandlerInboundDirect &) = delete;
        HandlerInboundDirect(HandlerInboundDirect &&) = delete;
        HandlerInboundDirect &operator=(HandlerInboundDirect &&) = delete;

        void setTarget(const Address &target) { targetAddress_ = target; }
        void setOnDirectRequest(DirectRequestCallback cb) noexcept { directCallback_ = std::move(cb); }
        void setOnRequest(DirectRequestCallback cb) noexcept { directCallback_ = std::move(cb); }
        using HandlerInbound::setOnRequest;

        void reset() noexcept override
        {
            HandlerInbound::reset();
            setStage(InboundStage::STREAMING);
            triggered_ = false;
        }

        void handle() override
        {
            if (!triggered_)
            {
                triggered_ = true;
                onMessageComplete();
                if (directCallback_ && targetAddress_.has_value())
                {
                    directCallback_(*targetAddress_);
                }
                else if (requestCallback_ && targetAddress_.has_value())
                {
                    requestCallback_(command_, *targetAddress_);
                }
            }
        }
    };
} // namespace mynet::handler
