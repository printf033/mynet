#pragma once

#include "../handler.hpp"
#include "../forwarder.hpp"
#include "../http/common.hpp"
#include "frame.hpp"
#include "qpack.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace mynet::handler
{

/**
     * @brief HTTP/3 (QUIC/UDP) 代理出站客户端协议处理器 (HTTP/3 Proxy Outbound)
     *
     * 基于 RFC 9114 / RFC 9298 发送 HTTP/3 控制帧与 CONNECT 请求，
     * 并在收到 200 响应后进入 STREAMING 状态。
     */
    class HandlerOutboundHttp3 : public HandlerOutbound
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        std::shared_ptr<IStreamChannel> channel_{};

    public:
        HandlerOutboundHttp3() noexcept = default;
        explicit HandlerOutboundHttp3(const Address &target)
            : HandlerOutbound(target)
        {
            setStage(OutboundStage::CONNECTING);
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            channel_.reset();
        }

        [[nodiscard]] bool requiresHandshakeBeforePayload() const noexcept override
        {
            return outboundStage() != OutboundStage::STREAMING;
        }

        void setChannel(std::shared_ptr<IStreamChannel> channel) noexcept { channel_ = std::move(channel); }

        [[nodiscard]] Result<> sendPayload(std::string_view payload) noexcept override
        {
            if (channel_ == nullptr || outboundStage() != OutboundStage::STREAMING)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            auto result = channel_->writeBytes(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(payload.data()), payload.size()));
            if (!result)
            {
                return std::unexpected(result.error());
            }
            return {};
        }

        void handle() override {}
    };

} // namespace mynet::handler
