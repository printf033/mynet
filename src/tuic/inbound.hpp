#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief TUIC 协议入站状态机处理器
     */
    class HandlerInboundTuic : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(const std::array<uint8_t, 16> &uuid)>;

    private:
        std::array<uint8_t, 16> expectedUuid_{};
        AuthCallback authCallback_{nullptr};
        bool autoReplySuccess_{true};

    public:
        HandlerInboundTuic() noexcept = default;
        explicit HandlerInboundTuic(std::string_view uuidStr) { setUuid(uuidStr); }
        ~HandlerInboundTuic() noexcept override = default;

        HandlerInboundTuic(const HandlerInboundTuic &) = delete;
        HandlerInboundTuic &operator=(const HandlerInboundTuic &) = delete;
        HandlerInboundTuic(HandlerInboundTuic &&) = delete;
        HandlerInboundTuic &operator=(HandlerInboundTuic &&) = delete;

        void setUuid(std::string_view uuidStr)
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                expectedUuid_ = *u;
            }
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }
        void setAutoReply(bool autoReply) noexcept { autoReplySuccess_ = autoReply; }

        void reset() noexcept override { HandlerInbound::reset(); }

        void handle() override
        {
            if (inboundStage() == InboundStage::HANDSHAKE)
            {
                if (!processHeader())
                {
                    return;
                }
            }
        }

        void sendReply(uint8_t rep)
        {
            const char reply[1] = {static_cast<char>(rep)};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reply, 1));
        }

    private:
        bool processHeader()
        {
            // 首部格式：[UUID 16B][CMD 1B][Address (SOCKS5)]
            const size_t avail = requestBytes();
            if (avail < 16 + 1 + 7)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());

            std::array<uint8_t, 16> clientUuid{};
            std::memcpy(clientUuid.data(), data, 16);

            bool authOk = false;
            if (authCallback_)
            {
                authOk = authCallback_(clientUuid);
            }
            else
            {
                authOk = encoding::constantTimeEqual(clientUuid, expectedUuid_);
            }

            if (!authOk)
            {
                sendReply(tuic::kRepAuthFailure);
                onParseError("TUIC: Unauthorized UUID");
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const uint8_t cmd = data[16];
            const size_t addrOffset = 17;

            size_t addrConsumed = 0;
            std::span<const uint8_t> addrSpan(data + addrOffset, avail - addrOffset);
            auto target = Address::decodeSocks5(addrSpan, addrConsumed);
            if (!target.has_value())
            {
                return false;
            }

            const size_t totalHeader = addrOffset + addrConsumed;
            command_ = cmd;
            targetAddress_ = std::move(target);
            requestConsume(totalHeader);

            if (autoReplySuccess_)
            {
                sendReply(tuic::kRepSuccess);
            }

            setStage(InboundStage::STREAMING);
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
            return true;
        }
    };
} // namespace mynet::handler
