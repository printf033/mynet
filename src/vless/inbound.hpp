#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief VLESS (v0) 入站协议状态机处理器
     */
    class HandlerInboundVless : public Handler
    {
    public:
        using AuthCallback = std::function<bool(const std::array<uint8_t, 16> &uuid)>;
        [[nodiscard]] inline InboundStage stage() const noexcept { return inboundStage(); }

    private:
        AuthCallback authCallback_{nullptr};
        std::vector<std::array<uint8_t, 16>> validUuids_{};

        std::array<uint8_t, 16> clientUuid_{};
        bool autoReplySuccess_{true};
        std::string flow_{};
        vless::vision::VisionContext visionContext_{};

    public:
        HandlerInboundVless() noexcept = default;
        explicit HandlerInboundVless(std::string_view uuidStr) { setUuid(uuidStr); }
        explicit HandlerInboundVless(const std::array<uint8_t, 16> &uuid) { validUuids_.push_back(uuid); }
        ~HandlerInboundVless() noexcept override = default;

        HandlerInboundVless(const HandlerInboundVless &) = delete;
        HandlerInboundVless &operator=(const HandlerInboundVless &) = delete;
        HandlerInboundVless(HandlerInboundVless &&) = delete;
        HandlerInboundVless &operator=(HandlerInboundVless &&) = delete;

        void setUuid(std::string_view uuidStr)
        {
            validUuids_.clear();
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void addUser(std::string_view uuidStr)
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }
        void setAutoReply(bool autoReply) noexcept { autoReplySuccess_ = autoReply; }
        void setFlow(std::string_view flow) { flow_ = std::string(flow); }

        [[nodiscard]] const std::array<uint8_t, 16> &clientUuid() const noexcept { return clientUuid_; }
        [[nodiscard]] std::string_view flow() const noexcept { return flow_; }
        [[nodiscard]] vless::vision::VisionContext &visionContext() noexcept { return visionContext_; }

        void reset() noexcept override
        {
            Handler::reset();
            std::memset(clientUuid_.data(), 0, 16);
            visionContext_.reset();
        }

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

        /**
         * @brief 向客户端发送 VLESS 响应头 (Version 0x00 + Addon Length 0x00)
         */
        void sendReply()
        {
            static constexpr char kReply[2] = {static_cast<char>(vless::kVersion), 0x00};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(kReply, 2));
        }

    private:
        bool processHeader()
        {
            // VLESS 规范格式：
            // [Ver(1B)][UUID(16B)][AddonLen(1B)][Addons(M B)][CMD(1B)][Port(2B BE)][ATYP(1B)][Address(Var B)]
            const size_t avail = requestBytes();
            if (avail < 1 + 16 + 1)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != vless::kVersion)
            {
                onParseError("VLESS: Unsupported version");
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            std::array<uint8_t, 16> uuid{};
            std::memcpy(uuid.data(), data + 1, 16);

            const uint8_t addonLen = data[17];
            const size_t minHeaderBeforeAddr = 1 + 16 + 1 + addonLen + 1 + 2 + 1;
            if (avail < minHeaderBeforeAddr)
            {
                return false;
            }

            if (addonLen > 0)
            {
                std::string_view addonView(reinterpret_cast<const char *>(data + 18), addonLen);
                if (addonView.find(vless::vision::kFlowVision) != std::string_view::npos)
                {
                    flow_ = std::string(vless::vision::kFlowVision);
                    visionContext_.setUuid(uuid);
                }
            }

            // 认证 UUID
            bool authOk = false;
            if (authCallback_)
            {
                authOk = authCallback_(uuid);
            }
            else
            {
                for (const auto &v : validUuids_)
                {
                    if (encoding::constantTimeEqual(uuid, v))
                    {
                        authOk = true;
                        break;
                    }
                }
            }

            if (!authOk)
            {
                onParseError("VLESS: Unauthorized UUID");
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const size_t cmdOffset = 1 + 16 + 1 + addonLen;
            const uint8_t cmd = data[cmdOffset];
            const uint16_t port =
                (static_cast<uint16_t>(data[cmdOffset + 1]) << 8) | static_cast<uint16_t>(data[cmdOffset + 2]);
            const uint8_t atyp = data[cmdOffset + 3];
            const size_t addrOffset = cmdOffset + 4;

            size_t addrConsumed = 0;
            std::span<const uint8_t> addrSpan(data + addrOffset, avail - addrOffset);
            auto target = Address::decodeVlessAddress(atyp, addrSpan, port, addrConsumed);
            if (!target.has_value())
            {
                return false; // 地址尚未完整
            }

            const size_t totalHeaderSize = addrOffset + addrConsumed;
            command_ = cmd;
            clientUuid_ = uuid;
            targetAddress_ = std::move(target);
            requestConsume(totalHeaderSize);

            if (autoReplySuccess_)
            {
                sendReply();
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
