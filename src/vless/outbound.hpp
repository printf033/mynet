#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief VLESS (v0) 出站协议处理器 (VLESS Outbound)
     *
     * 建立四元组后发送 VLESS 首包：
     * [Version 0x00][UUID 16B][AddonLen 0x00][CMD 0x01][Port 2B BE][Address ATYP + Body]
     * 接收 2 字节回执 [0x00, 0x00] 后进入 STREAMING 阶段。
     */
    class HandlerOutboundVless : public Handler
    {
    private:
        std::array<uint8_t, 16> uuid_{};
        bool headerSent_{false};
        bool rxRespHeaderDone_{false};
        bool directTxEnabled_{false};
        bool directRxEnabled_{false};
        std::string flow_{};
        vless::vision::VisionContext visionContext_{};

    public:
        HandlerOutboundVless() noexcept = default;
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }
        HandlerOutboundVless(const std::array<uint8_t, 16> &uuid, const Address &target)
            : Handler(target),
              uuid_(uuid),
              visionContext_(uuid)
        {
        }
        HandlerOutboundVless(const std::array<uint8_t, 16> &uuid, std::string_view flow, const Address &target)
            : Handler(target),
              uuid_(uuid),
              flow_(flow),
              visionContext_(uuid)
        {
            if (flow_ == vless::vision::kFlowVision)
            {
                setCodecMode(true);
            }
        }

        void setUuid(const std::array<uint8_t, 16> &uuid) noexcept
        {
            uuid_ = uuid;
            visionContext_.setUuid(uuid);
        }

        bool setUuidString(std::string_view uuidStr) noexcept
        {
            auto parsed = encoding::parseUuid(uuidStr);
            if (!parsed.has_value())
            {
                return false;
            }
            uuid_ = *parsed;
            visionContext_.setUuid(uuid_);
            return true;
        }

        void setFlow(std::string_view flow)
        {
            flow_ = std::string(flow);
            visionContext_.setUuid(uuid_);
            setCodecMode(flow_ == vless::vision::kFlowVision);
        }

        [[nodiscard]] std::string_view flow() const noexcept { return flow_; }
        [[nodiscard]] vless::vision::VisionContext &visionContext() noexcept { return visionContext_; }

        [[nodiscard]] bool canSplice() const noexcept override
        {
            return flow_ != vless::vision::kFlowVision;
        }

        void reset() noexcept override
        {
            Handler::reset();
            headerSent_ = false;
            rxRespHeaderDone_ = false;
            directTxEnabled_ = false;
            directRxEnabled_ = false;
            visionContext_.reset();
            setCodecMode(flow_ == vless::vision::kFlowVision);
        }

        void handle() override
        {
            if (!headerSent_)
            {
                sendVlessHeader();
            }

            if (outboundStage() == OutboundStage::CONNECTING)
            {
                // 等待服务端 2 字节握手回执 [0x00, 0x00]
                if (requestBytes() >= 2)
                {
                    const auto *resp = reinterpret_cast<const uint8_t *>(requestBegin());
                    if (resp[0] != 0x00) // Version
                    {
                        onParseError("HandlerOutboundVless: Invalid version in server response");
                        return;
                    }
                    const uint8_t addonLen = resp[1];
                    if (requestBytes() >= static_cast<size_t>(2 + addonLen))
                    {
                        requestConsume(2 + addonLen);
                        rxRespHeaderDone_ = true;
                        setStage(OutboundStage::STREAMING);
                    }
                }
            }
        }

        [[nodiscard]] Result<> onEncodePayload(std::string_view plain, ResponseQueue &encodedOut) noexcept override
        {
            if (plain.empty())
            {
                return {};
            }
            if (!headerSent_)
            {
                sendVlessHeader();
            }
            if (flow_ != vless::vision::kFlowVision || visionContext_.isWritePaddingEnded())
            {
                return encodedOut.push(std::string(plain));
            }

            while (!plain.empty())
            {
                if (visionContext_.isWritePaddingEnded())
                {
                    if (auto r = encodedOut.push(std::string(plain)); !r)
                    {
                        return r;
                    }
                    break;
                }
                const size_t chunkLen = std::min(plain.size(), static_cast<size_t>(8192));
                std::span<const uint8_t> chunk(reinterpret_cast<const uint8_t *>(plain.data()), chunkLen);

                uint8_t cmd = vless::vision::kCommandPaddingContinue;
                if (visionContext_.isTls13() && chunk[0] == 0x17)
                {
                    cmd = vless::vision::kCommandPaddingDirect;
                }
                else if (!visionContext_.isTls() && chunk[0] != 0x16)
                {
                    cmd = vless::vision::kCommandPaddingEnd;
                }

                auto padded = visionContext_.pad(chunk, cmd);
                if (auto r = encodedOut.push(
                        std::string(reinterpret_cast<const char *>(padded.data()), padded.size()));
                    !r)
                {
                    return r;
                }
                plain.remove_prefix(chunkLen);
            }
            return {};
        }

        [[nodiscard]] Result<> sendPayload(std::string_view plain) noexcept override
        {
            const bool wasDirectTx = directTxEnabled_;
            auto r = Handler::sendPayload(plain);
            if (r && !wasDirectTx && flow_ == vless::vision::kFlowVision && visionContext_.isWriteDirect())
            {
                directTxEnabled_ = true;
                if (wireState_ != nullptr)
                {
                    wireState_->transport.setDirectTxPassthrough(true);
                }
            }
            return r;
        }

        [[nodiscard]] Result<> onWireDecode(RequestBuffer &wireIn, RequestBuffer &appOut) noexcept override
        {
            if (!rxRespHeaderDone_)
            {
                if (wireIn.readableBytes() < 2)
                {
                    return {};
                }
                const auto *resp = reinterpret_cast<const uint8_t *>(wireIn.readableBegin());
                if (resp[0] != 0x00)
                {
                    onParseError("HandlerOutboundVless: Invalid version in server response");
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                const uint8_t addonLen = resp[1];
                if (wireIn.readableBytes() < static_cast<size_t>(2 + addonLen))
                {
                    return {};
                }
                wireIn.retrieve(2 + addonLen);
                rxRespHeaderDone_ = true;
                setStage(OutboundStage::STREAMING);
            }

            if (wireIn.readableBytes() == 0)
            {
                return {};
            }

            if (flow_ != vless::vision::kFlowVision)
            {
                auto r = appOut.append(wireIn.readableBegin(), wireIn.readableBytes());
                wireIn.retrieve(wireIn.readableBytes());
                return r;
            }

            std::span<const uint8_t> inSpan(reinterpret_cast<const uint8_t *>(wireIn.readableBegin()),
                                            wireIn.readableBytes());
            std::vector<uint8_t> unpacked;
            const size_t consumed = visionContext_.unpad(inSpan, unpacked);
            if (!unpacked.empty())
            {
                if (auto r = appOut.append(reinterpret_cast<const char *>(unpacked.data()), unpacked.size()); !r)
                {
                    return r;
                }
            }
            if (consumed > 0)
            {
                wireIn.retrieve(consumed);
            }
            if (!directRxEnabled_ && visionContext_.isDirectSpliceEnabled())
            {
                directRxEnabled_ = true;
                if (wireState_ != nullptr)
                {
                    if (auto r = wireState_->transport.enableDirectRxPassthrough(wireIn, responseQueue_); !r)
                    {
                        return r;
                    }
                    if (wireIn.readableBytes() > 0)
                    {
                        if (auto r = appOut.append(wireIn.readableBegin(), wireIn.readableBytes()); !r)
                        {
                            return r;
                        }
                        wireIn.retrieve(wireIn.readableBytes());
                    }
                }
            }
            return {};
        }

    private:
        void sendVlessHeader()
        {
            std::vector<uint8_t> header;
            header.reserve(1 + 16 + 1 + 1 + 2 + 64);

            header.push_back(0x00);                                  // Version 0
            header.insert(header.end(), uuid_.begin(), uuid_.end()); // 16 字节 UUID

            if (flow_ == vless::vision::kFlowVision)
            {
                // Protobuf 包装 flow: [0x0a, len, "xtls-rprx-vision"]
                const uint8_t flowLen = static_cast<uint8_t>(flow_.size());
                header.push_back(flowLen + 2); // addon length
                header.push_back(0x0a);        // protobuf tag 1
                header.push_back(flowLen);
                header.insert(header.end(), flow_.begin(), flow_.end());
            }
            else
            {
                header.push_back(0x00); // Addon length 0
            }

            const auto &tgt = target();
            header.push_back(0x01); // CMD: 0x01 (TCP)
            tgt.encodeVless(header);

            [[maybe_unused]] auto _ =
                pushResponse(std::string_view(reinterpret_cast<const char *>(header.data()), header.size()));
            headerSent_ = true;
            setStage(OutboundStage::CONNECTING);
        }
    };
} // namespace mynet::handler
