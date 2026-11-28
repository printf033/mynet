#pragma once

#include "../dialerManager.hpp"
#include "tuic.hpp"
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::handler
{

    class HandlerOutboundTuic : public HandlerOutbound
    {
    private:
        std::array<uint8_t, 16> uuid_{};
        std::string password_{};
        Address target_{};
        bool sentHeader_{false};

    public:
        HandlerOutboundTuic(const std::array<uint8_t, 16> &uuid, std::string password, const Address &target)
            : uuid_(uuid), password_(std::move(password)), target_(target)
        {
        }

        void reset() noexcept override
        {
            HandlerOutbound::reset();
            sentHeader_ = false;
        }

        void onConnect(int fd) noexcept override
        {
            HandlerOutbound::onConnect(fd);
            if (!sentHeader_)
            {
                sentHeader_ = true;
                std::string req;
                req.push_back(0x05); // TUIC v5
                req.push_back(static_cast<char>(tuic::kCmdConnect));
                req.append(reinterpret_cast<const char *>(uuid_.data()), uuid_.size());
                uint8_t token[32]{};
                if (auto h = digest::sha256(std::span<const uint8_t>(
                        reinterpret_cast<const uint8_t *>(password_.data()), password_.size()));
                    h.has_value())
                {
                    std::memcpy(token, h->data(), 32);
                }
                req.append(reinterpret_cast<const char *>(token), 32);
                std::vector<uint8_t> addr;
                target_.encodeSocks5(addr);
                req.append(reinterpret_cast<const char *>(addr.data()), addr.size());
                [[maybe_unused]] auto _ = pushResponse(req);
            }
        }

        void handle() override
        {
            if (outboundStage() == OutboundStage::STREAMING)
            {
                return;
            }
            if (requestBytes() < 2)
            {
                return;
            }
            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != 0x05 || data[1] != tuic::kRepSuccess)
            {
                setStage(OutboundStage::ERROR);
                return;
            }
            requestConsume(2);
            setStage(OutboundStage::STREAMING);
        }
    };

} // namespace mynet::handler

namespace mynet
{

    class DialerTuic : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::array<uint8_t, 16> uuid_{};
        std::string password_{};

    public:
        DialerTuic(std::string tag, std::string serverHost, uint16_t serverPort, std::string_view uuidStr,
                   std::string password = "", DialerOptions options = {})
            : Dialer(std::move(tag), "tuic", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              password_(std::move(password))
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                uuid_ = *u;
            }
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundTuic>(serverHost_, serverPort_, target, ctx, uuid_,
                                                                     password_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
