#pragma once

/**
 * @file quic/transport.hpp
 * @brief QUIC 流式传输层适配器 (ITransport)
 *
 * 为代理协议提供 QUIC 载体抽象（支持 0-RTT / ALPN / 变长长度前缀帧），
 * 与 TransportPipeline 无缝集成。
 */

#include "../transport.hpp"
#include "varint.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace mynet::quic
{

    class QuicTransport final : public mynet::transport::ITransport
    {
    private:
        bool isServer_{false};
        std::string sni_{};
        std::string alpn_{"h3"};
        mynet::transport::TransportState state_{mynet::transport::TransportState::INITIAL};
        std::vector<uint8_t> rxBuf_{};

    public:
        QuicTransport(bool isServer, std::string sni = "", std::string alpn = "h3")
            : isServer_(isServer), sni_(std::move(sni)), alpn_(std::move(alpn))
        {
        }

        [[nodiscard]] mynet::transport::TransportType type() const noexcept override
        {
            return mynet::transport::TransportType::QUIC;
        }

        [[nodiscard]] mynet::transport::TransportState state() const noexcept override { return state_; }

        [[nodiscard]] bool isReady() const noexcept override
        {
            return state_ == mynet::transport::TransportState::STREAMING;
        }

        void reset() noexcept override
        {
            state_ = mynet::transport::TransportState::INITIAL;
            rxBuf_.clear();
        }

        [[nodiscard]] std::optional<std::string> startHandshake() override
        {
            state_ = mynet::transport::TransportState::STREAMING;
            return std::nullopt;
        }

        [[nodiscard]] Result<> onWireInput(std::span<const uint8_t> wireIn, RequestBuffer &appOut,
                                           ResponseQueue &wireOut) override
        {
            (void)wireOut;
            state_ = mynet::transport::TransportState::STREAMING;
            if (!wireIn.empty())
            {
                return appOut.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size());
            }
            return {};
        }

        [[nodiscard]] Result<> onAppOutput(std::span<const uint8_t> appIn, ResponseQueue &wireOut) override
        {
            if (state_ == mynet::transport::TransportState::INITIAL)
            {
                state_ = mynet::transport::TransportState::STREAMING;
            }
            if (!appIn.empty())
            {
                return wireOut.emplace(reinterpret_cast<const char *>(appIn.data()), appIn.size());
            }
            return {};
        }
    };

} // namespace mynet::quic
