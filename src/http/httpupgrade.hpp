#pragma once

/**
 * @file http/httpupgrade.hpp
 * @brief V2Ray / sing-box HTTPUpgrade 传输层实现 (ITransport)
 *
 * 与 WebSocket 不同，HTTPUpgrade 仅复用 HTTP/1.1 `101 Switching Protocols` 握手，
 * 握手完成后直接透传原始字节流，无 WebSocket 帧头与掩码开销。
 */

#include "../transport.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace mynet::http
{

    class HttpUpgradeTransport final : public mynet::transport::ITransport
    {
    private:
        bool isServer_{false};
        std::string path_{"/"};
        std::string host_{};
        mynet::transport::TransportState state_{mynet::transport::TransportState::INITIAL};
        std::string handshakeBuf_{};

    public:
        HttpUpgradeTransport(bool isServer, std::string path = "/", std::string host = "")
            : isServer_(isServer),
              path_(path.empty() ? std::string("/") : std::move(path)),
              host_(std::move(host))
        {
        }

        [[nodiscard]] mynet::transport::TransportType type() const noexcept override
        {
            return mynet::transport::TransportType::HTTPUPGRADE;
        }

        [[nodiscard]] mynet::transport::TransportState state() const noexcept override { return state_; }

        [[nodiscard]] bool isReady() const noexcept override
        {
            return state_ == mynet::transport::TransportState::STREAMING;
        }

        void reset() noexcept override
        {
            state_ = mynet::transport::TransportState::INITIAL;
            handshakeBuf_.clear();
        }

        [[nodiscard]] std::optional<std::string> startHandshake() override
        {
            if (isServer_ || state_ != mynet::transport::TransportState::INITIAL)
            {
                return std::nullopt;
            }
            state_ = mynet::transport::TransportState::HANDSHAKING;
            std::string req = "GET " + path_ + " HTTP/1.1\r\n";
            if (!host_.empty())
            {
                req += "Host: " + host_ + "\r\n";
            }
            req += "Connection: Upgrade\r\n"
                   "Upgrade: websocket\r\n"
                   "User-Agent: Go-http-client/1.1\r\n\r\n";
            return req;
        }

        [[nodiscard]] Result<> onWireInput(std::span<const uint8_t> wireIn, RequestBuffer &appOut,
                                           ResponseQueue &wireOut) override
        {
            if (state_ == mynet::transport::TransportState::STREAMING)
            {
                if (!wireIn.empty())
                {
                    return appOut.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size());
                }
                return {};
            }
            if (state_ == mynet::transport::TransportState::FAILED ||
                state_ == mynet::transport::TransportState::CLOSED)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }

            state_ = mynet::transport::TransportState::HANDSHAKING;
            handshakeBuf_.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size());
            if (handshakeBuf_.size() > 16384)
            {
                state_ = mynet::transport::TransportState::FAILED;
                return std::unexpected(ERR::CONNECT_FAILED);
            }

            const size_t hdrEnd = handshakeBuf_.find("\r\n\r\n");
            if (hdrEnd == std::string::npos)
            {
                return {};
            }

            std::string_view hdr(handshakeBuf_.data(), hdrEnd);
            if (isServer_)
            {
                if (hdr.find("Upgrade:") == std::string_view::npos &&
                    hdr.find("upgrade:") == std::string_view::npos)
                {
                    state_ = mynet::transport::TransportState::FAILED;
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                static constexpr std::string_view kResp =
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n\r\n";
                if (auto res = wireOut.emplace(kResp.data(), kResp.size()); !res)
                {
                    return res;
                }
            }
            else
            {
                if (hdr.find("101") == std::string_view::npos)
                {
                    state_ = mynet::transport::TransportState::FAILED;
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
            }

            state_ = mynet::transport::TransportState::STREAMING;
            const size_t bodyOffset = hdrEnd + 4;
            if (bodyOffset < handshakeBuf_.size())
            {
                auto res = appOut.append(handshakeBuf_.data() + bodyOffset,
                                         handshakeBuf_.size() - bodyOffset);
                handshakeBuf_.clear();
                return res;
            }
            handshakeBuf_.clear();
            return {};
        }

        [[nodiscard]] Result<> onAppOutput(std::span<const uint8_t> appIn, ResponseQueue &wireOut) override
        {
            if (state_ != mynet::transport::TransportState::STREAMING)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            if (!appIn.empty())
            {
                return wireOut.emplace(reinterpret_cast<const char *>(appIn.data()), appIn.size());
            }
            return {};
        }
    };

} // namespace mynet::http
