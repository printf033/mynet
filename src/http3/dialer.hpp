#pragma once

#include "../connection.hpp"
#include "../dialer.hpp"
#include "client.hpp"
#include "outbound.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace mynet
{
/**
     * @brief HTTP/3 (QUIC/UDP) 代理协议拨号器 (DialerHttp3)
     */
    class DialerHttp3 : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string password_{};

    public:
        DialerHttp3(std::string tag, std::string host, uint16_t port, std::string password = "",
                    DialerOptions options = {})
            : Dialer(std::move(tag), "http3", std::move(options)),
              serverHost_(std::move(host)),
              serverPort_(port),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }
        [[nodiscard]] std::string_view password() const noexcept { return password_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            (void)ctx;
            auto udpRes = dialUdp(serverHost_, serverPort_);
            if (!udpRes)
            {
                return std::unexpected(udpRes.error());
            }

            auto h = std::make_unique<handler::HandlerOutboundHttp3>(target);
            h->onConnect(*udpRes);
            auto channel =
                std::make_shared<http3::ClientChannel>(h.get(), *udpRes, serverHost_, transportConfig_.caFile);
            if (!channel->isOpen())
            {
                ::close(*udpRes);
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            h->setChannel(channel);

            OutboundDialResult res;
            res.fd = *udpRes;
            res.handler = std::move(h);
            res.channel = std::move(channel);
            res.outboundTag = tag_;
            res.targetEndpoint = target.toString();
            res.immediateConnected = true;
            return res;
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return dialUdp(serverHost_, serverPort_);
        }
    };

} // namespace mynet
