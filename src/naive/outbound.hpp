#pragma once

#include "../dialerManager.hpp"
#include "naive.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class DialerNaive : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string username_{};
        std::string password_{};

    public:
        DialerNaive(std::string tag, std::string serverHost, uint16_t serverPort, std::string username = "",
                    std::string password = "", DialerOptions options = {})
            : Dialer(std::move(tag), "naive", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort),
              username_(std::move(username)),
              password_(std::move(password))
        {
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            return dialForwarderHelper<handler::HandlerOutboundNaive>(serverHost_, serverPort_, target, ctx,
                                                                      username_, password_);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }
    };

} // namespace mynet
