#pragma once

#include "../acceptorManager.hpp"
#include "tuic.hpp"
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    class AcceptorTuic : public Acceptor
    {
    private:
        std::string uuidStr_{};
        std::array<uint8_t, 16> uuid_{};
        std::string password_{};

    public:
        AcceptorTuic(std::string tag = "tuic", std::string host = "0.0.0.0", uint16_t port = 443,
                     std::string uuidStr = "", std::string password = "", bool enableSniffing = true)
            : Acceptor(std::move(tag), "tuic", std::move(host), port, enableSniffing),
              uuidStr_(std::move(uuidStr)),
              password_(std::move(password))
        {
            if (auto u = encoding::parseUuid(uuidStr_); u.has_value())
            {
                uuid_ = *u;
            }
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundTuic>(uuidStr_);
        }
    };

} // namespace mynet
