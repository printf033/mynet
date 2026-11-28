#pragma once

#include "../acceptorManager.hpp"
#include "shadowtls.hpp"
#include <memory>
#include <string>
#include <utility>

namespace mynet
{

    class AcceptorShadowTls : public Acceptor
    {
    private:
        std::string password_{};
        handler::ShadowTlsVersion version_{handler::ShadowTlsVersion::V3};

    public:
        AcceptorShadowTls(std::string tag = "shadowtls", std::string host = "0.0.0.0", uint16_t port = 443,
                          std::string password = "", handler::ShadowTlsVersion ver = handler::ShadowTlsVersion::V3,
                          bool enableSniffing = true)
            : Acceptor(std::move(tag), "shadowtls", std::move(host), port, enableSniffing),
              password_(std::move(password)),
              version_(ver)
        {
        }

        [[nodiscard]] std::unique_ptr<Handler> createHandler() override
        {
            return std::make_unique<handler::HandlerInboundShadowTls>(version_, password_, Address{}, Address{});
        }
    };

} // namespace mynet
