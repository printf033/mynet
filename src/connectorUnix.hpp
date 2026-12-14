#pragma once

#include "error.hpp"
#include <cstring>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace mynet
{

    class ConnectorUnix
    {
    public:
        [[nodiscard]] Result<int> connect(std::string_view socketPath) const noexcept
        {
            if (socketPath.empty() || socketPath.size() >= sizeof(sockaddr_un::sun_path))
            {
                return std::unexpected(ERR::ADDR_INVALID);
            }

            const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (fd < 0)
            {
                return std::unexpected(ERR::SOCKET_FAILED);
            }

            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            std::memcpy(addr.sun_path, socketPath.data(), socketPath.size());

            constexpr auto pathOffset = offsetof(sockaddr_un, sun_path);
            const auto addrLength = static_cast<socklen_t>(pathOffset + socketPath.size() + 1);
            if (::connect(fd, reinterpret_cast<const sockaddr *>(&addr), addrLength) < 0)
            {
                ::close(fd);
                return std::unexpected(ERR::CONNECT_FAILED);
            }

            return fd;
        }
    };

} // namespace mynet
