#pragma once

/**
 * @file datagramChannel.hpp
 * @brief 数据报通道抽象接口 (IDatagramChannel) 与 POSIX Socket 实现 (SocketDatagramChannel)
 *
 * 将数据报平面的收发能力从内核 `int fd` 解耦，使得原生 UDP Socket、
 * QUIC Datagram、TUN/UDP 隧道等无 fd 或虚拟数据报通道都能通过统一接口
 * 挂载到 Datagram 与 ForwarderDatagramSession 中。
 */

#include "error.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <netinet/in.h>
#include <span>
#include <sys/socket.h>
#include <unistd.h>

namespace mynet
{

    class IDatagramChannel
    {
    public:
        virtual ~IDatagramChannel() noexcept = default;

        [[nodiscard]] virtual int fd() const noexcept { return -1; }
        [[nodiscard]] virtual bool isOpen() const noexcept = 0;
        [[nodiscard]] virtual Result<size_t> recvPacket(std::span<uint8_t> dst, sockaddr_in &peer) noexcept = 0;
        [[nodiscard]] virtual Result<size_t> sendPacket(std::span<const uint8_t> src, const sockaddr_in &peer) noexcept = 0;
        virtual void setReadReadyCallback(std::function<void()> callback) { (void)callback; }
        virtual void closeChannel() noexcept = 0;
    };

    class SocketDatagramChannel final : public IDatagramChannel
    {
    private:
        int fd_{-1};
        bool ownsFd_{false};
        bool closed_{false};

    public:
        explicit SocketDatagramChannel(int fd = -1, bool ownsFd = false) noexcept
            : fd_(fd),
              ownsFd_(ownsFd),
              closed_(fd < 0)
        {
        }

        ~SocketDatagramChannel() noexcept override
        {
            closeChannel();
        }

        [[nodiscard]] int fd() const noexcept override { return fd_; }
        [[nodiscard]] bool isOpen() const noexcept override { return !closed_ && fd_ >= 0; }

        [[nodiscard]] Result<size_t> recvPacket(std::span<uint8_t> dst, sockaddr_in &peer) noexcept override
        {
            if (fd_ < 0 || closed_ || dst.empty())
            {
                return size_t{0};
            }
            socklen_t peerLen = sizeof(peer);
            const ssize_t n = ::recvfrom(fd_, dst.data(), dst.size(), 0,
                                         reinterpret_cast<sockaddr *>(&peer), &peerLen);
            if (n >= 0)
            {
                return static_cast<size_t>(n);
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                return size_t{0};
            }
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        [[nodiscard]] Result<size_t> sendPacket(std::span<const uint8_t> src, const sockaddr_in &peer) noexcept override
        {
            if (fd_ < 0 || closed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            const ssize_t n = ::sendto(fd_, src.data(), src.size(), 0,
                                       reinterpret_cast<const sockaddr *>(&peer), sizeof(peer));
            if (n >= 0)
            {
                return static_cast<size_t>(n);
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                return size_t{0};
            }
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        void closeChannel() noexcept override
        {
            closed_ = true;
            if (ownsFd_ && fd_ >= 0)
            {
                ::close(fd_);
            }
            fd_ = -1;
        }
    };

} // namespace mynet
