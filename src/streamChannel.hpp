#pragma once

/**
 * @file streamChannel.hpp
 * @brief 流式通道抽象接口 (IStreamChannel) 与 POSIX Socket 实现 (SocketStreamChannel)
 *
 * 将数据平面的读取/写入能力从内核 `int fd` 解耦，使得 Socket、TLS 内存流、WebSocket 流、
 * HTTP/2 逻辑流与 HTTP/3 QUIC 流都能通过同一套接口交由 Connection 与 Forwarder 桥接与中继。
 */

#include "error.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <sys/socket.h>
#include <unistd.h>

namespace mynet
{

    class IStreamChannel
    {
    public:
        virtual ~IStreamChannel() noexcept = default;

        [[nodiscard]] virtual int fd() const noexcept { return -1; }
        [[nodiscard]] virtual bool isOpen() const noexcept = 0;
        [[nodiscard]] virtual bool isPassthrough() const noexcept { return false; }
        [[nodiscard]] virtual Result<size_t> readBytes(std::span<uint8_t> dst) noexcept = 0;
        [[nodiscard]] virtual Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept = 0;
        virtual void setReadReadyCallback(std::function<void()> callback) { (void)callback; }
        virtual void onTimer() noexcept {}
        virtual void closeChannel() noexcept = 0;
    };

    /**
     * @brief 基于 POSIX 非阻塞描述符的 IStreamChannel 实现
     */
    class SocketStreamChannel final : public IStreamChannel
    {
    private:
        int fd_{-1};
        bool ownsFd_{false};
        bool closed_{false};

    public:
        explicit SocketStreamChannel(int fd = -1, bool ownsFd = false) noexcept
            : fd_(fd),
              ownsFd_(ownsFd),
              closed_(fd < 0)
        {
        }

        ~SocketStreamChannel() noexcept override
        {
            if (ownsFd_ && fd_ >= 0)
            {
                ::close(fd_);
            }
            fd_ = -1;
        }

        [[nodiscard]] int fd() const noexcept override { return fd_; }
        [[nodiscard]] bool isOpen() const noexcept override { return !closed_ && fd_ >= 0; }
        [[nodiscard]] bool isPassthrough() const noexcept override { return isOpen(); }

        [[nodiscard]] Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (fd_ < 0 || closed_ || dst.empty())
            {
                return size_t{0};
            }
            const ssize_t n = ::read(fd_, dst.data(), dst.size());
            if (n > 0)
            {
                return static_cast<size_t>(n);
            }
            if (n == 0)
            {
                closed_ = true;
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ENOTCONN)
            {
                return size_t{0};
            }
            closed_ = true;
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        [[nodiscard]] Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
        {
            if (fd_ < 0 || closed_ || src.empty())
            {
                return size_t{0};
            }
            const ssize_t n = ::send(fd_, src.data(), src.size(), MSG_NOSIGNAL);
            if (n >= 0)
            {
                return static_cast<size_t>(n);
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ENOTCONN)
            {
                return size_t{0};
            }
            closed_ = true;
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        void closeChannel() noexcept override
        {
            closed_ = true;
            if (ownsFd_ && fd_ >= 0)
            {
                ::close(fd_);
                fd_ = -1;
            }
        }
    };

} // namespace mynet
