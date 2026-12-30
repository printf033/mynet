#pragma once

/**
 * @file stream.hpp
 * @brief HTTP/3 逻辑流抽象层（与 http2/stream.hpp 对称）
 *
 * 1. RequestContext<Owner>：与 Owner 解耦的请求上下文，配合
 *    http::MessageSinkAdapter / http::MessageReaderAdapter 使用；
 * 2. StreamHttp3Base：继承统一 ::mynet::Stream 接口，
 *    共享 QUIC 流 ID、连接级 fd、关闭状态与读就绪回调；
 * 3. StreamHttp3<Owner, Mode>：按 HTTP_MODE 特化的逻辑流
 *    （当前提供 CONNECT 隧道模式；REQUEST/RESPONSE 语义后续扩展）。
 */

#include "../stream.hpp"
#include "../http/message.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace mynet::http3
{

    /**
     * @brief 响应上下文（与 http2/stream.hpp::ResponseContext 对称）：
     * 携带生命周期字段（owner/active/postTask/isInLoopThread）与流标识、
     * started 标记；协议特有字段（peer/dcid/direct 等）由使用方派生补充。
     */
    template <typename Owner>
    struct ResponseContext
    {
        std::atomic<Owner *> owner{nullptr};
        std::atomic<bool> active{true};
        std::function<void(std::function<void()>)> postTask{};
        std::function<bool()> isInLoopThread{};
        uint64_t streamId{0};
        bool started{false};
    };

    /**
     * @brief 请求上下文（与 http2/stream.hpp::RequestContext 对称）。
     * 由逻辑流 Owner 持有，携带一次请求/响应所需的事件与缓冲状态，
     * 生命周期通过 active 标记与 Owner 指针原子化地交叉校验。
     */
    template <typename Owner>
    struct RequestContext
    {
        std::atomic<Owner *> owner{nullptr};
        std::atomic<bool> active{true};
        std::function<void(std::function<void()>)> postTask{};
        std::function<bool()> isInLoopThread{};
        uint64_t detachToken{0};
        int64_t streamId{-1};
    };

    /**
     * @brief HTTP/3 逻辑流公共基类，继承统一 ::mynet::Stream 接口，
     * 共享 QUIC 流 ID（ngtcp2 int64 流号）、连接 fd、关闭状态与读就绪回调。
     */
    class StreamHttp3Base : public ::mynet::Stream
    {
    protected:
        int64_t streamId_{-1};
        int fd_{-1};
        bool closed_{false};
        bool failed_{false};
        std::function<void()> readReadyCallback_{};

    public:
        ~StreamHttp3Base() noexcept override = default;

        [[nodiscard]] int fd() const noexcept override { return fd_; }
        [[nodiscard]] bool isPassthrough() const noexcept override { return false; }
        [[nodiscard]] int64_t streamId() const noexcept { return streamId_; }

        void setReadReadyCallback(std::function<void()> callback) override
        {
            readReadyCallback_ = std::move(callback);
        }

        void notifyReadReady()
        {
            if (readReadyCallback_)
            {
                readReadyCallback_();
            }
        }
    };

    /**
     * @brief HTTP/3 逻辑流模式（对应 http2/stream.hpp 的 HTTP_MODE 特化维度；
     * CONNECT 隧道是 HTTP/3 出站特有语义，故在 http3 命名空间内单独定义）。
     * - TUNNEL：CONNECT 隧道流（HandlerOutboundHttp3 使用）
     * - REQUEST：客户端请求流（HandlerOutboundHttp3::openRequest 的流化形态）
     * - RESPONSE：服务端响应流（入站侧，预留）
     */
    enum class StreamMode : uint8_t
    {
        TUNNEL = 0,
        REQUEST = 1,
        RESPONSE = 2
    };

    /**
     * @brief HTTP/3 逻辑流模板（按 StreamMode 特化，与 http2/stream.hpp 的
     * StreamHttp2<StreamHandler, Owner, Mode> 对称）。
     */
    template <typename Owner, StreamMode Mode = StreamMode::TUNNEL>
    class StreamHttp3;

    /**
     * @brief CONNECT 隧道模式的 HTTP/3 逻辑流：
     * readBytes 消费已接收的隧道字节，writeBytes 投递待发送的隧道字节，
     * 两端由 Owner（如 HandlerOutboundHttp3 的隧道通道）负责实际收发。
     */
    template <typename Owner>
    class StreamHttp3<Owner, StreamMode::TUNNEL> final : public StreamHttp3Base
    {
    private:
        Owner *owner_{nullptr};

    public:
        /**
         * @brief 与 http2::RequestContext<Owner> 语义一致的上下文（隧道模式下暂未使用）。
         */
        using Context = RequestContext<Owner>;

        [[nodiscard]] bool isOpen() const noexcept override
        {
            return !closed_ && !failed_;
        }

        [[nodiscard]] Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (owner_ == nullptr || closed_ || failed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            return owner_->readBytes(dst);
        }

        [[nodiscard]] Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
        {
            if (owner_ == nullptr || closed_ || failed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            return owner_->writeBytes(src);
        }

        void closeChannel() noexcept override
        {
            if (closed_)
            {
                return;
            }
            closed_ = true;
            if (owner_ != nullptr)
            {
                owner_->closeChannel();
            }
        }

        void initialize(Owner *owner, int fd, int64_t streamId) noexcept
        {
            owner_ = owner;
            fd_ = fd;
            streamId_ = streamId;
            closed_ = false;
            failed_ = false;
            readReadyCallback_ = {};
        }

        /**
         * @brief 使逻辑流失效：置为关闭并解除对 Owner 的引用
         * （与 http2 StreamHttp2 的 invalidate 语义对齐）。
         */
        void invalidate() noexcept
        {
            closed_ = true;
            owner_ = nullptr;
            readReadyCallback_ = {};
        }
    };

} // namespace mynet::http3
