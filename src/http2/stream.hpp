#pragma once

#include "../stream.hpp"
#include "http/common.hpp"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace mynet::http2
{

    template <typename Owner>
    struct ResponseContext
    {
        std::atomic<Owner *> owner{nullptr};
        std::atomic<bool> active{true};
        std::function<void(std::function<void()>)> postTask{};
        std::function<bool()> isInLoopThread{};
        uint32_t streamId{0};
        bool started{false};
    };

    template <typename Owner>
    struct RequestContext
    {
        std::atomic<Owner *> owner{nullptr};
        std::atomic<bool> active{true};
        uint64_t detachToken{0};
        std::function<void(std::function<void()>)> postTask{};
        std::function<bool()> isInLoopThread{};
        uint32_t streamId{0};
    };

    /**
     * @brief HTTP/2 逻辑流公共基类，继承统一 ::mynet::Stream 接口，
     * 共享流 ID、关闭状态、流控窗口与半关闭标记。
     */
    class StreamHttp2Base : public ::mynet::Stream
    {
    protected:
        uint32_t id_{0};
        bool closed_{false};
        std::function<void()> readReadyCallback_{};

    public:
        int64_t sendWindow{0};
        uint32_t recvWindow{0};
        bool remoteEnded{false};
        bool localEnded{false};

        [[nodiscard]] int fd() const noexcept override { return -1; }
        [[nodiscard]] bool isPassthrough() const noexcept override { return false; }
        [[nodiscard]] uint32_t id() const noexcept { return id_; }
        void setReadReadyCallback(std::function<void()> callback) override { readReadyCallback_ = std::move(callback); }
    };

    /**
     * @brief HTTP/2 逻辑流模板（按 HTTP_MODE 特化，与 HttpParser / Http2Serializer 对称）。
     * - HTTP_MODE::REQUEST：服务端入站流（HandlerInboundHttp2 使用）
     * - HTTP_MODE::RESPONSE：客户端出站流（HandlerOutboundHttp2 使用）
     */
    template <typename StreamHandler, typename Owner, http::HTTP_MODE Mode = http::HTTP_MODE::REQUEST>
    class StreamHttp2;

    /**
     * @brief 入站（服务端）HTTP/2 逻辑流
     */
    template <typename StreamHandler, typename Owner>
    class StreamHttp2<StreamHandler, Owner, http::HTTP_MODE::REQUEST> final : public StreamHttp2Base
    {
    private:
        Owner *owner_{nullptr};

    public:
        StreamHandler *handler{nullptr};
        std::shared_ptr<http::StreamHandler> appHandler{};
        http::Request request{};
        std::shared_ptr<ResponseContext<Owner>> responseContext{};
        http::MessageEvents<http::RequestHead> requestEvents{};
        uint32_t pendingOffset{0};
        bool headersReceived{false};
        bool finalSent{false};
        bool readPaused{false};
        bool requestEventsRegistered{false};
        bool requestPaused{false};
        bool requestPendingEndStream{false};
        bool requestCompleted{false};
        std::vector<http::Header> requestPendingTrailers{};
        std::string requestRxBuffer{};
        std::string pending{};

        [[nodiscard]] bool isOpen() const noexcept override
        {
            return !closed_ && handler != nullptr && !(remoteEnded && localEnded);
        }

        [[nodiscard]] Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (handler == nullptr || closed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (dst.empty())
            {
                return size_t{0};
            }

            const size_t available = handler->requestBytes();
            if (available == 0)
            {
                return remoteEnded ? Result<size_t>(std::unexpected(ERR::CONNECT_FAILED)) : Result<size_t>(size_t{0});
            }
            const size_t count = std::min(available, dst.size());
            std::memcpy(dst.data(), handler->requestBegin(), count);
            handler->requestConsume(count);
            return count;
        }

        [[nodiscard]] Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
        {
            if (!isOpen() || localEnded || owner_ == nullptr)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (src.empty())
            {
                return size_t{0};
            }
            if (handler->responseCount() >= handler->responseCapacity())
            {
                return size_t{0};
            }
            const std::string_view bytes(reinterpret_cast<const char *>(src.data()), src.size());
            return owner_->sendData(id_, bytes) ? Result<size_t>(src.size())
                                                : Result<size_t>(std::unexpected(ERR::CONNECT_FAILED));
        }

        void notifyReadReady()
        {
            if (readReadyCallback_ && owner_ != nullptr)
            {
                owner_->dispatchStreamReadReady(readReadyCallback_);
            }
        }

        void closeChannel() noexcept override
        {
            if (owner_ != nullptr && !closed_)
            {
                closed_ = true;
                owner_->closeStreamChannel(id_);
                return;
            }
            closed_ = true;
        }

        void initialize(Owner *owner, uint32_t streamId, StreamHandler *streamHandler, int64_t initialSendWindow,
                        uint32_t initialRecvWindow)
        {
            owner_ = owner;
            id_ = streamId;
            closed_ = false;
            readReadyCallback_ = {};
            handler = streamHandler;
            appHandler.reset();
            request = {};
            responseContext.reset();
            requestEvents = {};
            sendWindow = initialSendWindow;
            recvWindow = initialRecvWindow;
            pendingOffset = 0;
            headersReceived = false;
            remoteEnded = false;
            localEnded = false;
            finalSent = false;
            readPaused = false;
            requestEventsRegistered = false;
            requestPaused = false;
            requestPendingEndStream = false;
            requestCompleted = false;
            requestPendingTrailers.clear();
            requestRxBuffer.clear();
            pending.clear();
        }

        void invalidateResponse() noexcept
        {
            closed_ = true;
            owner_ = nullptr;
            readReadyCallback_ = {};
            requestEvents = {};
            appHandler.reset();
            requestEventsRegistered = false;
            requestPaused = false;
            requestPendingEndStream = false;
            requestPendingTrailers.clear();
            requestRxBuffer.clear();
            if (responseContext)
            {
                responseContext->active.store(false, std::memory_order_release);
                responseContext->owner.store(nullptr, std::memory_order_release);
                responseContext.reset();
            }
        }
    };

    /**
     * @brief 出站（客户端）HTTP/2 逻辑流
     */
    template <typename Callbacks, typename Owner>
    class StreamHttp2<Callbacks, Owner, http::HTTP_MODE::RESPONSE> final : public StreamHttp2Base
    {
    private:
        Owner *owner_{nullptr};

    public:
        http::Request request{};
        http::Response response{};
        Callbacks callbacks{};
        std::shared_ptr<RequestContext<Owner>> requestContext{};
        size_t requestBodyOffset{0};
        bool headersSent{false};
        bool responseHeadersReceived{false};
        bool requestBodyClosed{true};
        bool responseEventsRegistered{false};
        bool responsePendingHeaders{false};
        bool responsePaused{false};
        bool pendingEndStream{false};
        std::vector<http::Header> pendingTrailers{};
        std::string rxBuffer{};
        size_t rxOffset{0};

        [[nodiscard]] bool isOpen() const noexcept override
        {
            return !closed_ && !(remoteEnded && localEnded);
        }

        [[nodiscard]] Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (closed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (dst.empty())
            {
                return size_t{0};
            }
            const size_t available = rxBuffer.size() - rxOffset;
            if (available == 0)
            {
                return remoteEnded ? Result<size_t>(std::unexpected(ERR::CONNECT_FAILED)) : Result<size_t>(size_t{0});
            }
            const size_t count = std::min(available, dst.size());
            std::memcpy(dst.data(), rxBuffer.data() + rxOffset, count);
            rxOffset += count;
            if (rxOffset == rxBuffer.size())
            {
                rxBuffer.clear();
                rxOffset = 0;
            }
            return count;
        }

        [[nodiscard]] Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
        {
            if (closed_ || localEnded || owner_ == nullptr)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (src.empty())
            {
                return size_t{0};
            }
            const std::string_view bytes(reinterpret_cast<const char *>(src.data()), src.size());
            return owner_->writeRequestBody(id_, bytes, false) == http::WriteStatus::OK
                       ? Result<size_t>(src.size())
                       : Result<size_t>(std::unexpected(ERR::CONNECT_FAILED));
        }

        void appendIncoming(std::string_view data)
        {
            if (data.empty())
            {
                return;
            }
            rxBuffer.append(data);
            if (readReadyCallback_)
            {
                readReadyCallback_();
            }
        }

        void closeChannel() noexcept override
        {
            if (owner_ != nullptr && !closed_)
            {
                closed_ = true;
                (void)owner_->writeRequestBody(id_, {}, true);
                return;
            }
            closed_ = true;
        }

        void initialize(Owner *owner, uint32_t streamId, http::Request req, Callbacks cb,
                        int64_t initialSendWindow, uint32_t initialRecvWindow, bool bodyClosed)
        {
            owner_ = owner;
            id_ = streamId;
            closed_ = false;
            readReadyCallback_ = {};
            request = std::move(req);
            response = {};
            callbacks = std::move(cb);
            requestContext.reset();
            requestBodyOffset = 0;
            sendWindow = initialSendWindow;
            recvWindow = initialRecvWindow;
            headersSent = false;
            responseHeadersReceived = false;
            remoteEnded = false;
            localEnded = false;
            requestBodyClosed = bodyClosed;
            responseEventsRegistered = false;
            responsePendingHeaders = false;
            responsePaused = false;
            pendingEndStream = false;
            pendingTrailers.clear();
            rxBuffer.clear();
            rxOffset = 0;
        }

        void invalidate() noexcept
        {
            closed_ = true;
            owner_ = nullptr;
            readReadyCallback_ = {};
            responseEventsRegistered = false;
            responsePendingHeaders = false;
            responsePaused = false;
            pendingEndStream = false;
            pendingTrailers.clear();
            rxBuffer.clear();
            rxOffset = 0;
            if (requestContext)
            {
                requestContext->active.store(false, std::memory_order_release);
                requestContext->owner.store(nullptr, std::memory_order_release);
                requestContext.reset();
            }
        }
    };

} // namespace mynet::http2
