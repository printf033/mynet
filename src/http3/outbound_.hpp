#pragma once

/**
 * @file http3/outbound_.hpp
 * @brief 自研轻量 QUIC/HTTP/3 客户端，与 inbound_.hpp 的简化帧通道配套。
 *
 * 此实现不使用 ngtcp2、nghttp3 或 TLS；它只与同一自研帧实现互通，
 * 不是可连接标准互联网 HTTP/3 服务端的实现。
 */

#include "../handler.hpp"
#include "../http/message.hpp"
#include "../listener.hpp"
#include "../stream.hpp"
#include "../quic/quic.hpp"
#include "frame.hpp"
#include "qpack.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace mynet::http3
{
    template <typename StreamHandler = Handler>
        requires MandatoryMethodConnection<StreamHandler>
    class HandlerOutboundHttp3 final : public StreamHandler, public mynet::Stream
    {
    public:
        static constexpr TransportType transport = TransportType::UDP;
        using Stream = StreamHandler;
        using ResponseHandler = std::function<void(const http::Response &)>;
        using BodyChunkHandler = std::function<void(std::string_view)>;
        using ErrorHandler = std::function<void(const char *)>;
        using CompleteHandler = std::function<void()>;

        struct RequestContext
        {
            std::atomic<HandlerOutboundHttp3 *> owner{nullptr};
            std::atomic<bool> active{true};
            std::function<void(std::function<void()>)> postTask{};
            std::function<bool()> isInLoopThread{};
            http::MessageEvents<http::ResponseHead> responseEvents{};
            http::ResponseHead responseHead{};
            std::string pendingResponseBody{};
            bool responseHeadersReceived{false};
            bool responsePaused{false};
            bool responseCompleted{false};
            bool responseHeadersDelivered{false};
            bool responseCompleteDelivered{false};
        };

    private:
        static constexpr size_t kConnectionIdLength = 8;
        static constexpr size_t kMaxStreamBytes = 16 * 1024 * 1024;
        static constexpr size_t kPacketPayloadBytes = 1000;

        bool ownsFd_{false};
        bool closed_{false};
        bool failed_{false};
        bool requestSubmitted_{false};
        uint32_t nextPacketNumber_{1};
        uint64_t receivedOffset_{0};
        uint64_t finalOffset_{0};
        bool finalOffsetKnown_{false};
        quic::ConnectionId connectionId_{};
        RequestBuffer responseBuffer_{};
        FrameDecoder frameDecoder_{};
        std::map<uint64_t, std::string> outOfOrderData_{};
        size_t outOfOrderBytes_{0};
        std::string requestBody_{};
        http::RequestHead requestHead_{};
        std::shared_ptr<RequestContext> requestContext_{};
        http::Response response_{};
        size_t responseBodyReadOffset_{0};
        bool responseHeadersDelivered_{false};
        bool responseCompleteDelivered_{false};
        ResponseHandler onResponseHeaders_{};
        BodyChunkHandler onBodyChunk_{};
        CompleteHandler onComplete_{};
        ErrorHandler onError_{};

        struct RequestSinkTraits
        {
            static void begin(HandlerOutboundHttp3 &, RequestContext &, http::RequestHead) {}

            static http::WriteStatus write(HandlerOutboundHttp3 &owner, RequestContext &, std::string chunk)
            {
                return owner.appendRequestBody(std::move(chunk));
            }

            static bool finish(HandlerOutboundHttp3 &owner, RequestContext &)
            {
                return owner.submitRequest();
            }

            static void fail(HandlerOutboundHttp3 &owner, RequestContext &, std::string)
            {
                owner.closeChannel();
            }

            static void cancel(HandlerOutboundHttp3 &owner, RequestContext &)
            {
                owner.closeChannel();
            }
        };

        struct ResponseReaderTraits
        {
            static void setEvents(HandlerOutboundHttp3 &owner, RequestContext &context,
                                  http::MessageEvents<http::ResponseHead> events)
            {
                context.responseEvents = std::move(events);
                owner.flushResponseEvents(context);
            }

            static void pause(HandlerOutboundHttp3 &, RequestContext &context) { context.responsePaused = true; }

            static void resume(HandlerOutboundHttp3 &owner, RequestContext &context)
            {
                context.responsePaused = false;
                owner.flushResponseEvents(context);
            }

            static void cancel(HandlerOutboundHttp3 &owner, RequestContext &)
            {
                owner.closeChannel();
            }
        };

        [[nodiscard]] bool initializeConnectionId() noexcept
        {
            connectionId_.length = static_cast<uint8_t>(kConnectionIdLength);
            size_t offset = 0;
            while (offset < kConnectionIdLength)
            {
                const ssize_t n = ::getrandom(connectionId_.data + offset, kConnectionIdLength - offset, 0);
                if (n > 0)
                {
                    offset += static_cast<size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                return false;
            }
            return true;
        }

        [[nodiscard]] http::WriteStatus appendRequestBody(std::string chunk)
        {
            if (closed_ || failed_ || requestSubmitted_ ||
                chunk.size() > kMaxStreamBytes - std::min(kMaxStreamBytes, requestBody_.size()))
            {
                return http::WriteStatus::CLOSED;
            }
            requestBody_.append(chunk);
            return http::WriteStatus::OK;
        }

        [[nodiscard]] bool sendStreamPacket(uint64_t offset, std::string_view bytes, bool fin)
        {
            std::string payload;
            quic::appendStreamFrame(payload, 0, offset, bytes, fin);
            std::string packet;
            quic::appendShortHeaderPacket(packet, connectionId_, nextPacketNumber_++, payload);
            for (;;)
            {
                const ssize_t sent = ::send(StreamHandler::fd_, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
                if (sent >= 0)
                {
                    return sent == static_cast<ssize_t>(packet.size());
                }
                if (errno != EINTR)
                {
                    return false;
                }
            }
        }

        [[nodiscard]] bool submitRequest()
        {
            if (closed_ || failed_ || requestSubmitted_ || StreamHandler::fd_ < 0 || requestContext_ == nullptr)
            {
                return false;
            }
            std::vector<Header> headers = http::requestToHeaderBlock(http::requestFromHead(requestHead_));
            std::string headerBlock;
            encodeHeaders(headerBlock, headers);
            std::string requestFrames;
            appendFrame(requestFrames, std::to_underlying(FRAME_TYPE::HEADERS), headerBlock);
            if (!requestBody_.empty())
            {
                appendFrame(requestFrames, std::to_underlying(FRAME_TYPE::DATA), requestBody_);
            }
            if (requestFrames.size() > kMaxStreamBytes)
            {
                notifyError("custom HTTP/3 request exceeds the stream limit");
                return false;
            }

            size_t offset = 0;
            while (offset < requestFrames.size())
            {
                const size_t count = std::min(kPacketPayloadBytes, requestFrames.size() - offset);
                const bool fin = offset + count == requestFrames.size();
                if (!sendStreamPacket(offset, std::string_view(requestFrames).substr(offset, count), fin))
                {
                    notifyError("custom HTTP/3 UDP send failed");
                    return false;
                }
                offset += count;
            }
            if (requestFrames.empty() && !sendStreamPacket(0, {}, true))
            {
                notifyError("custom HTTP/3 UDP send failed");
                return false;
            }
            requestSubmitted_ = true;
            return true;
        }

        void flushResponseEvents(RequestContext &context)
        {
            if (context.responsePaused)
            {
                return;
            }
            if (context.responseHeadersReceived && !context.responseHeadersDelivered &&
                context.responseEvents.onHeaders)
            {
                auto callback = std::move(context.responseEvents.onHeaders);
                context.responseEvents.onHeaders = {};
                context.responseHeadersDelivered = true;
                callback(context.responseHead);
                if (context.responsePaused || !context.active.load(std::memory_order_acquire))
                {
                    return;
                }
            }
            if (context.responseHeadersReceived && !responseHeadersDelivered_ && onResponseHeaders_)
            {
                responseHeadersDelivered_ = true;
                onResponseHeaders_(response_);
            }
            if (!context.pendingResponseBody.empty() &&
                (context.responseEvents.onBodyChunk || onBodyChunk_))
            {
                std::string body = std::move(context.pendingResponseBody);
                context.pendingResponseBody.clear();
                if (context.responseEvents.onBodyChunk)
                {
                    context.responseEvents.onBodyChunk(body);
                }
                if (onBodyChunk_)
                {
                    onBodyChunk_(body);
                }
            }
            if (context.responseCompleted && !context.responseCompleteDelivered &&
                context.responseEvents.onComplete)
            {
                auto callback = std::move(context.responseEvents.onComplete);
                context.responseEvents.onComplete = {};
                context.responseCompleteDelivered = true;
                callback();
            }
            if (context.responseCompleted && !responseCompleteDelivered_ && onComplete_)
            {
                responseCompleteDelivered_ = true;
                onComplete_();
            }
        }

        void notifyError(const char *message)
        {
            if (failed_)
            {
                return;
            }
            failed_ = true;
            if (requestContext_ != nullptr && requestContext_->responseEvents.onError)
            {
                requestContext_->responseEvents.onError(message);
            }
            if (onError_)
            {
                onError_(message);
            }
        }

        [[nodiscard]] bool processHttp3Frames()
        {
            for (;;)
            {
                auto frameResult = frameDecoder_.nextView(responseBuffer_);
                if (!frameResult)
                {
                    notifyError("custom HTTP/3 response frame is invalid");
                    return false;
                }
                if (!frameResult->has_value())
                {
                    return true;
                }

                const FrameView &frame = **frameResult;
                if (frame.type == std::to_underlying(FRAME_TYPE::HEADERS))
                {
                    auto decoded = decodeHeaders(frame.payload);
                    if (!decoded)
                    {
                        notifyError("custom HTTP/3 response headers are invalid");
                        return false;
                    }
                    auto response = http::responseFromHeaderBlock(*decoded);
                    if (!response)
                    {
                        notifyError("custom HTTP/3 response is missing a valid status");
                        return false;
                    }
                    response_ = std::move(*response);
                    auto &context = *requestContext_;
                    context.responseHead = http::responseHeadFromResponse(response_);
                    context.responseHeadersReceived = true;
                    flushResponseEvents(context);
                }
                else if (frame.type == std::to_underlying(FRAME_TYPE::DATA))
                {
                    if (frame.payload.size() > kMaxStreamBytes - std::min(kMaxStreamBytes, response_.body.size()))
                    {
                        notifyError("custom HTTP/3 response exceeds the stream limit");
                        return false;
                    }
                    response_.body.append(frame.payload);
                    auto &context = *requestContext_;
                    context.pendingResponseBody.append(frame.payload);
                    flushResponseEvents(context);
                }
            }
        }

        [[nodiscard]] bool consumeContiguousData(uint64_t offset, std::string_view data)
        {
            if (data.empty())
            {
                return true;
            }
            if (offset < receivedOffset_)
            {
                if (offset + data.size() <= receivedOffset_)
                {
                    return true;
                }
                notifyError("custom HTTP/3 response stream overlaps received data");
                return false;
            }
            if (offset > receivedOffset_)
            {
                if (data.size() > kMaxStreamBytes - std::min(kMaxStreamBytes, outOfOrderBytes_))
                {
                    notifyError("custom HTTP/3 response exceeds the stream limit");
                    return false;
                }
                const uint64_t end = offset + data.size();
                const auto next = outOfOrderData_.lower_bound(offset);
                if ((next != outOfOrderData_.end() && next->first < end && next->first != offset) ||
                    (next != outOfOrderData_.begin() &&
                     std::prev(next)->first + std::prev(next)->second.size() > offset))
                {
                    notifyError("custom HTTP/3 response contains overlapping data");
                    return false;
                }
                auto [it, inserted] = outOfOrderData_.emplace(offset, std::string(data));
                if (!inserted && it->second != data)
                {
                    notifyError("custom HTTP/3 response contains conflicting data");
                    return false;
                }
                if (inserted)
                {
                    outOfOrderBytes_ += data.size();
                }
                return true;
            }

            if (data.size() > kMaxStreamBytes - std::min(kMaxStreamBytes, static_cast<size_t>(receivedOffset_)))
            {
                notifyError("custom HTTP/3 response exceeds the stream limit");
                return false;
            }
            if (!responseBuffer_.append(data.data(), data.size()))
            {
                notifyError("custom HTTP/3 response buffer is full");
                return false;
            }
            receivedOffset_ += data.size();
            for (auto it = outOfOrderData_.find(receivedOffset_); it != outOfOrderData_.end();
                 it = outOfOrderData_.find(receivedOffset_))
            {
                const std::string chunk = std::move(it->second);
                outOfOrderBytes_ -= chunk.size();
                outOfOrderData_.erase(it);
                if (!responseBuffer_.append(chunk.data(), chunk.size()))
                {
                    notifyError("custom HTTP/3 response buffer is full");
                    return false;
                }
                receivedOffset_ += chunk.size();
            }
            return processHttp3Frames();
        }

        [[nodiscard]] bool processPacket(std::string_view packet)
        {
            auto parsed = quic::parseShortHeaderPacket(packet, connectionId_.length);
            if (!parsed || parsed->dcid != connectionId_)
            {
                return true;
            }
            const auto *ptr = reinterpret_cast<const uint8_t *>(parsed->payload.data());
            size_t remaining = parsed->payload.size();
            while (remaining > 0)
            {
                if (*ptr >= 0x08 && *ptr <= 0x0f)
                {
                    auto streamFrame = quic::parseStreamFrame(ptr, remaining);
                    if (!streamFrame || streamFrame->streamId != 0)
                    {
                        notifyError("custom HTTP/3 response contains an invalid stream frame");
                        return false;
                    }
                    if (streamFrame->offset > kMaxStreamBytes ||
                        streamFrame->data.size() > kMaxStreamBytes - streamFrame->offset)
                    {
                        notifyError("custom HTTP/3 response exceeds the stream limit");
                        return false;
                    }
                    const uint64_t frameEnd = streamFrame->offset + streamFrame->data.size();
                    if (streamFrame->fin)
                    {
                        const bool queuedPastFinal = std::any_of(
                            outOfOrderData_.begin(), outOfOrderData_.end(),
                            [frameEnd](const auto &entry) { return entry.first + entry.second.size() > frameEnd; });
                        if ((finalOffsetKnown_ && finalOffset_ != frameEnd) || receivedOffset_ > frameEnd ||
                            queuedPastFinal)
                        {
                            notifyError("custom HTTP/3 response contains conflicting final offsets");
                            return false;
                        }
                        finalOffset_ = frameEnd;
                        finalOffsetKnown_ = true;
                    }
                    if (!consumeContiguousData(streamFrame->offset, streamFrame->data))
                    {
                        return false;
                    }
                }
                else if (!quic::skipFrame(ptr, remaining))
                {
                    notifyError("custom HTTP/3 response contains an invalid QUIC frame");
                    return false;
                }
            }

            if (finalOffsetKnown_ && receivedOffset_ == finalOffset_)
            {
                if (!responseBuffer_.empty())
                {
                    notifyError("custom HTTP/3 response ended with an incomplete frame");
                    return false;
                }
                auto &context = *requestContext_;
                context.responseCompleted = true;
                flushResponseEvents(context);
                closed_ = true;
            }
            return true;
        }

    public:
        explicit HandlerOutboundHttp3(int fd = -1, bool ownsFd = false)
            : StreamHandler(),
              ownsFd_(ownsFd)
        {
            onConnect(fd);
            if (!initializeConnectionId())
            {
                failed_ = true;
            }
        }

        ~HandlerOutboundHttp3() noexcept override
        {
            if (requestContext_ != nullptr)
            {
                requestContext_->active.store(false, std::memory_order_release);
                requestContext_->owner.store(nullptr, std::memory_order_release);
            }
            if (ownsFd_ && StreamHandler::fd_ >= 0)
            {
                ::close(StreamHandler::fd_);
            }
        }

        [[nodiscard]] Result<http::OutgoingRequest> openRequest(http::RequestHead head)
        {
            if (failed_ || closed_ || requestContext_ != nullptr || StreamHandler::fd_ < 0)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            if (head.method.empty() || head.target.empty())
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            if (head.scheme.empty())
            {
                head.scheme = "https";
            }
            head.majorVersion = 3;
            auto context = std::make_shared<RequestContext>();
            context->owner.store(this, std::memory_order_release);
            requestHead_ = std::move(head);
            requestContext_ = context;
            auto requestSink = http::MessageSinkAdapter<HandlerOutboundHttp3, RequestContext, http::RequestHead,
                                                        RequestSinkTraits>::createStarted(context);
            auto responseReader = http::MessageReaderAdapter<HandlerOutboundHttp3, RequestContext, http::ResponseHead,
                                                             ResponseReaderTraits>::create(context);
            return http::OutgoingRequest{.request = std::move(requestSink), .response = std::move(responseReader)};
        }

        void onConnect(int fd) noexcept override { StreamHandler::onConnect(fd); }

        void reset() noexcept override
        {
            if (requestContext_ != nullptr)
            {
                requestContext_->active.store(false, std::memory_order_release);
                requestContext_->owner.store(nullptr, std::memory_order_release);
                requestContext_.reset();
            }
            if (ownsFd_ && StreamHandler::fd_ >= 0)
            {
                ::close(StreamHandler::fd_);
            }
            ownsFd_ = false;
            StreamHandler::reset();
            closed_ = false;
            failed_ = !initializeConnectionId();
            requestSubmitted_ = false;
            nextPacketNumber_ = 1;
            receivedOffset_ = 0;
            finalOffset_ = 0;
            finalOffsetKnown_ = false;
            responseBuffer_.reset();
            outOfOrderData_.clear();
            outOfOrderBytes_ = 0;
            requestBody_.clear();
            requestHead_ = {};
            response_ = {};
            responseBodyReadOffset_ = 0;
            responseHeadersDelivered_ = false;
            responseCompleteDelivered_ = false;
            onResponseHeaders_ = {};
            onBodyChunk_ = {};
            onComplete_ = {};
            onError_ = {};
        }

        [[nodiscard]] int fd() const noexcept override { return StreamHandler::fd_; }
        [[nodiscard]] bool isOpen() const noexcept override
        {
            return StreamHandler::fd_ >= 0 && !closed_ && !failed_;
        }
        [[nodiscard]] bool isPassthrough() const noexcept override { return false; }
        [[nodiscard]] bool isFailed() const noexcept { return failed_; }
        [[nodiscard]] bool isResponseEnded() const noexcept
        {
            return requestContext_ != nullptr && requestContext_->responseCompleted;
        }
        [[nodiscard]] const http::Response &response() const noexcept { return response_; }
        [[nodiscard]] Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (failed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            const size_t available = response_.body.size() - responseBodyReadOffset_;
            const size_t count = std::min(available, dst.size());
            if (count != 0)
            {
                std::memcpy(dst.data(), response_.body.data() + responseBodyReadOffset_, count);
                responseBodyReadOffset_ += count;
            }
            return count;
        }
        [[nodiscard]] Result<size_t> writeBytes(std::span<const uint8_t>) noexcept override
        {
            return std::unexpected(ERR::CONNECT_FAILED);
        }
        void setResponseHandlers(ResponseHandler headers, BodyChunkHandler body, CompleteHandler complete,
                                 ErrorHandler error)
        {
            onResponseHeaders_ = std::move(headers);
            onBodyChunk_ = std::move(body);
            onComplete_ = std::move(complete);
            onError_ = std::move(error);
            if (requestContext_ != nullptr)
            {
                flushResponseEvents(*requestContext_);
            }
        }

        [[nodiscard]] bool driveOnce()
        {
            if (failed_ || StreamHandler::fd_ < 0)
            {
                return false;
            }
            std::array<char, 65536> buffer{};
            for (;;)
            {
                const ssize_t n = ::recv(StreamHandler::fd_, buffer.data(), buffer.size(), MSG_DONTWAIT);
                if (n > 0)
                {
                    if (!processPacket(std::string_view(buffer.data(), static_cast<size_t>(n))))
                    {
                        return false;
                    }
                    continue;
                }
                if (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)))
                {
                    return !failed_;
                }
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                notifyError("custom HTTP/3 UDP receive failed");
                return false;
            }
        }

        void closeChannel() noexcept override
        {
            closed_ = true;
            if (requestContext_ != nullptr)
            {
                requestContext_->active.store(false, std::memory_order_release);
                requestContext_->owner.store(nullptr, std::memory_order_release);
            }
            if (ownsFd_ && StreamHandler::fd_ >= 0)
            {
                ::close(StreamHandler::fd_);
                StreamHandler::fd_ = -1;
            }
        }
        [[nodiscard]] Result<> sendPayload(std::string_view) noexcept override
        {
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        void handle() override
        {
            if (!driveOnce())
            {
                this->onParseError("custom HTTP/3 outbound transport failed");
            }
        }
    };
} // namespace mynet::http3
