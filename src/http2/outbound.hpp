#pragma once

#include "../configHolder.hpp"
#include "../encoding.hpp"
#include "../handler.hpp"
#include "../http/message.hpp"
#include "control.hpp"
#include "frame.hpp"
#include "hpack.hpp"
#include "parser.hpp"
#include "protocol.hpp"
#include "serializer.hpp"
#include "stream.hpp"
#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mynet::handler
{

    /**
     * @brief HTTP/2 客户端请求处理器。
     *
     * 在一条连接上复用多个请求流，处理 SETTINGS、流控和多路响应。
     */
    class HandlerOutboundHttp2 : public Handler
    {
    public:
        using ResponseHandler = std::function<void(const http::Response &)>;
        using ResponseHeadersHandler = std::function<void(const http::Response &)>;
        using BodyChunkHandler = std::function<void(std::string_view)>;
        using TrailersHandler = std::function<void(const std::vector<http::Header> &)>;

        struct StreamEvents
        {
            ResponseHandler onComplete{};
            ResponseHeadersHandler onHeaders{};
            BodyChunkHandler onBodyChunk{};
            TrailersHandler onTrailers{};
            std::function<void(const char *)> onError{};
            bool retainResponseBody{false};
        };
        using OutboundStream = http2::StreamHttp2<StreamEvents, HandlerOutboundHttp2, http::HTTP_MODE::RESPONSE>;
        using RequestContext = http2::RequestContext<HandlerOutboundHttp2>;

    private:
        struct RequestSinkTraits
        {
            static void begin(HandlerOutboundHttp2 &, RequestContext &, http::RequestHead) {}

            static http::WriteStatus write(HandlerOutboundHttp2 &owner, RequestContext &context, std::string chunk)
            {
                return owner.writeRequestBody(context.streamId, chunk, false);
            }

            static bool finish(HandlerOutboundHttp2 &owner, RequestContext &context)
            {
                return owner.writeRequestBody(context.streamId, {}, true) == http::WriteStatus::OK;
            }

            static void fail(HandlerOutboundHttp2 &owner, RequestContext &context, std::string reason)
            {
                LOG_WARN("HandlerOutboundHttp2: stream {} request failed: {}", context.streamId, reason);
                (void)owner.cancelRequest(context.streamId);
            }

            static void cancel(HandlerOutboundHttp2 &owner, RequestContext &context)
            {
                (void)owner.cancelRequest(context.streamId);
            }
        };

        struct ResponseReaderTraits
        {
            static void setEvents(HandlerOutboundHttp2 &owner, RequestContext &context,
                                  http::MessageEvents<http::ResponseHead> events)
            {
                owner.setResponseReaderEvents(context.streamId, std::move(events));
            }

            static void pause(HandlerOutboundHttp2 &owner, RequestContext &context)
            {
                owner.pauseResponse(context.streamId);
            }

            static void resume(HandlerOutboundHttp2 &owner, RequestContext &context)
            {
                owner.resumeResponse(context.streamId);
            }

            static void cancel(HandlerOutboundHttp2 &owner, RequestContext &context)
            {
                (void)owner.cancelRequest(context.streamId);
            }
        };

        void setResponseReaderEvents(uint32_t streamId, http::MessageEvents<http::ResponseHead> events)
        {
            OutboundStream *outbound = stream(streamId);
            if (outbound == nullptr)
            {
                return;
            }
            if (events.onHeaders)
            {
                outbound->callbacks.onHeaders = [cb = std::move(events.onHeaders)](const http::Response &resp)
                { cb(http::responseHeadFromResponse(resp)); };
            }
            else
            {
                outbound->callbacks.onHeaders = {};
            }
            outbound->callbacks.onBodyChunk = std::move(events.onBodyChunk);
            outbound->callbacks.onTrailers = std::move(events.onTrailers);
            if (events.onComplete)
            {
                outbound->callbacks.onComplete = [cb = std::move(events.onComplete)](const http::Response &)
                { cb(); };
            }
            else
            {
                outbound->callbacks.onComplete = {};
            }
            outbound->callbacks.onError = std::move(events.onError);
            outbound->responseEventsRegistered = true;
            if (!outbound->responsePaused)
            {
                flushPendingResponseEvents(streamId);
            }
        }

        void pauseResponse(uint32_t streamId)
        {
            if (OutboundStream *outbound = stream(streamId); outbound != nullptr)
            {
                outbound->responsePaused = true;
            }
        }

        void resumeResponse(uint32_t streamId)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end())
            {
                return;
            }
            it->second.responsePaused = false;
            flushPendingResponseEvents(streamId);
        }

        void flushPendingResponseEvents(uint32_t streamId)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end() || it->second.responsePaused)
            {
                return;
            }

            if (it->second.responsePendingHeaders)
            {
                it->second.responsePendingHeaders = false;
                auto onHeaders = it->second.callbacks.onHeaders;
                if (onHeaders)
                {
                    const http::Response response = it->second.response;
                    onHeaders(response);
                    it = streams_.find(streamId);
                    if (it == streams_.end() || step_ != Step::RECEIVE_RESPONSE || it->second.responsePaused)
                    {
                        return;
                    }
                }
            }

            if (it->second.rxOffset < it->second.rxBuffer.size())
            {
                std::string buffered;
                buffered.swap(it->second.rxBuffer);
                const size_t start = it->second.rxOffset;
                it->second.rxOffset = 0;
                const std::string_view pending(buffered.data() + start, buffered.size() - start);
                auto onBody = it->second.callbacks.onBodyChunk;
                if (onBody && !pending.empty())
                {
                    onBody(pending);
                    it = streams_.find(streamId);
                    if (it == streams_.end() || step_ != Step::RECEIVE_RESPONSE)
                    {
                        return;
                    }
                    if (it->second.responsePaused)
                    {
                        return;
                    }
                }
            }

            if (!it->second.pendingTrailers.empty())
            {
                std::vector<http::Header> trailers = std::move(it->second.pendingTrailers);
                it->second.pendingTrailers.clear();
                auto onTrailers = it->second.callbacks.onTrailers;
                if (onTrailers)
                {
                    onTrailers(trailers);
                    it = streams_.find(streamId);
                    if (it == streams_.end() || step_ != Step::RECEIVE_RESPONSE || it->second.responsePaused)
                    {
                        return;
                    }
                }
            }

            if (it->second.pendingEndStream)
            {
                it->second.pendingEndStream = false;
                finishResponse(streamId);
                return;
            }

            if (!shouldBufferResponse(it->second) && streamRecvLimit_ - it->second.recvWindow >= streamRecvLimit_ / 2)
            {
                const uint32_t streamIncrement = streamRecvLimit_ - it->second.recvWindow;
                std::string update;
                http2::appendWindowUpdate(update, streamId, streamIncrement);
                if (auto pushed = pushResponse(std::move(update)); !pushed)
                {
                    onParseError("HandlerOutboundHttp2: failed to queue WINDOW_UPDATE");
                    return;
                }
                it->second.recvWindow += streamIncrement;
            }
        }

        void detachRequestContext(OutboundStream &stream) noexcept
        {
            if (stream.requestContext)
            {
                stream.requestContext->active.store(false, std::memory_order_release);
                stream.requestContext->owner.store(nullptr, std::memory_order_release);
                removeExternalDetachHook(stream.requestContext->detachToken);
                stream.requestContext.reset();
            }
        }
        enum class Step : uint8_t
        {
            SEND_REQUEST,
            RECEIVE_RESPONSE,
            DONE,
            ERROR
        };

        static constexpr uint32_t kStreamId = 1;
        static constexpr int64_t kInitialWindowSize = http2::settings::kInitialWindowSize;

        Step step_{Step::SEND_REQUEST};
        FrameDecoder frameDecoder_{};
        http2::HeaderBlockParser headerBlockParser_{};
        http2::HpackDecoder hpackDecoder_{};
        int64_t connectionSendWindow_{kInitialWindowSize};
        http2::PeerSettings peerSettings_{};
        bool proxyMode_{false};
        std::string username_{};
        std::string password_{};
        http2::ProxyControlState proxyControl_{};
        std::map<uint32_t, OutboundStream> streams_{};
        uint32_t nextStreamId_{1};
        uint32_t connectionReceiveWindow_{static_cast<uint32_t>(kInitialWindowSize)};
        uint32_t connRecvLimit_{static_cast<uint32_t>(kInitialWindowSize)};
        uint32_t streamRecvLimit_{static_cast<uint32_t>(kInitialWindowSize)};
        uint32_t recvMaxFrameSize_{frame::kDefaultMaxFrameSize};
        uint32_t localMaxConcurrentStreams_{128};
        size_t pendingRequestBodyBytes_{0};
        size_t retainedResponseBodyBytes_{0};
        bool connectionStarted_{false};
        bool goawayReceived_{false};
        bool goawaySent_{false};
        uint32_t lastProcessedStreamId_{0};
        http2::FloodGuard flood_{};

        void applyHttp2Config() noexcept
        {
            const auto &cfg = getHttp2Config();
            recvMaxFrameSize_ =
                std::clamp<uint32_t>(static_cast<uint32_t>(cfg.maxFrameSize), frame::kDefaultMaxFrameSize, 0xffffffu);
            connRecvLimit_ = std::max<uint32_t>(static_cast<uint32_t>(kInitialWindowSize),
                                                static_cast<uint32_t>(cfg.initialWindowSize));
            streamRecvLimit_ = std::max<uint32_t>(static_cast<uint32_t>(kInitialWindowSize),
                                                  static_cast<uint32_t>(cfg.initialWindowSize));
            localMaxConcurrentStreams_ = std::max<uint32_t>(1u, static_cast<uint32_t>(cfg.maxConcurrentStreams));
            connectionReceiveWindow_ = connRecvLimit_;
            hpackDecoder_.setMaxHeaderListSize(cfg.maxHeaderListSize);
            hpackDecoder_.setMaxTableSize(static_cast<uint32_t>(
                std::min<size_t>(cfg.headerTableSize, std::numeric_limits<uint32_t>::max())));
        }

        void sendGoaway(http2::STREAM_ERROR errorCode, std::string_view debugData = {})
        {
            if (goawaySent_)
            {
                return;
            }
            goawaySent_ = true;
            std::string wire;
            http2::appendGoaway(wire, lastProcessedStreamId_, errorCode, debugData);
            [[maybe_unused]] auto _ = pushResponse(std::move(wire));
        }

        [[nodiscard]] static bool shouldBufferResponse(const OutboundStream &stream) noexcept
        {
            return stream.responsePaused ||
                   (!stream.responseEventsRegistered && stream.requestContext &&
                    static_cast<bool>(stream.requestContext->postTask));
        }

        [[nodiscard]] static bool retainsResponseBody(const OutboundStream &stream) noexcept
        {
            if (!stream.responseEventsRegistered && stream.requestContext &&
                static_cast<bool>(stream.requestContext->postTask))
            {
                return false;
            }
            return !stream.callbacks.onBodyChunk || stream.callbacks.retainResponseBody;
        }

        [[nodiscard]] size_t pendingStreamRequestBytes(const OutboundStream &stream) const noexcept
        {
            return stream.request.body.size() >= stream.requestBodyOffset
                       ? stream.request.body.size() - stream.requestBodyOffset
                       : 0;
        }

        [[nodiscard]] bool canAcceptRequestBody(const OutboundStream &stream, size_t additionalBytes) const noexcept
        {
            const size_t limit = maxRequestBytes_;
            const size_t streamPending = pendingStreamRequestBytes(stream);
            const size_t streamCredit = streamPending >= limit ? 0 : limit - streamPending;
            const size_t connCredit = pendingRequestBodyBytes_ >= limit ? 0 : limit - pendingRequestBodyBytes_;
            return additionalBytes <= streamCredit && additionalBytes <= connCredit;
        }

        void releaseStreamAccounting(const OutboundStream &stream) noexcept
        {
            const size_t pending = pendingStreamRequestBytes(stream);
            pendingRequestBodyBytes_ = pendingRequestBodyBytes_ >= pending ? pendingRequestBodyBytes_ - pending : 0;
            if (retainsResponseBody(stream))
            {
                const size_t retained = stream.response.body.size();
                retainedResponseBodyBytes_ =
                    retainedResponseBodyBytes_ >= retained ? retainedResponseBodyBytes_ - retained : 0;
            }
        }

        void protocolFailure(http2::STREAM_ERROR errorCode, const char *reason)
        {
            sendGoaway(errorCode, reason != nullptr ? std::string_view(reason) : std::string_view{});
            onParseError(reason);
        }

    public:
        HandlerOutboundHttp2() noexcept
        {
            peerSettings_.reset(0x7fffffffu);
            proxyControl_.reset(false, kStreamId, 0x7fffffffu);
        }
        HandlerOutboundHttp2(std::string_view username, std::string_view password, const Address &target)
            : Handler(target),
              proxyMode_(true),
              username_(username),
              password_(password)
        {
            peerSettings_.reset(0x7fffffffu);
            proxyControl_.reset(false, kStreamId, 0x7fffffffu);
        }
        explicit HandlerOutboundHttp2(const Address &target)
            : Handler(target),
              proxyMode_(true)
        {
            peerSettings_.reset(0x7fffffffu);
            proxyControl_.reset(false, kStreamId, 0x7fffffffu);
        }

        ~HandlerOutboundHttp2() noexcept override
        {
            for (auto &[id, stream] : streams_)
            {
                (void)id;
                detachRequestContext(stream);
            }
        }

        /**
         * @brief 以统一高级句柄开启一条流式 HTTP/2 请求（HEADERS 不带 END_STREAM）。
         * 返回的 OutgoingRequest 包含已处于 STARTED 状态的 RequestSink 与 ResponseReader。
         */
        [[nodiscard]] Result<http::OutgoingRequest> openRequest(http::RequestHead head)
        {
            if (proxyMode_ || step_ == Step::ERROR || goawayReceived_)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            auto streamId = createRequestStream(http::requestFromHead(std::move(head)), StreamEvents{}, false);
            if (!streamId)
            {
                return std::unexpected(streamId.error());
            }
            OutboundStream *outbound = stream(*streamId);
            if (outbound == nullptr)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            auto context = std::make_shared<RequestContext>();
            context->owner.store(this, std::memory_order_release);
            context->postTask = loopSchedulerPost();
            context->isInLoopThread = loopSchedulerInThread();
            context->streamId = *streamId;
            const std::weak_ptr<RequestContext> weakContext = context;
            context->detachToken = addExternalDetachHook([weakContext]
                                                         {
                                                             if (auto active = weakContext.lock())
                                                             {
                                                                 active->active.store(false, std::memory_order_release);
                                                                 active->owner.store(nullptr,
                                                                                     std::memory_order_release);
                                                             }
                                                         });
            outbound->requestContext = context;
            auto requestSink = http::MessageSinkAdapter<HandlerOutboundHttp2, RequestContext, http::RequestHead,
                                                        RequestSinkTraits>::createStarted(context);
            auto responseReader = http::MessageReaderAdapter<HandlerOutboundHttp2, RequestContext, http::ResponseHead,
                                                             ResponseReaderTraits>::create(context);
            return http::OutgoingRequest{.request = std::move(requestSink), .response = std::move(responseReader)};
        }

        [[nodiscard]] http::WriteStatus writeRequestBody(uint32_t streamId, std::string_view chunk,
                                                         bool endStream = false)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end() || it->second.localEnded || it->second.requestBodyClosed ||
                step_ == Step::ERROR)
            {
                return http::WriteStatus::CLOSED;
            }
            if (!chunk.empty())
            {
                if (!canAcceptRequestBody(it->second, chunk.size()))
                {
                    return http::WriteStatus::WOULD_BLOCK;
                }
                it->second.request.body.append(chunk);
                pendingRequestBodyBytes_ += chunk.size();
            }
            if (endStream)
            {
                it->second.requestBodyClosed = true;
            }
            pumpPendingRequests();
            pumpRequestBody(streamId, it->second);
            return step_ != Step::ERROR ? http::WriteStatus::OK : http::WriteStatus::CLOSED;
        }

        [[nodiscard]] OutboundStream *stream(uint32_t streamId) noexcept
        {
            auto it = streams_.find(streamId);
            return it != streams_.end() ? &it->second : nullptr;
        }

        [[nodiscard]] size_t activeStreams() const noexcept { return streams_.size(); }

        [[nodiscard]] bool cancelRequest(uint32_t streamId)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end())
            {
                return false;
            }
            if (it->second.headersSent)
            {
                std::string reset;
                http2::appendResetStream(reset, streamId, http2::STREAM_ERROR::CANCEL);
                if (auto pushed = pushResponse(std::move(reset)); !pushed)
                {
                    return false;
                }
            }
            auto callback = it->second.callbacks.onError;
            detachRequestContext(it->second);
            releaseStreamAccounting(it->second);
            streams_.erase(it);
            if (callback)
            {
                callback("request cancelled");
            }
            pumpPendingRequests();
            return true;
        }

        void reset() noexcept override
        {
            Handler::reset();
            step_ = Step::SEND_REQUEST;
            frameDecoder_ = {};
            headerBlockParser_.reset();
            hpackDecoder_.reset();
            connectionSendWindow_ = kInitialWindowSize;
            peerSettings_.reset(0x7fffffffu);
            proxyControl_.reset(false, kStreamId, 0x7fffffffu);
            for (auto &[id, stream] : streams_)
            {
                (void)id;
                detachRequestContext(stream);
            }
            streams_.clear();
            pendingRequestBodyBytes_ = 0;
            retainedResponseBodyBytes_ = 0;
            nextStreamId_ = 1;
            applyHttp2Config();
            connectionStarted_ = false;
            goawayReceived_ = false;
            goawaySent_ = false;
            lastProcessedStreamId_ = 0;
            flood_.reset();
        }

        void onEof() noexcept override
        {
            if (step_ == Step::DONE || step_ == Step::ERROR)
            {
                return;
            }
            if (!streams_.empty())
            {
                auto pending = std::move(streams_);
                streams_.clear();
                pendingRequestBodyBytes_ = 0;
                retainedResponseBodyBytes_ = 0;
                for (auto &[id, stream] : pending)
                {
                    (void)id;
                    detachRequestContext(stream);
                }
                for (auto &[id, stream] : pending)
                {
                    (void)id;
                    if (stream.callbacks.onError)
                    {
                        stream.callbacks.onError("HandlerOutboundHttp2: unexpected EOF before response completed");
                    }
                }
            }
            onParseError("HandlerOutboundHttp2: unexpected EOF");
        }

        void onParseError(const char *reason) noexcept override
        {
            step_ = Step::ERROR;
            Handler::onParseError(reason);
        }

        void handle() override
        {
            if (proxyMode_)
            {
                handleProxy();
                return;
            }
            if (step_ != Step::RECEIVE_RESPONSE)
            {
                return;
            }

            while (requestBytes() >= frame::kHeaderBytes)
            {
                auto parsed = frameDecoder_.next(requestBuffer_);
                if (!parsed)
                {
                    onParseError("HandlerOutboundHttp2: invalid HTTP/2 frame");
                    return;
                }
                if (!parsed->has_value())
                {
                    return;
                }
                if (!handleFrame(**parsed))
                {
                    return;
                }
                if (step_ != Step::RECEIVE_RESPONSE)
                {
                    return;
                }
            }
        }

    private:
        [[nodiscard]] bool normalizeRequest(http::Request &request)
        {
            if (request.method.empty())
            {
                onParseError("HandlerOutboundHttp2: request method is empty");
                return false;
            }

            request.majorVersion = 2;
            request.minorVersion = 0;
            if (request.authority.empty())
            {
                if (auto host = http::findHeader(request.headers, "host"))
                {
                    request.authority = *host;
                }
            }
            if (request.authority.empty())
            {
                onParseError("HandlerOutboundHttp2: request authority is empty");
                return false;
            }
            if (request.method != "CONNECT")
            {
                if (request.scheme.empty())
                {
                    request.scheme = "https";
                }
                if (request.target.empty())
                {
                    request.target = "/";
                }
            }

            std::vector<http::Header> headers;
            headers.reserve(request.headers.size() + (request.body.empty() ? 0 : 1));
            bool hasContentLength = false;
            for (auto header : request.headers)
            {
                if (http::iequals(header.name, "proxy-connection") || http::iequals(header.name, "keep-alive") ||
                    http::iequals(header.name, "transfer-encoding") || http::iequals(header.name, "upgrade") ||
                    http::iequals(header.name, "host"))
                {
                    continue;
                }
                if (http::iequals(header.name, "te") && !http::iequals(header.value, "trailers"))
                {
                    continue;
                }
                std::transform(
                    header.name.begin(), header.name.end(), header.name.begin(), [](unsigned char ch)
                    { return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A')) : static_cast<char>(ch); });
                hasContentLength = hasContentLength || header.name == "content-length";
                headers.push_back(std::move(header));
            }
            if (!request.body.empty() && !hasContentLength)
            {
                headers.push_back({"content-length", std::to_string(request.body.size())});
            }
            request.headers = std::move(headers);
            return true;
        }

        [[nodiscard]] bool startClientConnection()
        {
            if (connectionStarted_)
            {
                return true;
            }
            applyHttp2Config();
            std::string wire;
            wire.append(http2::Http2Parser::kClientPreface);
            std::string settings;
            http2::appendSetting(settings, http2::SETTINGS_ID::ENABLE_PUSH, 0);
            if (localMaxConcurrentStreams_ != 0)
            {
                http2::appendSetting(settings, http2::SETTINGS_ID::MAX_CONCURRENT_STREAMS, localMaxConcurrentStreams_);
            }
            if (streamRecvLimit_ > static_cast<uint32_t>(kInitialWindowSize))
            {
                http2::appendSetting(settings, http2::SETTINGS_ID::INITIAL_WINDOW_SIZE, streamRecvLimit_);
            }
            if (recvMaxFrameSize_ > frame::kDefaultMaxFrameSize)
            {
                http2::appendSetting(settings, http2::SETTINGS_ID::MAX_FRAME_SIZE, recvMaxFrameSize_);
            }
            const auto &cfg = getHttp2Config();
            if (cfg.headerTableSize != http2::hpack::kDefaultDynamicTableSize)
            {
                http2::appendSetting(settings, http2::SETTINGS_ID::HEADER_TABLE_SIZE,
                                     static_cast<uint32_t>(
                                         std::min<size_t>(cfg.headerTableSize, std::numeric_limits<uint32_t>::max())));
            }
            http2::appendSetting(settings, http2::SETTINGS_ID::MAX_HEADER_LIST_SIZE,
                                 static_cast<uint32_t>(cfg.maxHeaderListSize));
            appendFrame(wire, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = settings});
            // SETTINGS_INITIAL_WINDOW_SIZE 只改变 stream 级接收窗口；connection 级
            // 窗口只能靠 WINDOW_UPDATE 提升（RFC 9113 §6.9.2）。
            if (connRecvLimit_ > static_cast<uint32_t>(kInitialWindowSize))
            {
                http2::appendWindowUpdate(wire, 0, connRecvLimit_ - static_cast<uint32_t>(kInitialWindowSize));
            }

            if (auto pushed = pushResponse(std::move(wire)); !pushed)
            {
                onParseError("HandlerOutboundHttp2: failed to queue client preface");
                return false;
            }
            connectionStarted_ = true;
            return true;
        }

        [[nodiscard]] Result<uint32_t> createRequestStream(http::Request request, StreamEvents callbacks,
                                                           bool bodyClosed)
        {
            if (nextStreamId_ > frame::kStreamIdMask - 2)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (!normalizeRequest(request) || !startClientConnection())
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            const size_t limit = maxRequestBytes_;
            const size_t connCredit = pendingRequestBodyBytes_ >= limit ? 0 : limit - pendingRequestBodyBytes_;
            if (request.body.size() > limit || request.body.size() > connCredit)
            {
                if (callbacks.onError)
                {
                    callbacks.onError("HandlerOutboundHttp2: request body exceeds buffer limit");
                }
                return std::unexpected(ERR::QUEUE_FULL);
            }

            const uint32_t streamId = nextStreamId_;
            nextStreamId_ += 2;
            const bool localEnd = bodyClosed && request.body.empty();
            const size_t initialBodyBytes = request.body.size();
            auto [it, inserted] = streams_.try_emplace(streamId);
            (void)inserted;
            it->second.initialize(this, streamId, std::move(request), std::move(callbacks),
                                  static_cast<int64_t>(peerSettings_.initialWindowSize), streamRecvLimit_, bodyClosed);
            it->second.responseEventsRegistered = false;
            it->second.localEnded = localEnd;
            pendingRequestBodyBytes_ += initialBodyBytes;
            step_ = Step::RECEIVE_RESPONSE;
            setStage(OutboundStage::CONNECTING);

            pumpPendingRequests();
            pumpAllRequestBodies();
            if (step_ == Step::ERROR || !streams_.contains(streamId))
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            return streamId;
        }

        void pumpPendingRequests()
        {
            size_t active = 0;
            for (const auto &[id, stream] : streams_)
            {
                (void)id;
                active += stream.headersSent ? 1u : 0u;
            }
            std::vector<uint32_t> oversized;
            for (auto &[id, stream] : streams_)
            {
                if (stream.headersSent)
                {
                    continue;
                }
                if (active >= peerSettings_.maxConcurrentStreams)
                {
                    break;
                }

                const auto headerFields = http::requestToHeaderBlock(stream.request);
                size_t listBytes = 0;
                for (const auto &header : headerFields)
                {
                    listBytes += header.name.size() + header.value.size() + http2::hpack::kEntryOverhead;
                }
                if (listBytes > peerSettings_.maxHeaderListSize)
                {
                    oversized.push_back(id);
                    continue;
                }

                const bool endStreamOnHeaders = stream.requestBodyClosed && stream.request.body.empty();
                const std::string headerBlock = http2::HpackEncoder::encode(headerFields);
                std::string wire;
                http2::Http2Serializer<http::HTTP_MODE::REQUEST>::appendHeaderBlock(
                    wire, id, headerBlock, endStreamOnHeaders, peerSettings_.maxFrameSize);
                if (auto pushed = pushResponse(std::move(wire)); !pushed)
                {
                    onParseError("HandlerOutboundHttp2: failed to queue request HEADERS");
                    return;
                }
                stream.headersSent = true;
                stream.localEnded = endStreamOnHeaders;
                ++active;
            }
            for (uint32_t id : oversized)
            {
                if (!rejectStream(id, "HandlerOutboundHttp2: request header list exceeds peer MAX_HEADER_LIST_SIZE"))
                {
                    return;
                }
            }
        }

        void pumpRequestBody(uint32_t streamId, OutboundStream &stream)
        {
            if (!stream.headersSent || stream.localEnded)
            {
                return;
            }
            std::string wire;
            size_t offset = stream.requestBodyOffset;
            int64_t streamWindow = stream.sendWindow;
            int64_t connectionWindow = connectionSendWindow_;
            while (offset < stream.request.body.size() && streamWindow > 0 && connectionWindow > 0)
            {
                const size_t count =
                    std::min({stream.request.body.size() - offset, static_cast<size_t>(peerSettings_.maxFrameSize),
                              static_cast<size_t>(streamWindow), static_cast<size_t>(connectionWindow)});
                const bool final = stream.requestBodyClosed && (offset + count == stream.request.body.size());
                appendFrame(wire, FrameView{.streamId = streamId,
                                            .type = FRAME_TYPE::DATA,
                                            .flags = static_cast<uint8_t>(final ? FrameFlags::kEndStream : 0),
                                            .payload = std::string_view(stream.request.body).substr(offset, count)});
                offset += count;
                streamWindow -= static_cast<int64_t>(count);
                connectionWindow -= static_cast<int64_t>(count);
                if (final)
                {
                    stream.localEnded = true;
                }
            }
            // 流式上传结束且待发字节已全部清空时，补发空 DATA(END_STREAM) 帧
            if (!stream.localEnded && stream.requestBodyClosed && offset == stream.request.body.size())
            {
                appendFrame(wire, FrameView{.streamId = streamId,
                                            .type = FRAME_TYPE::DATA,
                                            .flags = FrameFlags::kEndStream,
                                            .payload = {}});
                stream.localEnded = true;
            }
            if (wire.empty())
            {
                return;
            }
            if (auto pushed = pushResponse(std::move(wire)); !pushed)
            {
                onParseError("HandlerOutboundHttp2: failed to queue request DATA");
                return;
            }
            const size_t sent = offset - stream.requestBodyOffset;
            pendingRequestBodyBytes_ = pendingRequestBodyBytes_ >= sent ? pendingRequestBodyBytes_ - sent : 0;
            stream.requestBodyOffset = offset;
            if (stream.requestBodyOffset == stream.request.body.size())
            {
                stream.request.body.clear();
                stream.requestBodyOffset = 0;
            }
            stream.sendWindow = streamWindow;
            connectionSendWindow_ = connectionWindow;
        }

        void pumpAllRequestBodies()
        {
            for (auto &[id, stream] : streams_)
            {
                pumpRequestBody(id, stream);
                if (step_ == Step::ERROR)
                {
                    return;
                }
            }
        }

        [[nodiscard]] bool handleFrame(const Frame &frame)
        {
            if (headerBlockParser_.awaitingContinuation())
            {
                auto result = headerBlockParser_.continueWith(frame.view());
                if (!result)
                {
                    onParseError("HandlerOutboundHttp2: invalid response CONTINUATION sequence");
                    return false;
                }
                return processHeaderBlockResult(std::move(result));
            }

            switch (frame.type)
            {
            case FRAME_TYPE::SETTINGS:
                flood_.consecutiveEmptyFrames = 0;
                flood_.consecutiveWindowUpdates = 0;
                flood_.consecutiveResets = 0;
                return handleSettings(frame);
            case FRAME_TYPE::PING:
                if (frame.streamId != 0 || frame.payload.size() != 8)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "HandlerOutboundHttp2: invalid PING frame");
                    return false;
                }
                if (!frame.hasFlag(FrameFlags::kAck))
                {
                    if (!flood_.onPing())
                    {
                        protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                        "HandlerOutboundHttp2: excessive PING frames (ping flood)");
                        return false;
                    }
                    std::string ack;
                    http2::appendPingAck(ack, frame.payload);
                    if (auto pushed = pushResponse(std::move(ack)); !pushed)
                    {
                        onParseError("HandlerOutboundHttp2: failed to queue PING acknowledgement");
                        return false;
                    }
                }
                else
                {
                    flood_.unackedPings = 0;
                }
                return true;
            case FRAME_TYPE::HEADERS:
            {
                flood_.consecutiveEmptyFrames = 0;
                flood_.consecutiveWindowUpdates = 0;
                flood_.consecutiveResets = 0;
                flood_.unackedSettings = 0;
                if (frame.streamId == 0 || !streams_.contains(frame.streamId))
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                    "HandlerOutboundHttp2: response HEADERS used an idle stream");
                    return false;
                }
                auto result = headerBlockParser_.begin(frame.view());
                if (!result)
                {
                    const std::string msg(result.error().reason);
                    protocolFailure(result.error().code, msg.c_str());
                    return false;
                }
                return processHeaderBlockResult(std::move(result));
            }
            case FRAME_TYPE::DATA:
                flood_.consecutiveWindowUpdates = 0;
                flood_.consecutiveResets = 0;
                flood_.unackedSettings = 0;
                if (frame.payload.empty() && !frame.hasFlag(FrameFlags::kEndStream))
                {
                    if (!flood_.onEmptyData())
                    {
                        protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                        "HandlerOutboundHttp2: excessive empty DATA frames");
                        return false;
                    }
                }
                else
                {
                    flood_.consecutiveEmptyFrames = 0;
                }
                return handleData(frame);
            case FRAME_TYPE::WINDOW_UPDATE:
                if (!flood_.onWindowUpdate())
                {
                    protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                    "HandlerOutboundHttp2: excessive WINDOW_UPDATE frames");
                    return false;
                }
                return handleWindowUpdate(frame);
            case FRAME_TYPE::RESET:
                if (frame.streamId == 0 || frame.payload.size() != 4)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                    "HandlerOutboundHttp2: invalid RST_STREAM frame");
                    return false;
                }
                if (!flood_.onReset())
                {
                    protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                    "HandlerOutboundHttp2: excessive RST_STREAM frames (rapid reset attack)");
                    return false;
                }
                if (streams_.contains(frame.streamId))
                {
                    if (!streams_.at(frame.streamId).headersSent)
                    {
                        protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                        "HandlerOutboundHttp2: RST_STREAM on an idle stream");
                        return false;
                    }
                    return rejectStream(frame.streamId, "HandlerOutboundHttp2: request stream reset by server");
                }
                if (frame.streamId >= nextStreamId_)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                    "HandlerOutboundHttp2: RST_STREAM on an idle stream");
                    return false;
                }
                return true;
            case FRAME_TYPE::GOAWAY:
                if (frame.streamId != 0 || frame.payload.size() < 8)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "HandlerOutboundHttp2: invalid GOAWAY frame");
                    return false;
                }
                goawayReceived_ = true;
                {
                    const uint32_t lastStreamId = frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask;
                    std::vector<uint32_t> refused;
                    for (const auto &[streamId, stream] : streams_)
                    {
                        (void)stream;
                        if (streamId > lastStreamId)
                        {
                            refused.push_back(streamId);
                        }
                    }
                    for (uint32_t streamId : refused)
                    {
                        if (!rejectStream(streamId, "HandlerOutboundHttp2: server refused the request stream"))
                        {
                            return false;
                        }
                    }
                }
                return true;
            case FRAME_TYPE::PRIORITY:
                if (frame.streamId == 0 || frame.payload.size() != 5)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                    "HandlerOutboundHttp2: invalid PRIORITY frame");
                    return false;
                }
                if (!flood_.onPriority())
                {
                    protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                    "HandlerOutboundHttp2: excessive PRIORITY frames");
                    return false;
                }
                return true;
            case FRAME_TYPE::PUSH_PROMISE:
            case FRAME_TYPE::CONTINUATION:
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "HandlerOutboundHttp2: unexpected HTTP/2 frame");
                return false;
            }
            return true;
        }

        [[nodiscard]] bool handleSettings(const Frame &frame)
        {
            auto parsed = http2::parseSettingsFrame(frame.view(), peerSettings_, false);
            if (!parsed)
            {
                protocolFailure(parsed.error().code, parsed.error().reason);
                return false;
            }
            if (!parsed->has_value())
            {
                flood_.onSettingsAck();
                return true;
            }
            // CVE-2019-9515 Settings Flood 防御：限制对端连续未确认 SETTINGS 激增
            if (!flood_.onSettings())
            {
                protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                "HandlerOutboundHttp2: excessive SETTINGS frames without peer activity (settings flood)");
                return false;
            }

            const http2::PeerSettings &next = **parsed;
            const int64_t windowDelta =
                static_cast<int64_t>(next.initialWindowSize) - static_cast<int64_t>(peerSettings_.initialWindowSize);
            for (const auto &[streamId, stream] : streams_)
            {
                (void)streamId;
                if (stream.sendWindow + windowDelta > static_cast<int64_t>(frame::kStreamIdMask))
                {
                    protocolFailure(http2::STREAM_ERROR::FLOW_CONTROL_ERROR,
                                    "HandlerOutboundHttp2: stream window overflow after SETTINGS");
                    return false;
                }
            }
            for (auto &[streamId, stream] : streams_)
            {
                (void)streamId;
                stream.sendWindow += windowDelta;
            }
            peerSettings_ = next;

            std::string ack;
            http2::appendSettingsAck(ack);
            if (auto pushed = pushResponse(std::move(ack)); !pushed)
            {
                onParseError("HandlerOutboundHttp2: failed to queue SETTINGS acknowledgement");
                return false;
            }
            pumpPendingRequests();
            pumpAllRequestBodies();
            return true;
        }

        [[nodiscard]] bool processHeaderBlockResult(http2::HeaderBlockParser::Result result)
        {
            if (!result)
            {
                onParseError("HandlerOutboundHttp2: invalid response header block");
                return false;
            }
            if (!result->has_value())
            {
                return true;
            }
            const http2::HeaderBlock &block = **result;
            const uint32_t streamId = block.streamId;
            auto it = streams_.find(streamId);
            if (it == streams_.end() || !it->second.headersSent)
            {
                onParseError("HandlerOutboundHttp2: response HEADERS used an idle stream");
                headerBlockParser_.releaseCompletedBlock();
                return false;
            }
            auto decoded = hpackDecoder_.decode(block.block);
            if (!decoded)
            {
                const auto hpackError = decoded.error();
                headerBlockParser_.releaseCompletedBlock();
                if (hpackError == http2::HPACK_ERROR::HEADER_LIST_TOO_LARGE)
                {
                    std::string reset;
                    http2::appendResetStream(reset, streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                    if (auto pushed = pushResponse(std::move(reset)); !pushed)
                    {
                        onParseError("HandlerOutboundHttp2: failed to queue RST_STREAM");
                        return false;
                    }
                    return rejectStream(streamId,
                                        "HandlerOutboundHttp2: response header list exceeds configured limit");
                }
                const std::string msg(http2::toString(hpackError));
                protocolFailure(http2::STREAM_ERROR::COMPRESSION_ERROR, msg.c_str());
                return false;
            }

            const bool endStream = block.endStream;
            if (it->second.responseHeadersReceived)
            {
                std::vector<http::Header> trailers;
                trailers.reserve(decoded->size());
                for (const auto &hdr : *decoded)
                {
                    trailers.push_back(hdr);
                }
                headerBlockParser_.releaseCompletedBlock();
                if (shouldBufferResponse(it->second))
                {
                    for (auto &hdr : trailers)
                    {
                        it->second.pendingTrailers.push_back(std::move(hdr));
                    }
                    if (endStream)
                    {
                        it->second.pendingEndStream = true;
                    }
                }
                else
                {
                    auto onTrailers = it->second.callbacks.onTrailers;
                    if (onTrailers)
                    {
                        onTrailers(trailers);
                    }
                    if (endStream)
                        finishResponse(streamId);
                }
            }
            else
            {
                auto parsed = http::responseFromHeaderBlock(*decoded);
                if (!parsed)
                {
                    onParseError("HandlerOutboundHttp2: response has no valid :status");
                    headerBlockParser_.releaseCompletedBlock();
                    return false;
                }
                if (parsed->statusCode < 100 || parsed->statusCode >= 200)
                {
                    it->second.response = std::move(*parsed);
                    it->second.responseHeadersReceived = true;
                    if (!it->second.responseEventsRegistered && it->second.requestContext &&
                        static_cast<bool>(it->second.requestContext->postTask))
                    {
                        it->second.responsePendingHeaders = true;
                        if (endStream)
                        {
                            it->second.pendingEndStream = true;
                        }
                        headerBlockParser_.releaseCompletedBlock();
                        return true;
                    }
                    auto callback = it->second.callbacks.onHeaders;
                    const http::Response response = it->second.response;
                    headerBlockParser_.releaseCompletedBlock();
                    if (callback)
                    {
                        callback(response);
                    }
                    if (endStream)
                    {
                        finishResponse(streamId);
                    }
                }
                else if (parsed->statusCode == 101 || endStream)
                {
                    onParseError("HandlerOutboundHttp2: invalid informational response");
                    headerBlockParser_.releaseCompletedBlock();
                    return false;
                }
                else
                {
                    headerBlockParser_.releaseCompletedBlock();
                }
            }
            return true;
        }

        [[nodiscard]] bool handleData(const Frame &frame)
        {
            auto it = streams_.find(frame.streamId);
            if (it == streams_.end() || !it->second.headersSent || !it->second.responseHeadersReceived)
            {
                onParseError("HandlerOutboundHttp2: DATA arrived before response headers");
                return false;
            }

            const uint32_t flowBytes = static_cast<uint32_t>(frame.payload.size());
            auto unframed = http2::unframePaddedPayload(frame.view());
            if (!unframed)
            {
                protocolFailure(unframed.error().code, unframed.error().reason);
                return false;
            }
            const std::string_view data = *unframed;
            if (flowBytes > connectionReceiveWindow_ || flowBytes > it->second.recvWindow)
            {
                protocolFailure(http2::STREAM_ERROR::FLOW_CONTROL_ERROR,
                                "HandlerOutboundHttp2: server exceeded the receive window");
                return false;
            }

            OutboundStream &stream = it->second;
            stream.recvWindow -= flowBytes;
            connectionReceiveWindow_ -= flowBytes;
            if (retainsResponseBody(stream))
            {
                const size_t limit = maxRequestBytes_;
                const size_t streamCredit = stream.response.body.size() >= limit ? 0 : limit - stream.response.body.size();
                const size_t connCredit =
                    retainedResponseBodyBytes_ >= limit ? 0 : limit - retainedResponseBodyBytes_;
                if (data.size() > streamCredit || data.size() > connCredit)
                {
                    std::string wire;
                    if (connectionReceiveWindow_ < connRecvLimit_ / 2)
                    {
                        const uint32_t connInc = connRecvLimit_ - connectionReceiveWindow_;
                        http2::appendWindowUpdate(wire, 0, connInc);
                        connectionReceiveWindow_ += connInc;
                    }
                    http2::appendResetStream(wire, frame.streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                    if (auto pushed = pushResponse(std::move(wire)); !pushed)
                    {
                        onParseError("HandlerOutboundHttp2: failed to queue RST_STREAM");
                        return false;
                    }
                    return rejectStream(frame.streamId, "HandlerOutboundHttp2: response body exceeds buffer limit");
                }
                stream.response.body.append(data);
                retainedResponseBodyBytes_ += data.size();
            }
            const bool endStream = frame.hasFlag(FrameFlags::kEndStream);
            const bool bufferResponse = shouldBufferResponse(stream);
            std::string update;
            uint32_t streamIncrement = 0;
            uint32_t connIncrement = 0;
            if (!endStream && !bufferResponse && streamRecvLimit_ - stream.recvWindow >= streamRecvLimit_ / 2)
            {
                streamIncrement = streamRecvLimit_ - stream.recvWindow;
                http2::appendWindowUpdate(update, frame.streamId, streamIncrement);
            }
            if (connectionReceiveWindow_ < connRecvLimit_ / 2)
            {
                connIncrement = connRecvLimit_ - connectionReceiveWindow_;
                http2::appendWindowUpdate(update, 0, connIncrement);
            }
            if (!update.empty())
            {
                if (auto pushed = pushResponse(std::move(update)); !pushed)
                {
                    onParseError("HandlerOutboundHttp2: failed to queue WINDOW_UPDATE");
                    return false;
                }
                stream.recvWindow += streamIncrement;
                connectionReceiveWindow_ += connIncrement;
            }
            if (bufferResponse)
            {
                if (!stream.responseEventsRegistered && stream.rxBuffer.size() + data.size() > maxRequestBytes_)
                {
                    std::string wire;
                    if (connectionReceiveWindow_ < connRecvLimit_ / 2)
                    {
                        const uint32_t connInc = connRecvLimit_ - connectionReceiveWindow_;
                        http2::appendWindowUpdate(wire, 0, connInc);
                        connectionReceiveWindow_ += connInc;
                    }
                    http2::appendResetStream(wire, frame.streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                    if (auto pushed = pushResponse(std::move(wire)); !pushed)
                    {
                        onParseError("HandlerOutboundHttp2: failed to queue RST_STREAM");
                        return false;
                    }
                    return rejectStream(frame.streamId, "HandlerOutboundHttp2: response body exceeds buffer limit");
                }
                if (!data.empty())
                {
                    stream.rxBuffer.append(data);
                }
                if (endStream)
                {
                    stream.pendingEndStream = true;
                }
                return true;
            }
            auto callback = stream.callbacks.onBodyChunk;
            if (callback)
            {
                callback(data);
                if (step_ != Step::RECEIVE_RESPONSE)
                {
                    return false;
                }
            }
            if (endStream)
            {
                finishResponse(frame.streamId);
            }
            return true;
        }

        [[nodiscard]] bool handleWindowUpdate(const Frame &frame)
        {
            if (frame.payload.size() != 4)
            {
                onParseError("HandlerOutboundHttp2: invalid WINDOW_UPDATE frame");
                return false;
            }
            const uint32_t increment = frame::readBigEndian32(frame.payload.data()) & 0x7fffffffu;
            if (increment == 0)
            {
                onParseError("HandlerOutboundHttp2: zero WINDOW_UPDATE increment");
                return false;
            }
            int64_t *window = nullptr;
            if (frame.streamId == 0)
            {
                window = &connectionSendWindow_;
            }
            else if (auto it = streams_.find(frame.streamId); it != streams_.end())
            {
                if (!it->second.headersSent)
                {
                    onParseError("HandlerOutboundHttp2: WINDOW_UPDATE on an idle stream");
                    return false;
                }
                window = &it->second.sendWindow;
            }
            else
            {
                if (frame.streamId >= nextStreamId_)
                {
                    onParseError("HandlerOutboundHttp2: WINDOW_UPDATE on an idle stream");
                    return false;
                }
                return true;
            }
            if (*window + increment > 0x7fffffff)
            {
                onParseError("HandlerOutboundHttp2: flow-control window overflow");
                return false;
            }
            *window += increment;
            pumpAllRequestBodies();
            return true;
        }

        [[nodiscard]] bool rejectStream(uint32_t streamId, const char *reason)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end())
            {
                return true;
            }
            auto callback = it->second.callbacks.onError;
            detachRequestContext(it->second);
            releaseStreamAccounting(it->second);
            streams_.erase(it);
            if (callback)
            {
                callback(reason);
            }
            pumpPendingRequests();
            return step_ != Step::ERROR;
        }

        void finishResponse(uint32_t streamId)
        {
            auto it = streams_.find(streamId);
            if (it == streams_.end())
            {
                return;
            }
            releaseStreamAccounting(it->second);
            http::Response completed = std::move(it->second.response);
            auto callback = it->second.callbacks.onComplete;
            it->second.remoteEnded = true;
            detachRequestContext(it->second);
            it->second.invalidate();
            streams_.erase(it);
            if (callback)
            {
                callback(completed);
            }
            pumpPendingRequests();
        }

        void handleProxy()
        {
            if (step_ == Step::SEND_REQUEST)
            {
                applyHttp2Config();
                proxyControl_.reset(false, kStreamId, 0x7fffffffu);
                std::string req;
                req.append(http2::Http2Parser::kClientPreface);
                std::string settings;
                http2::appendSetting(settings, http2::SETTINGS_ID::ENABLE_PUSH, 0);
                appendFrame(req, FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = settings});

                http::Request request;
                request.method = "CONNECT";
                request.authority = target().toString();
                request.majorVersion = 2;
                request.headers.push_back({"user-agent", "mynet/1.0"});
                if (!username_.empty())
                {
                    std::string cred = username_ + ":" + password_;
                    std::span<const uint8_t> credSpan(reinterpret_cast<const uint8_t *>(cred.data()), cred.size());
                    request.headers.push_back({"proxy-authorization", "Basic " + encoding::base64Encode(credSpan)});
                }

                std::string encodedHeaders = http2::HpackEncoder::encode(http::requestToHeaderBlock(request));
                http2::Http2Serializer<http::HTTP_MODE::REQUEST>::appendHeaderBlock(
                    req, kStreamId, encodedHeaders, false, proxyControl_.peerSettings.maxFrameSize);

                auto [it, inserted] = streams_.try_emplace(kStreamId);
                (void)inserted;
                it->second.initialize(this, kStreamId, std::move(request), StreamEvents{},
                                      static_cast<int64_t>(proxyControl_.peerSettings.initialWindowSize),
                                      streamRecvLimit_, false);
                it->second.headersSent = true;
                lastProcessedStreamId_ = kStreamId;

                if (auto pushed = pushResponse(std::move(req)); !pushed)
                {
                    onParseError("HandlerOutboundHttp2: failed to queue proxy CONNECT");
                    return;
                }
                step_ = Step::RECEIVE_RESPONSE;
                setStage(OutboundStage::CONNECTING);
                return;
            }

            if (step_ != Step::RECEIVE_RESPONSE && step_ != Step::DONE)
            {
                return;
            }

            while (requestBytes() >= frame::kHeaderBytes)
            {
                auto frameRes = frameDecoder_.nextView(requestBuffer_);
                if (!frameRes.has_value())
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                    "HandlerOutboundHttp2: invalid HTTP/2 frame in proxy mode");
                    return;
                }
                if (!frameRes->has_value())
                {
                    return;
                }

                const auto &f = **frameRes;
                if (headerBlockParser_.awaitingContinuation())
                {
                    auto cont = headerBlockParser_.continueWith(f);
                    if (!cont)
                    {
                        const std::string msg(cont.error().reason);
                        protocolFailure(cont.error().code, msg.c_str());
                        return;
                    }
                    if (!cont->has_value())
                    {
                        continue;
                    }
                    if (!processProxyHeaderBlock(**cont))
                    {
                        headerBlockParser_.releaseCompletedBlock();
                        return;
                    }
                    headerBlockParser_.releaseCompletedBlock();
                    if (step_ == Step::DONE)
                    {
                        return;
                    }
                    continue;
                }

                if (http2::ProxyControlState::isControlFrame(f.type))
                {
                    auto res = proxyControl_.handleControlFrame(f);
                    goawayReceived_ = proxyControl_.goawayReceived;
                    if (!res.wire.empty())
                    {
                        if (auto pushed = pushResponse(std::move(res.wire)); !pushed)
                        {
                            onParseError("HandlerOutboundHttp2: failed to queue proxy control frame");
                            return;
                        }
                    }
                    switch (res.action)
                    {
                    case http2::ProxyControlState::ControlAction::CONTINUE:
                        break;
                    case http2::ProxyControlState::ControlAction::STREAM_RESET:
                        onParseError("HandlerOutboundHttp2: proxy stream reset by upstream");
                        return;
                    case http2::ProxyControlState::ControlAction::GOAWAY_REFUSED:
                        onParseError("HandlerOutboundHttp2: upstream HTTP/2 proxy sent GOAWAY");
                        return;
                    case http2::ProxyControlState::ControlAction::FATAL:
                        protocolFailure(res.error.code, res.error.reason);
                        return;
                    }
                }
                else if (f.type == FRAME_TYPE::HEADERS && f.streamId == kStreamId && step_ == Step::RECEIVE_RESPONSE)
                {
                    auto began = headerBlockParser_.begin(f);
                    if (!began)
                    {
                        const std::string msg(began.error().reason);
                        protocolFailure(began.error().code, msg.c_str());
                        return;
                    }
                    if (!began->has_value())
                    {
                        continue;
                    }
                    if (!processProxyHeaderBlock(**began))
                    {
                        headerBlockParser_.releaseCompletedBlock();
                        return;
                    }
                    headerBlockParser_.releaseCompletedBlock();
                    if (step_ == Step::DONE)
                    {
                        return;
                    }
                }
            }
        }

        [[nodiscard]] bool processProxyHeaderBlock(const http2::HeaderBlock &block)
        {
            if (block.streamId != kStreamId)
            {
                return true;
            }
            auto decRes = hpackDecoder_.decode(block.block);
            if (!decRes.has_value())
            {
                const bool tooLarge = decRes.error() == http2::HPACK_ERROR::HEADER_LIST_TOO_LARGE;
                protocolFailure(tooLarge ? http2::STREAM_ERROR::ENHANCE_YOUR_CALM
                                         : http2::STREAM_ERROR::COMPRESSION_ERROR,
                                tooLarge ? "HandlerOutboundHttp2: proxy response header list exceeds limit"
                                         : "HandlerOutboundHttp2: HPACK decode error in proxy response");
                return false;
            }

            auto response = http::responseFromHeaderBlock(*decRes);
            if (!response)
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                "HandlerOutboundHttp2: proxy response missing valid :status");
                return false;
            }
            if (response->statusCode == 407)
            {
                onParseError("HandlerOutboundHttp2: proxy authentication required (407)");
                return false;
            }
            if (response->statusCode != 200)
            {
                onParseError("HandlerOutboundHttp2: CONNECT rejected by upstream HTTP/2 proxy");
                return false;
            }

            step_ = Step::DONE;
            setStage(OutboundStage::STREAMING);
            return true;
        }
    };

} // namespace mynet::handler
