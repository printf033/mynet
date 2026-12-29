#pragma once

/**
 * @file http2/inbound.hpp
 * @brief HTTP/2 入站处理与连接级多路复用。
 *
 * 帧解码、首部块解析、响应序列化和每流响应适配由本处理器统一协调。
 */

#include "../encoding.hpp"
#include "config/log.hpp"
#include "connection.hpp"
#include "control.hpp"
#include "frame.hpp"
#include "hpack.hpp"
#include "http/message.hpp"
#include "objectPool.hpp"
#include "parser.hpp"
#include "protocol.hpp"
#include "requestBuffer.hpp"
#include "serializer.hpp"
#include "stream.hpp"
#include "streamTable.hpp"
#include <algorithm>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::handler
{

    /**
     * @class HandlerInboundHttp2
     * @brief HTTP/2 连接级多路复用器：将单一字节流解复用为多个独立逻辑交互流。
     *
     * 实现 HandlerConnection 契约概念，可直接作为连接的协议处理器。
     * 负责连接控制帧、流准入、流控窗口和请求/响应生命周期协调。
     *
     * 与 HTTP/1 方向处理器及 HandlerInboundHttp3（HTTP/3，模板）保持协议版本区分。
     *
     * @tparam StreamHandler 每条独立流所实例化的协议处理器类型。
     */
    template <typename StreamHandler = Handler>
        requires MandatoryMethodConnection<StreamHandler>
    class HandlerInboundHttp2 : public Handler
    {
    public:
        using Stream = StreamHandler;
        using RequestCallback = std::function<void(http::IncomingRequest)>;
        using RequestHandler = RequestCallback;
        using ResponseContext = ::mynet::http2::ResponseContext<HandlerInboundHttp2<StreamHandler>>;
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

        /// @brief RFC 9113 Section 3.4 客户端连接前言（连接的第一段 24 字节）
        static constexpr std::string_view kClientPreface = http2::Http2Parser::kClientPreface;

        HandlerInboundHttp2() noexcept = default;
        explicit HandlerInboundHttp2(RequestCallback requestHandler)
            : serverMode_(true)
        {
            setRequestHandler(std::move(requestHandler));
        }
        ~HandlerInboundHttp2() noexcept override
        {
            streams_.clear(
                [this]([[maybe_unused]] uint32_t id,
                       http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
                {
                    slot.invalidateResponse();
                    if (slot.handler != nullptr)
                    {
                        streamPool_.release(slot.handler);
                    }
                });
        }
        HandlerInboundHttp2(const HandlerInboundHttp2 &) =
            delete; // an http2 multiplexer owns the stream table and the frames bound to it
        HandlerInboundHttp2 &operator=(const HandlerInboundHttp2 &) =
            delete; // an http2 multiplexer owns the stream table and the frames bound to it
        HandlerInboundHttp2(HandlerInboundHttp2 &&) =
            delete; // an http2 multiplexer owns the stream table and the frames bound to it
        HandlerInboundHttp2 &operator=(HandlerInboundHttp2 &&) =
            delete; // an http2 multiplexer owns the stream table and the frames bound to it

        /**
         * @brief 设置允许的最大并发活跃流数量。
         * @param n 最大并发流数量。
         */
        inline void setMaxConcurrentStreams(size_t n)
        {
            maxStreams_ = n == 0 ? 1 : n;
            if (streams_.size() == 0)
            {
                if (auto poolRes = streamPool_.init(maxStreams_); !poolRes) [[unlikely]]
                {
                    // 池不可用时 ensureStreamPool/acquire 侧自然降级，不影响已建立的流
                    LOG_ERROR(
                        "HandlerInboundHttp2::setMaxConcurrentStreams: initialising stream pool ({} slots) failed",
                        maxStreams_);
                }
                if (auto tableRes = streams_.init(maxStreams_); !tableRes) [[unlikely]]
                {
                    LOG_ERROR(
                        "HandlerInboundHttp2::setMaxConcurrentStreams: initialising stream table ({} slots) failed",
                        maxStreams_);
                }
            }
        }

        [[nodiscard]] inline size_t maxConcurrentStreams() const noexcept { return maxStreams_; }

        [[nodiscard]] inline size_t openStreams() const noexcept { return streams_.size(); }

        inline void setRequestHandler(RequestCallback callback)
        {
            serverMode_ = static_cast<bool>(callback);
            requestCallback_ = std::move(callback);
        }

        void setAuthenticator(AuthCallback callback) noexcept
        {
            authCallback_ = std::move(callback);
            if (!requestCallback_)
            {
                serverMode_ = false;
            }
        }

        void setProxyMode() noexcept { serverMode_ = false; }

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

        /**
         * @brief 设置连接级与活跃流的请求解析缓冲上限
         * @param n 缓冲上限字节数
         */
        inline void setMaxRequestBytes(size_t n) noexcept
        {
            Handler::setMaxRequestBytes(n);
            if (!streams_.ready())
            {
                return;
            }
            for (size_t i = 0; i < streams_.capacity(); ++i)
            {
                if (streams_.keyAt(i) != 0)
                {
                    const http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot =
                        streams_.slotAt(i);
                    if (slot != nullptr && slot->handler != nullptr)
                    {
                        slot->handler->setMaxRequestBytes(n);
                    }
                }
            }
        }

        /**
         * @brief 取得当前所有活跃流上未消费的请求数据量总和（字节）
         */
        [[nodiscard]] inline size_t aggregateStreamRequestBytes() const noexcept
        {
            if (!streams_.ready())
            {
                return 0;
            }
            size_t total = 0;
            for (size_t i = 0; i < streams_.capacity(); ++i)
            {
                if (streams_.keyAt(i) != 0)
                {
                    const http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot =
                        streams_.slotAt(i);
                    if (slot != nullptr && slot->handler != nullptr)
                    {
                        total += slot->handler->requestBytes();
                    }
                }
            }
            return total;
        }

        /**
         * @brief 是否还有因出站背压而未解码的字节
         *
         * 只有"上一轮确实是被背压截断"才为 true；单纯的不完整帧不算，否则连接层
         * 会在同一份数据上空转。
         */
        [[nodiscard]] inline bool needsHandle() const noexcept
        {
            // 三种情况都要再驱动一次：还有未推出的出站帧（flushOut 曾因队列满失败，
            // 例如收尾的 END_STREAM 帧）、有流因队列满而停在半路、或还有因背压而
            // 未解码的入站帧。漏掉第二种会让剩余响应体永久滞留：入站已解完、出站
            // 队列已空，却再没有人去泵那条流。
            return !outScratch_.empty() || pumpStalled_ || (pendingDecode_ && requestBuffer_.readableBytes() > 0);
        }

        [[nodiscard]] inline size_t streamPoolCapacity() const noexcept { return streamPool_.capacity(); }

        [[nodiscard]] inline uint32_t lastPeerStreamId() const noexcept { return lastPeerStreamId_; }

        [[nodiscard]] inline uint32_t connectionSendWindow() const noexcept
        {
            return connSendWindow_ < 0 ? 0u : static_cast<uint32_t>(connSendWindow_);
        }

        [[nodiscard]] inline bool goawayReceived() const noexcept { return goawayReceived_; }

        /**
         * @brief 重置多路复用器状态，回收对象池中的所有流。
         */
        void reset() noexcept override
        {
            Handler::reset();
            proxyStep_ = ProxyStep::PREFACE;
            proxyParser_.reset();
            proxyHeaderParser_.reset();
            proxyHpackDecoder_.reset();
            proxyControl_.reset(true, 1, http2::settings::kDefaultMaxStreams);
            streams_.clear(
                [this]([[maybe_unused]] const uint32_t id,
                       http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
                {
                    slot.invalidateResponse();
                    if (slot.handler != nullptr)
                    {
                        streamPool_.release(slot.handler);
                    }
                });
            ensureStreamPool();
            // 发送窗口是对端给我们的额度：connection 级窗口在 RFC 9113 里只受
            // WINDOW_UPDATE 影响，SETTINGS_INITIAL_WINDOW_SIZE 只作用于 stream 级。
            // 因此这里必须回到协议默认值，绝不能用本端接收窗口配置。
            connSendWindow_ = static_cast<int64_t>(http2::settings::kInitialWindowSize);
            connRecvWindow_ = connRecvLimit_;
            // 流级发送窗口的基准同样属于对端状态：连接对象来自对象池，会跨连接复用，
            // 漏复位会把上一条连接对端宣告的 INITIAL_WINDOW_SIZE 带到新连接上。
            peerSettings_.reset(static_cast<uint32_t>(maxStreams_));
            lastPeerStreamId_ = 0;
            flood_.reset();
            settingsSent_ = false;
            goawayReceived_ = false;
            pendingDecode_ = false;
            pumpStalled_ = false;
            pumpedBytes_ = 0;
            parser_.reset();
            recvMaxFrameSize_ = frame::kDefaultMaxFrameSize;
            parser_.setMaxFrameSize(recvMaxFrameSize_);
            hpackDecoder_.reset();
            hpackEncoder_.reset();
            applyHeaderListLimit();
            outScratch_.clear();
        }

        void onConnect(int fd) noexcept override
        {
            Handler::onConnect(fd);
            applyHttp2Config();
        }

        /**
         * @brief 从 http2 与 connection 配置段刷新本连接的流并发、窗口与请求缓冲上限。
         *
         * 必须在每个新连接上调用（而不是只在构造时读一次），这样 reloadConfig()
         * 之后建立的新连接立刻采用新值——这正是 http2 与 connection 段被归类为"热"的依据。
         */
        inline void applyHttp2Config() noexcept
        {
            const Http2Config &cfg = getHttp2Config();
            setMaxConcurrentStreams(cfg.maxConcurrentStreams);
            setMaxRequestBytes(getConnectionConfig().maxRequestBytes);
            // SETTINGS_MAX_FRAME_SIZE 只约束本端愿意接收的帧（对端据此分片），
            // 协议下限是 16384，配置值低于它会让合规对端被误判为超长帧。
            recvMaxFrameSize_ = std::clamp(static_cast<uint32_t>(cfg.maxFrameSize), frame::kDefaultMaxFrameSize,
                                           static_cast<uint32_t>(0x00ffffffu));
            parser_.setMaxFrameSize(recvMaxFrameSize_);
            initialWindow_ = cfg.initialWindowSize;
            // 连接级接收窗口的下限是协议默认 65535：SETTINGS 只能改 stream 级，
            // 而连接级窗口无法被"缩小"——对端始终按 65535 起算。若本端记账值比
            // 65535 小，就会出现"我们以为对端只能发这么多"的假象，也让回补阈值
            // 算错。真正限制并发注入量的是 stream 级窗口（由 SETTINGS 宣告）。
            connRecvLimit_ = std::max<uint32_t>(http2::settings::kInitialWindowSize, static_cast<uint32_t>(initialWindow_));
            // stream 级同理：SETTINGS_INITIAL_WINDOW_SIZE 允许调小，但只在对端
            // **收到并处理我们的 SETTINGS 之后**生效。在此之前对端仍按协议默认
            // 65535 发送，所以本地记账下限也必须是 65535，否则会把合规对端
            // 判成 FLOW_CONTROL_ERROR。
            streamRecvLimit_ = connRecvLimit_;
            // 对端实际可注入的额度是 SETTINGS 宣告值（可以小于 65535）。回补判据必须
            // 按它计算：若仍用 streamRecvLimit_/2，宣告 16 KiB 时对端发满 16 KiB 后
            // 本端 recvWindow 仍高于阈值、永不回补，上传就此永久挂住。
            streamCreditUnit_ = std::max<uint32_t>(1u, static_cast<uint32_t>(initialWindow_));
            connSendWindow_ = static_cast<int64_t>(http2::settings::kInitialWindowSize);
            connRecvWindow_ = connRecvLimit_;
            applyHeaderListLimit();
        }

        inline void applyHeaderListLimit() noexcept
        {
            const auto &cfg = getHttp2Config();
            const uint32_t tableLimit = static_cast<uint32_t>(
                std::min<size_t>(cfg.headerTableSize, std::numeric_limits<uint32_t>::max()));
            hpackDecoder_.setMaxHeaderListSize(cfg.maxHeaderListSize);
            hpackDecoder_.setMaxTableSize(tableLimit);
            proxyHpackDecoder_.setMaxHeaderListSize(cfg.maxHeaderListSize);
            proxyHpackDecoder_.setMaxTableSize(tableLimit);
        }

        /**
         * @brief 向指定流发送 DATA 数据（复用流处理器的响应队列与连接层写通道）
         *
         * @param streamId 目标流 ID
         * @param data 数据载荷
         * @param endStream 是否在数据发完后关闭流的输出端
         * @return 是否成功推入流响应队列
         */
        [[nodiscard]] inline http::WriteStatus sendDataStatus(uint32_t streamId, std::string_view data,
                                                              bool endStream = false)
        {
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = streams_.find(streamId);
            if (slot == nullptr || slot->handler == nullptr) [[unlikely]]
            {
                return http::WriteStatus::CLOSED;
            }
            if (!data.empty())
            {
                if (slot->localEnded) [[unlikely]]
                {
                    return http::WriteStatus::CLOSED;
                }
                if (auto pushed = slot->handler->pushResponse(data); !pushed) [[unlikely]]
                {
                    return pushed.error() == ERR::QUEUE_FULL ? http::WriteStatus::WOULD_BLOCK
                                                             : http::WriteStatus::CLOSED;
                }
            }
            if (endStream)
            {
                // remoteEnded 专指"对端已结束发送"。本端结束发送是 half-closed(local)，
                // 两者混用会让 pumpStream 在响应排空时立刻关闭流，随后对端迟到的
                // END_STREAM 又会回调到已回收的流槽位上。
                slot->localEnded = true;
            }
            pumpStream(streamId, *slot);
            flushAsyncWrite();
            return http::WriteStatus::OK;
        }

        inline bool sendData(uint32_t streamId, std::string_view data, bool endStream = false)
        {
            return sendDataStatus(streamId, data, endStream) == http::WriteStatus::OK;
        }

        inline void dispatchStreamReadReady(std::function<void()> callback)
        {
            if (!callback)
            {
                return;
            }
            auto post = loopSchedulerPost();
            if (post)
            {
                post(std::move(callback));
            }
            else
            {
                callback();
            }
        }

        inline void closeStreamChannel(uint32_t streamId)
        {
            if (stream(streamId) == nullptr)
            {
                return;
            }
            sendResetStream(streamId, http2::STREAM_ERROR::CANCEL);
            closeStream(streamId);
            flushAsyncWrite();
        }

        /**
         * @brief 向指定流发送 HEADERS 帧（直接复用 Connection 的响应队列与帧通道）
         *
         * @param streamId 目标流 ID
         * @param headerBlock 编码后的首部块载荷
         * @param endStream 是否同时终结当前流
         * @return 是否成功构造并推入帧
         */
        inline bool sendHeaders(uint32_t streamId, std::string_view headerBlock, bool endStream = false)
        {
            if (stream(streamId) == nullptr) [[unlikely]]
            {
                return false;
            }
            http2::ResponseSerializer::appendHeaderBlock(outScratch_, streamId, headerBlock, endStream,
                                                         peerSettings_.maxFrameSize);
            (void)flushOut();
            flushAsyncWrite();
            return true;
        }

        inline bool sendResponseHead(uint32_t streamId, const http::ResponseHead &response)
        {
            if (response.statusCode < 100 || response.statusCode > 599)
            {
                return false;
            }
            const auto headers = http::responseToHeaderBlock(response);
            size_t listBytes = 0;
            for (const auto &header : headers)
            {
                listBytes += header.name.size() + header.value.size() + http2::hpack::kEntryOverhead;
            }
            if (listBytes > peerSettings_.maxHeaderListSize) [[unlikely]]
            {
                LOG_WARN("HandlerInboundHttp2: response header list for stream {} ({} bytes) exceeds the peer limit {}",
                         streamId, listBytes, peerSettings_.maxHeaderListSize);
                sendResetStream(streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                closeStream(streamId);
                return false;
            }
            return sendHeaders(streamId, http2::HpackEncoder::encode(headers), false);
        }

        // ---- 协议前端可重写的钩子函数 ----

        /**
         * @brief 新流开启时调用的钩子。
         * @param id 流标识符。
         */
        virtual void onStreamOpen([[maybe_unused]] uint32_t id) noexcept {}

        /**
         * @brief 流的首部到达时调用的钩子。
         * @param id 流标识符。
         * @param block 未解析的首部载荷块。
         */
        virtual void onStreamHeaders([[maybe_unused]] uint32_t id, [[maybe_unused]] std::string_view block) noexcept {}

        /**
         * @brief Shared semantic request-head hook; DATA remains delivered incrementally per stream.
         */
        virtual void onHttpRequestHeaders([[maybe_unused]] uint32_t id,
                                          [[maybe_unused]] const http::Request &request) noexcept
        {
        }

        /**
         * @brief 流的 trailers 到达时调用的钩子（尾部首部，必然伴随 END_STREAM）。
         * @param id 流标识符。
         * @param headers 解码后的尾部首部字段。
         */
        virtual void onStreamTrailers([[maybe_unused]] uint32_t id,
                                      [[maybe_unused]] const std::vector<http2::Header> &headers) noexcept
        {
        }

        /**
         * @brief 对端在本流上发送 END_STREAM 时调用的钩子（请求体已完整到达）。
         * @param id 流标识符。
         */
        virtual void onStreamEnd([[maybe_unused]] uint32_t id) noexcept {}

        /**
         * @brief 流的 DATA 载荷到达时调用的钩子。
         * @param id 流标识符。
         * @param bytes 载荷数据切片。
         */
        virtual void onStreamData([[maybe_unused]] uint32_t id, [[maybe_unused]] std::string_view bytes) noexcept {}

        /**
         * @brief 流终止或关闭时调用的钩子。
         * @param id 流标识符。
         */
        virtual void onStreamClose([[maybe_unused]] uint32_t id) noexcept {}

        /**
         * @brief 发生不可恢复的协议错误时调用的钩子。
         * @param code 协议错误码。
         * @param why 错误原因描述。
         */
        virtual void onProtocolError([[maybe_unused]] http2::STREAM_ERROR code,
                                     [[maybe_unused]] std::string_view why) noexcept
        {
        }

        /**
         * @brief 逐帧解析到达的请求字节流并进行分发。
         */
        void handle() override
        {
            if (!serverMode_)
            {
                handleProxy();
                return;
            }
            ensureStreamPool();
            if (!settingsSent_) [[unlikely]]
            {
                sendSettings();
            }
            // 客户端连接前言是连接上的第一段字节：不消费它，帧解码器会把 "PRI "
            // 读成 5 MiB 的载荷长度并直接判 FRAME_TOO_LARGE，任何真实客户端都连不上。
            auto prefaceResult = parser_.consumePreface(requestBuffer_);
            if (!prefaceResult) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, prefaceResult.error());
                return;
            }
            if (!*prefaceResult)
            {
                return;
            }
            while (true)
            {
                if (closeAfterResponse_) [[unlikely]]
                {
                    // 已判定终止：残余字节不再驱动协议状态，但 GOAWAY 若曾因响应
                    // 队列满而滞留在 outScratch_ 中，仍要尽力推出。
                    (void)flushOut();
                    return;
                }
                // 出站背压：连接层的 collectResponses() 只在 handle() 返回后搬运一次，
                // 所以这里必须在响应队列压满前停下，剩余帧留在 requestBuffer_ 中由下一轮
                // 继续解码。否则一轮里解出的 WINDOW_UPDATE 会被放大成数倍 DATA 帧，
                // 把队列压爆——而 mux 帧是不可丢弃的。
                if (!outScratch_.empty() && !flushOut()) [[unlikely]]
                {
                    pendingDecode_ = true;
                    return;
                }
                // 上一轮因响应队列压满而停泵的流：队列已被连接层搬空，继续发。
                if (pumpStalled_) [[unlikely]]
                {
                    pumpStalled_ = false;
                    pumpAll();
                }
                if (responseCount() >= responseCapacity()) [[unlikely]]
                {
                    pendingDecode_ = true;
                    return;
                }

                std::expected<std::optional<FrameView>, FRAME_ERROR> parsed = parser_.nextFrame(requestBuffer_);
                if (!parsed) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, toString(parsed.error()));
                    return;
                }
                if (!parsed->has_value())
                {
                    pendingDecode_ = false;
                    requestBuffer_.maybeCompact();
                    return; // 帧不完整，等待后续更多网络数据到达
                }
                handleFrame(parsed->value());
                if (closeAfterResponse_) [[unlikely]]
                {
                    return;
                }
            }
        }

    protected:
        /**
         * @brief 消费并校验客户端连接前言
         *
         * @return true 表示前言已完整消费（或此前已消费）；false 表示数据不足，需等待更多字节。
         *         前言内容不匹配时触发连接级 PROTOCOL_ERROR 并返回 false。
         */
        inline void ensureStreamPool()
        {
            if (streamPool_.capacity() == 0 || !streams_.ready()) [[unlikely]]
            {
                if (streamPool_.capacity() == 0)
                {
                    if (auto poolRes = streamPool_.init(maxStreams_); !poolRes) [[unlikely]]
                    {
                        // noexcept 链上不能抛：池保持不可用，acquire() 返回 nullptr 自然降级
                        LOG_ERROR("HandlerInboundHttp2::ensureStreamPool: initialising stream pool ({} slots) failed",
                                  maxStreams_);
                    }
                }
                if (!streams_.ready())
                {
                    if (auto tableRes = streams_.init(maxStreams_); !tableRes) [[unlikely]]
                    {
                        // 表不可用时 open() 返回 nullptr，openStream 侧以 REFUSED_STREAM 自然降级
                        LOG_ERROR("HandlerInboundHttp2::ensureStreamPool: initialising stream table ({} slots) failed",
                                  maxStreams_);
                    }
                }
            }
        }

        // ---- 帧分发处理 ----

        inline void handleFrame(const FrameView &frame)
        {
            LOG_DEBUG("HandlerInboundHttp2: frame type {} flags {} on stream {} ({} payload byte(s))",
                      std::to_underlying(frame.type), frame.flags, frame.streamId, frame.payload.size());
            // RFC 9113 §6.2：首部块一旦开始分片，只能由同一流的 CONTINUATION 续接，
            // 期间连接上不得出现任何其他帧。这条规则同时是 CVE-2024-27983 的防线：
            // 攻击者无法用廉价帧打断/重置首部累积状态。
            if (parser_.awaitingContinuation()) [[unlikely]]
            {
                handleContinuation(frame);
                return;
            }
            switch (frame.type)
            {
            case FRAME_TYPE::HEADERS:
                handleHeaders(frame);
                break;
            case FRAME_TYPE::DATA:
                handleData(frame);
                break;
            case FRAME_TYPE::SETTINGS:
                handleSettings(frame);
                break;
            case FRAME_TYPE::PING:
                handlePing(frame);
                break;
            case FRAME_TYPE::WINDOW_UPDATE:
                handleWindowUpdate(frame);
                break;
            case FRAME_TYPE::RESET:
                handleReset(frame);
                break;
            case FRAME_TYPE::GOAWAY:
                handleGoaway(frame);
                break;
            case FRAME_TYPE::PRIORITY:
                if (frame.streamId == 0) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "PRIORITY on the connection stream");
                    break;
                }
                if (frame.payload.size() != 5) [[unlikely]]
                {
                    sendResetStream(frame.streamId, http2::STREAM_ERROR::FRAME_SIZE_ERROR);
                    break;
                }
                // CVE-2019-9513 Priority Flood 防御
                if (!flood_.onPriority()) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                    "excessive PRIORITY frames (priority flood)");
                    break;
                }
                break;
            case FRAME_TYPE::PUSH_PROMISE:
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                "PUSH_PROMISE arrived on a server-side connection");
                break;
            case FRAME_TYPE::CONTINUATION:
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "unexpected CONTINUATION frame");
                break;
            }
        }

        inline void handleHeaders(const FrameView &frame) { handleHeaderBlockResult(parser_.beginHeaders(frame)); }

        inline void handleContinuation(const FrameView &frame)
        {
            handleHeaderBlockResult(parser_.continueHeaders(frame));
        }

        inline void handleHeaderBlockResult(http2::HeaderBlockParser::Result result)
        {
            if (!result) [[unlikely]]
            {
                protocolFailure(result.error().code, result.error().reason);
                return;
            }
            if (!result->has_value())
            {
                return;
            }

            const http2::HeaderBlock &block = **result;
            this->completeHeaderBlock(block.streamId, block.block, block.endStream);
            parser_.releaseCompletedBlock();
        }

        inline void completeHeaderBlock(uint32_t id, std::string_view block, bool endStream)
        {
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = stream(id);
            if (slot == nullptr && id <= lastPeerStreamId_) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "a stream identifier that does not increase");
                return;
            }

            auto decoded = hpackDecoder_.decode(block);
            if (!decoded) [[unlikely]]
            {
                if (decoded.error() == http2::HPACK_ERROR::HEADER_LIST_TOO_LARGE)
                {
                    lastPeerStreamId_ = std::max(lastPeerStreamId_, id);
                    sendResetStream(id, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                    closeStream(id);
                    return;
                }
                protocolFailure(http2::STREAM_ERROR::COMPRESSION_ERROR, http2::toString(decoded.error()));
                return;
            }

            lastPeerStreamId_ = std::max(lastPeerStreamId_, id);
            if (slot == nullptr)
            {
                if (goawayReceived_) [[unlikely]]
                {
                    LOG_WARN("HandlerInboundHttp2: refusing a new stream after GOAWAY from the peer");
                    sendResetStream(id, http2::STREAM_ERROR::REFUSED_STREAM);
                    return;
                }
                slot = openStream(id);
                if (slot == nullptr) [[unlikely]]
                {
                    sendResetStream(id, http2::STREAM_ERROR::REFUSED_STREAM);
                    return;
                }
            }
            else if (slot->remoteEnded) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "HEADERS after END_STREAM on the same stream");
                return;
            }

            if (slot->headersReceived) [[unlikely]]
            {
                if (!endStream) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "a second HEADERS frame without END_STREAM");
                    return;
                }
                onStreamHeaders(id, block);
                onStreamTrailers(id, *decoded);
                if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(id);
                    again != nullptr)
                {
                    if (requestCallback_)
                    {
                        if (again->requestPaused || !again->requestEventsRegistered)
                        {
                            for (const auto &hdr : *decoded)
                            {
                                again->requestPendingTrailers.push_back(hdr);
                            }
                            deferRequestEndStream(id, *again);
                            return;
                        }
                        if (auto onTrailers = again->requestEvents.onTrailers; onTrailers)
                        {
                            onTrailers(*decoded);
                            again = stream(id);
                            if (again == nullptr)
                            {
                                return;
                            }
                            if (again->requestPaused || !again->requestEventsRegistered)
                            {
                                deferRequestEndStream(id, *again);
                                return;
                            }
                        }
                    }
                    endRemoteSide(id, *again);
                }
                return;
            }

            slot->headersReceived = true;
            onStreamHeaders(id, block);
            slot->request = http::requestFromHeaderBlock(2, *decoded);
            onHttpRequestHeaders(id, slot->request);
            if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(id);
                again != nullptr && requestCallback_ && !again->localEnded && !again->responseContext)
            {
                startRequestStream(id, *again);
            }
            if (endStream)
            {
                if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(id);
                    again != nullptr)
                {
                    if (requestCallback_ && (again->requestPaused || !again->requestEventsRegistered))
                    {
                        deferRequestEndStream(id, *again);
                    }
                    else
                    {
                        endRemoteSide(id, *again);
                    }
                }
            }
        }

        inline void handleData(const FrameView &frame)
        {
            if (frame.streamId == 0) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "DATA on the connection stream");
                return;
            }
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = stream(frame.streamId);
            if (slot == nullptr) [[unlikely]]
            {
                if (frame.streamId > lastPeerStreamId_)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "DATA on a stream that was never opened");
                }
                else
                {
                    sendResetStream(frame.streamId, http2::STREAM_ERROR::STREAM_CLOSED);
                }
                return;
            }
            if (slot->remoteEnded) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "DATA after END_STREAM on the same stream");
                return;
            }

            std::string_view bytes;
            if (!unframePayload(frame, bytes)) [[unlikely]]
            {
                return;
            }
            if (bytes.empty() && !frame.hasFlag(FrameFlags::kEndStream))
            {
                // CVE-2019-9518 Empty Frame Flood 防御：连续空 DATA 帧攻击
                if (!flood_.onEmptyData()) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                    "excessive empty non-terminal frames (empty frame flood)");
                    return;
                }
            }
            else
            {
                flood_.onDataActivity();
            }

            // RFC 7540 Section 6.1: 无论是否包含填充，整个 DATA 帧载荷长度（含 pad length 与 padding）
            // 均计入连接级与流级流量控制窗口扣减
            const size_t flowControlBytes = frame.payload.size();
            if (flowControlBytes > connRecvWindow_ || flowControlBytes > slot->recvWindow) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::FLOW_CONTROL_ERROR,
                                "a DATA frame larger than the receive window it counts against");
                return;
            }
            connRecvWindow_ -= static_cast<uint32_t>(flowControlBytes);
            slot->recvWindow -= static_cast<uint32_t>(flowControlBytes);

            // 每流请求缓冲必须自己受限：connection.maxRequestBytes 只作用在连接级
            // handler 上，而 HTTP/2 的请求体驻留在 per-stream 处理器里。像"缓冲到
            // END_STREAM 再回响应"这种实现，若不在这里拦截，单个上传即可吃满内存。
            if (bytes.size() > slot->handler->readCredit()) [[unlikely]]
            {
                LOG_WARN("HandlerInboundHttp2: stream {} exceeded the per-stream request buffer limit", frame.streamId);
                // 本帧已从连接级窗口扣减：拒绝该流时把额度还回去，否则每次超限
                // 都会永久吃掉一段连接级信用（窗口只有 64 KiB，几次就降额）。
                creditConnectionWindow();
                sendResetStream(frame.streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                closeStream(frame.streamId);
                return;
            }

            // 连接级聚合上限：所有活跃流未消费的请求体总和不得超过 connection.maxRequestBytes。
            // 否则 128 条流并发时各自可达单流上限，导致单连接驻留数百 MiB 内存引发 OOM。
            const size_t maxConn = this->maxRequestBytes_;
            const size_t currentAggregate = aggregateStreamRequestBytes();
            const size_t connCredit = currentAggregate >= maxConn ? 0 : maxConn - currentAggregate;
            if (bytes.size() > connCredit) [[unlikely]]
            {
                LOG_WARN(
                    "HandlerInboundHttp2: stream {} exceeded the connection aggregate request buffer limit ({} bytes)",
                    frame.streamId, maxConn);
                creditConnectionWindow();
                sendResetStream(frame.streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                closeStream(frame.streamId);
                return;
            }

            onStreamData(frame.streamId, bytes);
            if (requestCallback_)
            {
                const bool endStream = frame.hasFlag(FrameFlags::kEndStream);
                if (slot->requestPaused || !slot->requestEventsRegistered)
                {
                    if (slot->requestRxBuffer.size() + bytes.size() > this->maxRequestBytes_) [[unlikely]]
                    {
                        LOG_WARN("HandlerInboundHttp2: stream {} paused/unregistered request buffer exceeded limit",
                                 frame.streamId);
                        creditConnectionWindow();
                        sendResetStream(frame.streamId, http2::STREAM_ERROR::ENHANCE_YOUR_CALM);
                        closeStream(frame.streamId);
                        return;
                    }
                    if (!bytes.empty())
                    {
                        slot->requestRxBuffer.append(bytes);
                    }
                    if (endStream)
                    {
                        deferRequestEndStream(frame.streamId, *slot);
                    }
                    else
                    {
                        creditReceiveWindow(frame.streamId, *slot);
                    }
                    return;
                }
                if (!bytes.empty() && slot->requestEvents.onBodyChunk)
                {
                    auto onBody = slot->requestEvents.onBodyChunk;
                    onBody(bytes);
                }
                http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(frame.streamId);
                if (again == nullptr)
                {
                    return;
                }
                if (endStream)
                {
                    if (again->requestPaused || !again->requestEventsRegistered)
                    {
                        deferRequestEndStream(frame.streamId, *again);
                    }
                    else
                    {
                        endRemoteSide(frame.streamId, *again);
                    }
                }
                else
                {
                    creditReceiveWindow(frame.streamId, *again);
                }
                return;
            }
            if constexpr (requires { slot->handler->onData(bytes, frame.hasFlag(FrameFlags::kEndStream)); })
            {
                slot->handler->onData(bytes, frame.hasFlag(FrameFlags::kEndStream));
            }
            else
            {
                if (auto res = slot->handler->appendRequest(bytes.data(), static_cast<ssize_t>(bytes.size())); !res)
                    [[unlikely]]
                {
                    LOG_ERROR("HandlerInboundHttp2: stream {} appendRequest failed: {}", frame.streamId,
                              toString(res.error()));
                    creditConnectionWindow();
                    sendResetStream(frame.streamId, http2::STREAM_ERROR::INTERNAL_ERROR);
                    closeStream(frame.streamId);
                    return;
                }
            }
            slot->handler->handle();
            collectResponses(frame.streamId, *slot);

            if (frame.hasFlag(FrameFlags::kEndStream))
            {
                endRemoteSide(frame.streamId, *slot);
            }
            else if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again =
                         stream(frame.streamId);
                     again != nullptr)
            {
                creditReceiveWindow(frame.streamId, *again);
            }
            // 处理完本帧后再通知，避免回调关闭/回收流时继续使用 slot。
            if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(frame.streamId);
                again != nullptr)
            {
                again->notifyReadReady();
            }
        }

        inline void handleSettings(const FrameView &frame)
        {
            auto parsed = http2::parseSettingsFrame(frame, peerSettings_, true);
            if (!parsed) [[unlikely]]
            {
                protocolFailure(parsed.error().code, parsed.error().reason);
                return;
            }
            if (!parsed->has_value())
            {
                flood_.onSettingsAck();
                return;
            }
            // CVE-2019-9515 Settings Flood 防御：限制对端连续未确认 SETTINGS 激增
            if (!flood_.onSettings()) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                "excessive SETTINGS frames without peer activity (settings flood)");
                return;
            }
            const http2::PeerSettings &next = **parsed;
            const int64_t delta =
                static_cast<int64_t>(next.initialWindowSize) - static_cast<int64_t>(peerSettings_.initialWindowSize);
            if (delta != 0 && !applyDeltaToAllStreams(delta)) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::FLOW_CONTROL_ERROR,
                                "stream send window overflow from SETTINGS");
                return;
            }
            const bool windowChanged = (next.initialWindowSize != peerSettings_.initialWindowSize);
            peerSettings_ = next;
            if (windowChanged)
            {
                pumpAll();
            }
            sendSettingsAck();
        }

        inline void handlePing(const FrameView &frame)
        {
            if (frame.streamId != 0) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "PING on a stream other than zero");
                return;
            }
            if (frame.payload.size() != 8) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "PING payload is not 8 bytes");
                return;
            }
            if (frame.hasFlag(FrameFlags::kAck))
            {
                flood_.onPingAck();
                return;
            }
            // CVE-2019-9512 Ping Flood 防御：单连接连续未排空 PING 突发上限
            if (!flood_.onPing()) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                "excessive PING frames without peer activity (ping flood)");
                return;
            }
            http2::appendPingAck(outScratch_, frame.payload);
            (void)flushOut();
        }

        inline void handleWindowUpdate(const FrameView &frame)
        {
            if (frame.payload.size() != 4) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "WINDOW_UPDATE payload is not 4 bytes");
                return;
            }
            // CVE-2019-9511 / CVE-2019-9513 Window Update Flood 防御：
            // 检测连续快速 WINDOW_UPDATE 风暴，防止频繁重排与迭代开销。
            // 判据是"连续无进展"：真实的大响应下载每来一帧都会推进出站发送，
            // 这类帧在末尾按进展清零；只有窗口在涨、数据发不出去的泛洪才会累积。
            const uint64_t pumpedBefore = pumpedBytes_;
            if (!flood_.onWindowUpdate()) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                "excessive WINDOW_UPDATE frames (window update flood)");
                return;
            }
            const uint32_t increment = frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask;
            if (increment == 0) [[unlikely]]
            {
                if (frame.streamId == 0)
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "a zero connection WINDOW_UPDATE");
                }
                else
                {
                    sendResetStream(frame.streamId, http2::STREAM_ERROR::PROTOCOL_ERROR);
                    if (stream(frame.streamId) != nullptr)
                    {
                        closeStream(frame.streamId);
                    }
                }
                return;
            }
            if (frame.streamId == 0)
            {
                if (connSendWindow_ + static_cast<int64_t>(increment) > static_cast<int64_t>(frame::kStreamIdMask))
                    [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::FLOW_CONTROL_ERROR, "connection flow-control window overflow");
                    return;
                }
                connSendWindow_ += increment;
                pumpAll();
                if (pumpedBytes_ > pumpedBefore)
                {
                    flood_.consecutiveWindowUpdates = 0;
                }
                return;
            }
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = stream(frame.streamId);
            if (slot == nullptr)
            {
                if (frame.streamId > lastPeerStreamId_) [[unlikely]]
                {
                    protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "WINDOW_UPDATE on an idle stream");
                }
                return;
            }
            if (slot->sendWindow + static_cast<int64_t>(increment) > static_cast<int64_t>(frame::kStreamIdMask))
                [[unlikely]]
            {
                sendResetStream(frame.streamId, http2::STREAM_ERROR::FLOW_CONTROL_ERROR);
                closeStream(frame.streamId);
                return;
            }
            slot->sendWindow += increment;
            pumpStream(frame.streamId, *slot);
            if (pumpedBytes_ > pumpedBefore)
            {
                flood_.consecutiveWindowUpdates = 0;
            }
        }

        inline void handleReset(const FrameView &frame)
        {
            if (frame.payload.size() != 4) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "RST_STREAM payload is not 4 bytes");
                return;
            }
            if (frame.streamId == 0) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "RST_STREAM on the connection stream");
                return;
            }
            if (frame.streamId > lastPeerStreamId_) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "RST_STREAM on an idle stream");
                return;
            }
            // CVE-2023-44487 Rapid Reset 防御：
            // 检测连续快速重置风暴（客户端开流后立即发 RST_STREAM），防止 CPU 与对象池耗尽
            if (!flood_.onReset()) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                                "excessive RST_STREAM frames (rapid reset attack)");
                return;
            }
            closeStream(frame.streamId);
        }

        inline void handleGoaway(const FrameView &frame)
        {
            if (frame.streamId != 0) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR, "GOAWAY on a stream other than zero");
                return;
            }
            if (frame.payload.size() < 8) [[unlikely]]
            {
                protocolFailure(http2::STREAM_ERROR::PROTOCOL_ERROR,
                                "GOAWAY payload is shorter than its 8 byte prefix");
                return;
            }
            goawayReceived_ = true;
            const uint32_t lastId = frame::readBigEndian32(frame.payload.data()) & frame::kStreamIdMask;
            const auto code = static_cast<http2::STREAM_ERROR>(frame::readBigEndian32(frame.payload.data() + 4));
            LOG_INFO("HandlerInboundHttp2: peer sent GOAWAY (last stream {}, code {})", lastId,
                     std::to_underlying(code));

            // RFC 7540 Section 6.8:
            // 收到 GOAWAY 后，任何 streamId > lastId 的活跃流均视为未被对端处理，
            // 按照 REFUSED_STREAM 语义关闭并回收流槽位。
            if (streams_.ready())
            {
                std::vector<uint32_t> toClose;
                for (size_t i = 0; i < streams_.capacity(); ++i)
                {
                    const uint32_t id = streams_.keyAt(i);
                    if (id != 0 && id > lastId)
                    {
                        toClose.push_back(id);
                    }
                }
                for (uint32_t id : toClose)
                {
                    closeStream(id);
                }
            }
        }

        inline http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *openStream(uint32_t id)
        {
            StreamHandler *handler = streamPool_.acquire();
            if (handler == nullptr) [[unlikely]]
            {
                LOG_WARN("HandlerInboundHttp2: the stream pool is exhausted at {} streams, refusing stream {}",
                         maxStreams_, id);
                lastPeerStreamId_ = id;
                return nullptr;
            }
            handler->reset();
            handler->setMaxRequestBytes(this->maxRequestBytes_);
            lastPeerStreamId_ = id;
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = streams_.open(id);
            if (slot == nullptr) [[unlikely]]
            {
                // 表不可用或装填因子超限：回滚池租约，按 REFUSED_STREAM 降级
                streamPool_.release(handler);
                LOG_WARN(
                    "HandlerInboundHttp2::openStream: stream table is full at {} active streams, refusing stream {}",
                    streams_.size(), id);
                return nullptr;
            }
            slot->initialize(this, id, handler, static_cast<int64_t>(peerSettings_.initialWindowSize),
                             streamRecvLimit_);
            onStreamOpen(id);
            return slot;
        }

        inline void endRemoteSide(uint32_t id,
                                  http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            slot.remoteEnded = true;
            creditReceiveWindow(id, slot);
            onStreamEnd(id);
            // 应用层可能在 onStreamEnd 中完成响应并关闭本流：此时 slot 引用已失效，
            // 必须重新查表，绝不能继续使用旧引用。
            if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *again = stream(id);
                again != nullptr)
            {
                if (requestCallback_)
                {
                    completeRequestBody(id, *again);
                    again = stream(id);
                    if (again == nullptr)
                    {
                        return;
                    }
                }
                if (again->finalSent)
                {
                    closeStream(id); // 双方都已 END_STREAM，流在此闭合
                    return;
                }
                collectResponses(id, *again);
            }
        }

        inline void closeStream(uint32_t id)
        {
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = streams_.find(id);
            if (slot == nullptr)
            {
                return;
            }
            slot->invalidateResponse();
            if (slot->handler != nullptr)
            {
                streamPool_.release(slot->handler);
            }
            streams_.erase(id);
            onStreamClose(id);
        }

        struct RequestReaderTraits
        {
            static void setEvents(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context,
                                  http::MessageEvents<http::RequestHead> events)
            {
                owner.setRequestReaderEvents(context, std::move(events));
            }
            static void pause(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context)
            {
                owner.pauseRequest(context);
            }
            static void resume(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context)
            {
                owner.resumeRequest(context);
            }
            static void cancel(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context)
            {
                owner.cancelResponse(context);
            }
        };

        inline void startRequestStream(uint32_t id,
                                       http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            if (slot.handler == nullptr)
            {
                return;
            }
            http::RequestHead head = http::requestHeadFromRequest(slot.request);
            auto context = std::make_shared<ResponseContext>();
            context->owner.store(this, std::memory_order_release);
            context->postTask = loopSchedulerPost();
            context->isInLoopThread = loopSchedulerInThread();
            context->streamId = id;
            slot.responseContext = context;
            auto bodyReader = http::MessageReaderAdapter<HandlerInboundHttp2<StreamHandler>, ResponseContext,
                                                         http::RequestHead, RequestReaderTraits>::create(context);
            auto sink = http::MessageSinkAdapter<HandlerInboundHttp2<StreamHandler>, ResponseContext,
                                                 http::ResponseHead, ResponseSinkTraits>::create(context);
            requestCallback_(http::IncomingRequest{
                .head = std::move(head),
                .body = std::move(bodyReader),
                .response = std::move(sink),
            });
        }

        void deferRequestEndStream(uint32_t id,
                                   http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            slot.requestPendingEndStream = true;
            if (!slot.requestPaused && !slot.requestEventsRegistered)
            {
                slot.remoteEnded = true;
            }
            creditReceiveWindow(id, slot);
            if (!slot.requestPaused && !slot.requestEventsRegistered && slot.finalSent)
            {
                closeStream(id);
            }
        }

        void setRequestReaderEvents(ResponseContext &context, http::MessageEvents<http::RequestHead> events)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            if (auto *slot = streams_.find(context.streamId); slot != nullptr && !slot->requestCompleted)
            {
                slot->requestEvents = std::move(events);
                slot->requestEventsRegistered = true;
                if (!slot->requestPaused)
                {
                    flushPendingRequestEvents(context.streamId);
                }
            }
        }

        void pauseRequest(ResponseContext &context)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            if (auto *slot = streams_.find(context.streamId); slot != nullptr)
            {
                slot->requestPaused = true;
            }
        }

        void resumeRequest(ResponseContext &context)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            if (auto *slot = streams_.find(context.streamId); slot != nullptr)
            {
                slot->requestPaused = false;
                flushPendingRequestEvents(context.streamId);
            }
        }

        void flushPendingRequestEvents(uint32_t id)
        {
            auto *slot = streams_.find(id);
            if (slot == nullptr || slot->requestPaused)
            {
                return;
            }
            if (!slot->requestRxBuffer.empty())
            {
                std::string buffered = std::move(slot->requestRxBuffer);
                slot->requestRxBuffer.clear();
                auto onBody = slot->requestEvents.onBodyChunk;
                if (onBody)
                {
                    onBody(buffered);
                    slot = streams_.find(id);
                    if (slot == nullptr || slot->requestPaused)
                    {
                        return;
                    }
                }
            }
            if (!slot->requestPendingTrailers.empty())
            {
                std::vector<http::Header> trailers = std::move(slot->requestPendingTrailers);
                slot->requestPendingTrailers.clear();
                auto onTrailers = slot->requestEvents.onTrailers;
                if (onTrailers)
                {
                    onTrailers(trailers);
                    slot = streams_.find(id);
                    if (slot == nullptr || slot->requestPaused)
                    {
                        return;
                    }
                }
            }
            if (slot->requestPendingEndStream)
            {
                slot->requestPendingEndStream = false;
                if (slot->remoteEnded)
                {
                    completeRequestBody(id, *slot);
                    if (auto *again = streams_.find(id); again != nullptr)
                    {
                        if (again->finalSent)
                        {
                            closeStream(id);
                        }
                        else
                        {
                            collectResponses(id, *again);
                        }
                    }
                }
                else
                {
                    endRemoteSide(id, *slot);
                }
                return;
            }
            if (!slot->readPaused && slot->requestEventsRegistered && streamCreditNeeded(*slot))
            {
                const uint32_t increment = streamRecvLimit_ - slot->recvWindow;
                slot->recvWindow += increment;
                sendWindowUpdate(id, increment);
            }
        }

        void completeRequestBody(uint32_t id,
                                 http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            (void)id;
            if (slot.requestCompleted)
            {
                return;
            }
            slot.requestCompleted = true;
            auto onComplete = slot.requestEvents.onComplete;
            slot.requestEvents = {};
            if (onComplete)
            {
                onComplete();
            }
        }

        [[nodiscard]] bool responseContextActive(const ResponseContext &context) noexcept
        {
            const http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot =
                streams_.find(context.streamId);
            return context.active.load(std::memory_order_acquire) && slot != nullptr &&
                   slot->responseContext.get() == &context;
        }

        struct ResponseSinkTraits
        {
            static void begin(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context,
                              http::ResponseHead head)
            {
                owner.beginResponse(context, std::move(head));
            }
            static http::WriteStatus write(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context,
                                           std::string chunk)
            {
                return owner.writeResponse(context, std::move(chunk));
            }
            static bool finish(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context)
            {
                owner.finishResponse(context);
                return true;
            }
            static void fail(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context, std::string reason)
            {
                owner.failResponse(context, std::move(reason));
            }
            static void cancel(HandlerInboundHttp2<StreamHandler> &owner, ResponseContext &context)
            {
                owner.cancelResponse(context);
            }
        };

        void beginResponse(ResponseContext &context, http::ResponseHead head)
        {
            if (!responseContextActive(context) || head.statusCode < 100 || head.statusCode > 599)
            {
                failResponse(context, "invalid response status");
                return;
            }
            if (!sendResponseHead(context.streamId, head))
            {
                return;
            }
            context.started = true;
        }

        [[nodiscard]] http::WriteStatus writeResponse(ResponseContext &context, std::string chunk)
        {
            if (!responseContextActive(context) || !context.started)
            {
                return http::WriteStatus::CLOSED;
            }
            if (chunk.empty())
            {
                return http::WriteStatus::OK;
            }
            const http::WriteStatus status = sendDataStatus(context.streamId, chunk);
            if (status == http::WriteStatus::CLOSED)
            {
                failResponse(context, "failed to queue response data");
            }
            return status;
        }

        void finishResponse(ResponseContext &context)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            if (!context.started)
            {
                http::ResponseHead head;
                head.statusCode = 500;
                (void)sendResponseHead(context.streamId, head);
            }
            (void)sendData(context.streamId, {}, true);
        }

        void failResponse(ResponseContext &context, std::string reason)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            LOG_WARN("HandlerInboundHttp2: stream {} response failed: {}", context.streamId, reason);
            if (!context.started)
            {
                http::ResponseHead head;
                head.statusCode = 500;
                if (sendResponseHead(context.streamId, head))
                {
                    (void)sendData(context.streamId, {}, true);
                }
            }
            else
            {
                sendResetStream(context.streamId, http2::STREAM_ERROR::CANCEL);
                closeStream(context.streamId);
            }
        }

        void cancelResponse(ResponseContext &context)
        {
            if (!responseContextActive(context))
            {
                return;
            }
            sendResetStream(context.streamId, http2::STREAM_ERROR::CANCEL);
            closeStream(context.streamId);
        }

        // ---- 响应发送路径 ----

        inline void collectResponses(uint32_t id,
                                     http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            pumpStream(id, slot);
        }

        inline void pumpStream(uint32_t id, http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            while (true)
            {
                if (slot.pendingOffset >= slot.pending.size())
                {
                    if (slot.handler != nullptr && slot.handler->hasResponse())
                    {
                        slot.pending = slot.handler->takeResponse();
                        slot.pendingOffset = 0;
                    }
                    else
                    {
                        break;
                    }
                }

                std::string &chunk = slot.pending;
                const size_t chunkRemaining = chunk.size() - slot.pendingOffset;
                const char *chunkData = chunk.data() + slot.pendingOffset;

                if (slot.sendWindow <= 0 || connSendWindow_ <= 0)
                {
                    return;
                }
                const size_t allowed =
                    std::min({chunkRemaining, static_cast<size_t>(slot.sendWindow),
                              static_cast<size_t>(connSendWindow_), static_cast<size_t>(peerSettings_.maxFrameSize)});
                if (allowed == 0)
                {
                    return;
                }
                http2::ResponseSerializer::appendData(outScratch_, id, std::string_view(chunkData, allowed));
                if (!flushOut()) [[unlikely]]
                {
                    // 队列满：本帧已计入 pendingOffset，字节留在 outScratch_ 中，
                    // 由下一轮 flush 推出；本轮停止泵送以免把队列压得更深。
                    slot.sendWindow -= static_cast<int64_t>(allowed);
                    connSendWindow_ -= static_cast<int64_t>(allowed);
                    slot.pendingOffset += static_cast<uint32_t>(allowed);
                    pumpedBytes_ += allowed;
                    pumpStalled_ = true;
                    return;
                }
                slot.sendWindow -= static_cast<int64_t>(allowed);
                connSendWindow_ -= static_cast<int64_t>(allowed);
                slot.pendingOffset += static_cast<uint32_t>(allowed);
                pumpedBytes_ += allowed;
            }
            // 在途块已发尽：若无更多响应块则维持游标等待后续 WINDOW_UPDATE 推进
            if (slot.pendingOffset < slot.pending.size() || (slot.handler != nullptr && slot.handler->hasResponse()))
            {
                return;
            }
            // 出站已排空：若此前因慢读背压暂停了本流接收窗口，在此补发信用恢复。
            // 对端窗口已被本轮注入扣减至低位，需要一次完整增量才能继续发送。
            if (slot.readPaused)
            {
                slot.readPaused = false;
                if (streamCreditNeeded(slot))
                {
                    const uint32_t increment = streamRecvLimit_ - slot.recvWindow;
                    slot.recvWindow += increment;
                    sendWindowUpdate(id, increment);
                }
            }
            if (slot.responseContext && !slot.localEnded)
            {
                return;
            }
            if ((!slot.remoteEnded && !slot.localEnded) || slot.finalSent)
            {
                return;
            }
            http2::ResponseSerializer::appendData(outScratch_, id, {}, true);
            (void)flushOut();
            slot.finalSent = true;
            // 只有对端也已结束发送，流才真正闭合；否则停在 half-closed(local)，
            // 等对端的 END_STREAM（或 RST_STREAM）来收尾。
            if (slot.remoteEnded)
            {
                closeStream(id);
            }
        }

        inline void pumpAll()
        {
            if (!streams_.ready())
            {
                return;
            }
            std::vector<uint32_t> ids;
            ids.reserve(streams_.size());
            for (size_t i = 0; i < streams_.capacity(); ++i)
            {
                const uint32_t id = streams_.keyAt(i);
                if (id != 0)
                {
                    ids.push_back(id);
                }
            }
            std::sort(ids.begin(), ids.end());
            for (uint32_t id : ids)
            {
                if (http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = streams_.find(id);
                    slot != nullptr)
                {
                    pumpStream(id, *slot);
                }
            }
        }

        /**
         * @brief 流级接收信用是否需要回补
         *
         * 以"对端已消耗的额度"为准：对端可用额度是我们 SETTINGS 宣告的窗口
         * （streamCreditUnit_），消耗过半即回补，与本地记账基准 streamRecvLimit_
         * （不低于 65535，用于容纳 SETTINGS 生效前的协议默认发送）无关。
         */
        [[nodiscard]] inline bool streamCreditNeeded(
            const http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot) const noexcept
        {
            return streamRecvLimit_ - slot.recvWindow >= streamCreditUnit_ / 2;
        }

        /**
         * @brief 按阈值回补连接级接收窗口（与具体流无关）
         */
        inline void creditConnectionWindow()
        {
            if (connRecvWindow_ < connRecvLimit_ / 2)
            {
                const uint32_t increment = connRecvLimit_ - connRecvWindow_;
                connRecvWindow_ += increment;
                sendWindowUpdate(0, increment);
            }
        }

        inline void creditReceiveWindow(uint32_t id,
                                        http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> &slot)
        {
            // 慢读背压（对齐 connection.hpp v1/v2 修复模式）：
            // 若该流的出站响应尚未排空（pending 或 handler 队列仍有数据），
            // 暂缓恢复流级接收窗口 —— 对端因窗口耗尽无法继续注入 DATA，
            // 阻止 "零窗口读 + 无限注入" 的响应驻留放大（每流可达
            // responseCapacity × maxRequestBytes，128 流叠加可 OOM）。
            // 连接级窗口始终照常恢复：阻塞它会影响其他健康流。
            // 恢复点在 pumpStream：出站排空后补发 WINDOW_UPDATE。
            if (!slot.readPaused && !slot.requestPaused && (!requestCallback_ || slot.requestEventsRegistered))
            {
                if (streamCreditNeeded(slot))
                {
                    const uint32_t increment = streamRecvLimit_ - slot.recvWindow;
                    slot.recvWindow += increment;
                    sendWindowUpdate(id, increment);
                }
                if (slot.pendingOffset < slot.pending.size() ||
                    (slot.handler != nullptr && slot.handler->hasResponse()))
                {
                    slot.readPaused = true; // 本轮恢复后立刻又积压了出站：下一轮起暂停信用恢复
                }
            }
            if (connRecvWindow_ < connRecvLimit_ / 2)
            {
                const uint32_t increment = connRecvLimit_ - connRecvWindow_;
                connRecvWindow_ += increment;
                sendWindowUpdate(0, increment);
            }
        }

        // ---- 出站帧构建与发送 ----

        inline void sendSettings()
        {
            std::string payload;
            payload.reserve(32);
            http2::appendSetting(payload, http2::settings::kMaxConcurrentStreamsId, static_cast<uint32_t>(maxStreams_));
            http2::appendSetting(payload, http2::settings::kInitialWindowSizeId, static_cast<uint32_t>(initialWindow_));
            http2::appendSetting(payload, http2::settings::kMaxFrameSizeId, recvMaxFrameSize_);
            // 宣告我们能接受的首部列表上限：既是给对端的配额提示，也让"超限"
            // 成为可预期的流级错误，而不是让对方在解到一半时才失败。
            const auto &cfg = getHttp2Config();
            applyHeaderListLimit();
            if (cfg.headerTableSize != http2::hpack::kDefaultDynamicTableSize)
            {
                http2::appendSetting(payload, http2::SETTINGS_ID::HEADER_TABLE_SIZE,
                                     static_cast<uint32_t>(
                                         std::min<size_t>(cfg.headerTableSize, std::numeric_limits<uint32_t>::max())));
            }
            http2::appendSetting(payload, http2::settings::kMaxHeaderListSizeId,
                                 static_cast<uint32_t>(cfg.maxHeaderListSize));
            FrameView frame{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = payload};
            appendFrame(outScratch_, frame);

            // SETTINGS_INITIAL_WINDOW_SIZE 只改变 **stream 级**接收窗口；connection 级
            // 窗口只能靠 WINDOW_UPDATE 提升（RFC 9113 §6.9.2）。配置值大于协议默认
            // 65535 时，必须显式补一条 stream 0 的增量，否则 connRecvWindow_ 与对端
            // 的实际可用额度不一致，声称的大窗口根本不存在。
            if (connRecvLimit_ > http2::settings::kInitialWindowSize)
            {
                const uint32_t increment = static_cast<uint32_t>(connRecvLimit_ - http2::settings::kInitialWindowSize);
                http2::appendWindowUpdate(outScratch_, 0, increment);
            }
            (void)flushOut();
            settingsSent_ = true;
        }

        inline void sendSettingsAck()
        {
            http2::appendSettingsAck(outScratch_);
            (void)flushOut();
        }

        /**
         * @brief 写入一个首部块，按对端 SETTINGS_MAX_FRAME_SIZE 用 CONTINUATION 分片
         *
         * HEADERS 帧的载荷同样受帧上限约束：超过对端宣告值的首部块必须拆成
         * HEADERS + CONTINUATION（END_HEADERS 落在最后一片）。CONTINUATION 必须
         * 紧跟同一流的首部帧，因此本函数一次性把整组帧写入 outScratch_。
         */
        inline void sendWindowUpdate(uint32_t id, uint32_t increment)
        {
            http2::appendWindowUpdate(outScratch_, id, increment);
            (void)flushOut();
        }

        inline void sendResetStream(uint32_t id, http2::STREAM_ERROR code)
        {
            http2::appendResetStream(outScratch_, id, code);
            (void)flushOut();
        }

        inline void protocolFailure(http2::STREAM_ERROR code, std::string_view why)
        {
            if (closeAfterResponse_) [[unlikely]]
            {
                return;
            }
            LOG_ERROR("HandlerInboundHttp2: protocol error on stream {}: {}", lastPeerStreamId_, why);
            http2::appendGoaway(outScratch_, lastPeerStreamId_, code, why);
            (void)flushOut();
            closeAfterResponse_ = true;
            onProtocolError(code, why);
        }

        /**
         * @brief 把累积的出站帧推入连接响应队列并尝试回收 spare_ 缓冲区
         *
         * @return false 表示响应队列已满、字节**保留在 outScratch_ 中**待下一轮重试。
         *         绝不能丢弃：丢一个 DATA 帧就毁掉整条流（对端拿到错误长度或超时），
         *         丢一个控制帧则直接失步。
         */
        [[nodiscard]] inline bool flushOut()
        {
            if (outScratch_.empty()) [[unlikely]]
            {
                return true;
            }
            if (!pushResponse(std::move(outScratch_))) [[unlikely]]
            {
                return false; // push 失败不移动实参，outScratch_ 内容完整保留
            }
            if (spare_.capacity() > 0)
            {
                outScratch_ = std::move(spare_);
            }
            outScratch_.clear();
            return true;
        }

        inline bool unframePayload(const FrameView &frame, std::string_view &out)
        {
            auto body = http2::unframePaddedPayload(frame);
            if (!body) [[unlikely]]
            {
                protocolFailure(body.error().code, body.error().reason);
                return false;
            }
            out = *body;
            return true;
        }

        [[nodiscard]] inline http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *stream(uint32_t id)
        {
            return streams_.find(id);
        }

        /**
         * @brief 取得指定流的上层处理器（供派生协议前端读取该流的已收字节）
         */
        [[nodiscard]] inline StreamHandler *streamHandler(uint32_t id) noexcept
        {
            http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot = stream(id);
            return slot == nullptr ? nullptr : slot->handler;
        }

        /**
         * @brief SETTINGS initial-window 变更的流级窗口平移（两遍：先验证后提交）。
         * @return false 表示存在流会溢出，调用方以 FLOW_CONTROL_ERROR 整体失败。
         */
        inline bool applyDeltaToAllStreams(int64_t delta)
        {
            if (!streams_.ready())
            {
                return true; // 无表即无流，无需平移
            }
            for (size_t i = 0; i < streams_.capacity(); ++i)
            {
                const uint32_t id = streams_.keyAt(i);
                if (id != 0)
                {
                    const http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>> *slot =
                        streams_.slotAt(i);
                    if (slot->sendWindow + delta > static_cast<int64_t>(frame::kStreamIdMask)) [[unlikely]]
                    {
                        return false;
                    }
                }
            }
            for (size_t i = 0; i < streams_.capacity(); ++i)
            {
                const uint32_t id = streams_.keyAt(i);
                if (id != 0)
                {
                    streams_.slotAt(i)->sendWindow += delta;
                }
            }
            return true;
        }

    private:
        enum class ProxyStep : uint8_t
        {
            PREFACE,
            FRAMES,
            STREAMING,
            ERROR
        };

        AuthCallback authCallback_{};
        bool serverMode_{true};
        ProxyStep proxyStep_{ProxyStep::PREFACE};
        http2::Http2Parser proxyParser_{};
        http2::HeaderBlockParser proxyHeaderParser_{};
        http2::HpackDecoder proxyHpackDecoder_{};
        http2::ProxyControlState proxyControl_{};

        void sendProxyGoaway(http2::STREAM_ERROR code, std::string_view debugData = {})
        {
            std::string wire;
            http2::appendGoaway(wire, proxyControl_.activeStreamId, code, debugData);
            [[maybe_unused]] auto _ = pushResponse(std::move(wire));
        }

        void failProxy(http2::STREAM_ERROR code, const char *reason)
        {
            sendProxyGoaway(code, reason != nullptr ? std::string_view(reason) : std::string_view{});
            onParseError(reason);
            proxyStep_ = ProxyStep::ERROR;
            setStage(InboundStage::ERROR);
        }

        [[nodiscard]] bool handleProxyControlFrame(const FrameView &incoming)
        {
            auto res = proxyControl_.handleControlFrame(incoming);
            if (!res.wire.empty())
            {
                if (auto pushed = pushResponse(std::move(res.wire)); !pushed)
                {
                    failProxy(http2::STREAM_ERROR::INTERNAL_ERROR,
                              "HandlerInboundHttp2: failed to queue proxy control frame");
                    return false;
                }
            }
            switch (res.action)
            {
            case http2::ProxyControlState::ControlAction::CONTINUE:
                return true;
            case http2::ProxyControlState::ControlAction::STREAM_RESET:
                onParseError("HandlerInboundHttp2: proxy stream reset by peer");
                proxyStep_ = ProxyStep::ERROR;
                setStage(InboundStage::ERROR);
                return false;
            case http2::ProxyControlState::ControlAction::GOAWAY_REFUSED:
                onParseError("HandlerInboundHttp2: proxy peer sent GOAWAY");
                proxyStep_ = ProxyStep::ERROR;
                setStage(InboundStage::ERROR);
                return false;
            case http2::ProxyControlState::ControlAction::FATAL:
                failProxy(res.error.code, res.error.reason);
                return false;
            }
            return true;
        }

        void sendProxyResponse(uint32_t streamId, int statusCode, std::vector<http::Header> extraHeaders = {})
        {
            http::Response response;
            response.statusCode = statusCode;
            response.headers = std::move(extraHeaders);
            const auto headerFields = http::responseToHeaderBlock(response);
            size_t listBytes = 0;
            for (const auto &header : headerFields)
            {
                listBytes += header.name.size() + header.value.size() + http2::hpack::kEntryOverhead;
            }
            if (listBytes > proxyControl_.peerSettings.maxHeaderListSize)
            {
                failProxy(http2::STREAM_ERROR::ENHANCE_YOUR_CALM,
                          "HandlerInboundHttp2: proxy response header list exceeds peer MAX_HEADER_LIST_SIZE");
                return;
            }
            std::string wire;
            http2::Http2Serializer<http::HTTP_MODE::RESPONSE>::appendHeaderBlock(
                wire, streamId, http2::HpackEncoder::encode(headerFields), false,
                proxyControl_.peerSettings.maxFrameSize);
            if (auto pushed = pushResponse(std::move(wire)); !pushed)
            {
                onParseError("HandlerInboundHttp2: failed to queue proxy response");
            }
        }

        void handleProxy()
        {
            if (proxyStep_ == ProxyStep::PREFACE)
            {
                auto preface = proxyParser_.consumePreface(requestBuffer_);
                if (!preface)
                {
                    onParseError("HandlerInboundHttp2: invalid client preface");
                    proxyStep_ = ProxyStep::ERROR;
                    setStage(InboundStage::ERROR);
                    return;
                }
                if (!*preface)
                {
                    return;
                }
                applyHeaderListLimit();

                std::string settings;
                appendFrame(settings,
                            FrameView{.streamId = 0, .type = FRAME_TYPE::SETTINGS, .flags = 0, .payload = {}});
                if (auto pushed = pushResponse(std::move(settings)); !pushed)
                {
                    onParseError("HandlerInboundHttp2: failed to queue proxy SETTINGS");
                    proxyStep_ = ProxyStep::ERROR;
                    setStage(InboundStage::ERROR);
                    return;
                }
                proxyStep_ = ProxyStep::FRAMES;
            }

            if (proxyStep_ != ProxyStep::FRAMES && proxyStep_ != ProxyStep::STREAMING)
            {
                return;
            }
            while (requestBytes() >= frame::kHeaderBytes)
            {
                auto parsed = proxyParser_.nextFrame(requestBuffer_);
                if (!parsed)
                {
                    failProxy(http2::STREAM_ERROR::PROTOCOL_ERROR, "HandlerInboundHttp2: frame error");
                    return;
                }
                if (!parsed->has_value())
                {
                    return;
                }

                const auto &incoming = **parsed;
                if (proxyHeaderParser_.awaitingContinuation())
                {
                    auto cont = proxyHeaderParser_.continueWith(incoming);
                    if (!cont)
                    {
                        const std::string msg(cont.error().reason);
                        failProxy(cont.error().code, msg.c_str());
                        return;
                    }
                    if (!cont->has_value())
                    {
                        continue;
                    }
                    processProxyHeaderBlock(**cont);
                    proxyHeaderParser_.releaseCompletedBlock();
                    if (proxyStep_ == ProxyStep::STREAMING || proxyStep_ == ProxyStep::ERROR)
                    {
                        return;
                    }
                    continue;
                }

                if (http2::ProxyControlState::isControlFrame(incoming.type))
                {
                    if (!handleProxyControlFrame(incoming))
                    {
                        return;
                    }
                    continue;
                }

                if (proxyStep_ == ProxyStep::STREAMING)
                {
                    continue;
                }

                if (incoming.type != FRAME_TYPE::HEADERS)
                {
                    continue;
                }

                auto began = proxyHeaderParser_.begin(incoming);
                if (!began)
                {
                    const std::string msg(began.error().reason);
                    failProxy(began.error().code, msg.c_str());
                    return;
                }
                if (!began->has_value())
                {
                    continue;
                }
                processProxyHeaderBlock(**began);
                proxyHeaderParser_.releaseCompletedBlock();
                if (proxyStep_ == ProxyStep::STREAMING || proxyStep_ == ProxyStep::ERROR)
                {
                    return;
                }
            }
        }

        void processProxyHeaderBlock(const http2::HeaderBlock &block)
        {
            if (proxyControl_.goawayReceived)
            {
                failProxy(http2::STREAM_ERROR::REFUSED_STREAM,
                          "HandlerInboundHttp2: refusing proxy CONNECT after GOAWAY");
                return;
            }
            proxyControl_.activeStreamId = block.streamId;
            auto decoded = proxyHpackDecoder_.decode(block.block);
            if (!decoded)
            {
                const auto err = decoded.error() == http2::HPACK_ERROR::HEADER_LIST_TOO_LARGE
                                     ? http2::STREAM_ERROR::ENHANCE_YOUR_CALM
                                     : http2::STREAM_ERROR::COMPRESSION_ERROR;
                failProxy(err, decoded.error() == http2::HPACK_ERROR::HEADER_LIST_TOO_LARGE
                                   ? "HandlerInboundHttp2: proxy request header list exceeds limit"
                                   : "HandlerInboundHttp2: HPACK decode error");
                return;
            }
            const auto request = http::requestFromHeaderBlock(2, *decoded);
            if (request.method != "CONNECT" || request.authority.empty())
            {
                sendProxyResponse(proxyControl_.activeStreamId, 405);
                proxyStep_ = ProxyStep::ERROR;
                setStage(InboundStage::ERROR);
                return;
            }

            if (authCallback_)
            {
                bool authorized = false;
                const auto authHeader = http::findHeader(*decoded, "proxy-authorization");
                if (authHeader && authHeader->starts_with("Basic "))
                {
                    std::string credentials;
                    if (encoding::base64Decode(authHeader->substr(6), credentials))
                    {
                        const size_t separator = credentials.find(':');
                        if (separator != std::string::npos)
                        {
                            authorized = authCallback_(std::string_view(credentials).substr(0, separator),
                                                       std::string_view(credentials).substr(separator + 1));
                        }
                    }
                }
                if (!authorized)
                {
                    sendProxyResponse(proxyControl_.activeStreamId, 407,
                                      {{"proxy-authenticate", "Basic realm=\"mynet-h2\""}});
                    proxyStep_ = ProxyStep::ERROR;
                    setStage(InboundStage::ERROR);
                    return;
                }
            }

            auto target = Address::parseHostPort(request.authority, 443);
            if (!target)
            {
                failProxy(http2::STREAM_ERROR::PROTOCOL_ERROR, "HandlerInboundHttp2: malformed authority");
                return;
            }
            setTarget(*target);
            setCommand(http::proxy::kCmdConnect);
            sendProxyResponse(proxyControl_.activeStreamId, 200);
            if (proxyStep_ != ProxyStep::ERROR)
            {
                proxyStep_ = ProxyStep::STREAMING;
                setStage(InboundStage::STREAMING);
            }
        }

    protected:
        ObjectPool<StreamHandler> streamPool_{};
        ::mynet::mux::StreamTable<http2::StreamHttp2<StreamHandler, HandlerInboundHttp2<StreamHandler>>> streams_{};
        RequestCallback requestCallback_{};
        http2::Http2Parser parser_{};
        http2::HpackDecoder hpackDecoder_{};
        http2::HpackEncoder hpackEncoder_{};
        std::string outScratch_{};
        /// 本端宣告的接收帧上限（SETTINGS_MAX_FRAME_SIZE），只约束入站解码。
        uint32_t recvMaxFrameSize_ = frame::kDefaultMaxFrameSize;
        /// 对端宣告的 SETTINGS 参数（MAX_FRAME_SIZE、INITIAL_WINDOW_SIZE、MAX_HEADER_LIST_SIZE 等）。
        http2::PeerSettings peerSettings_{};
        /// 上一轮 handle() 因出站背压提前返回（剩余字节仍在请求缓冲里）
        bool pendingDecode_ = false;
        /// 有流因响应队列压满而停在发送半路（队列腾空后必须再泵一次）
        bool pumpStalled_ = false;
        size_t maxStreams_ = http2::settings::kDefaultMaxStreams;
        size_t initialWindow_ = http2::settings::kInitialWindowSize;
        /// 连接级接收窗口的真值：至少协议默认 65535，可被配置抬高，不可降低。
        uint32_t connRecvLimit_ = http2::settings::kInitialWindowSize;
        /// 流级接收窗口的真值：同样不低于协议默认 65535，理由见 applyHttp2Config。
        uint32_t streamRecvLimit_ = http2::settings::kInitialWindowSize;
        /// 本端 SETTINGS 宣告的流级窗口：对端实际可注入的额度，也是回补判据的基准。
        uint32_t streamCreditUnit_ = http2::settings::kInitialWindowSize;
        int64_t connSendWindow_ = http2::settings::kInitialWindowSize;
        uint32_t connRecvWindow_ = http2::settings::kInitialWindowSize;
        uint32_t lastPeerStreamId_ = 0;
        /// 累计已从流响应队列搬运到线上的 DATA 字节数，用于判定 WINDOW_UPDATE 是否带来进展。
        uint64_t pumpedBytes_ = 0;
        http2::FloodGuard flood_{};
        bool settingsSent_ = false;
        bool goawayReceived_ = false;
    };

} // namespace mynet::handler
