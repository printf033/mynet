#pragma once

/**
 * @file http/message.hpp
 * @brief 统一 HTTP 语义消息与异步读写抽象层（HTTP/1.x, HTTP/2, HTTP/3 通用）。
 *
 * 职责：
 * - 语义消息数据结构：Request / Response / RequestHead / ResponseHead
 * - 统一异步写入句柄：WriteStatus / MessageSink<Head> / RequestSink / ResponseSink
 * - 统一异步读取句柄：MessageEvents<Head> / MessageReader<Head> / RequestReader / ResponseReader
 * - 方向组合句柄：IncomingRequest / OutgoingRequest
 * - 协议处理器适配与生命周期保护：MessageSinkAdapter / MessageReaderAdapter
 * - HTTP/2 与 HTTP/3 伪首部块转换辅助函数
 */

#include "common.hpp"
#include <charconv>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::http
{
    /**
     * @brief 异步消息写入状态（区分可重试背压与不可恢复关闭/失败）
     */
    enum class WriteStatus : uint8_t
    {
        OK = 0,
        WOULD_BLOCK = 1,
        CLOSED = 2
    };

    /**
     * @brief HTTP semantic request shared by the version-specific wire codecs.
     */
    struct Request
    {
        std::string method{};
        std::string target{};
        std::string scheme{};
        std::string authority{};
        std::string protocol{};
        uint8_t majorVersion{1};
        uint8_t minorVersion{1};
        std::vector<Header> headers{};
        std::string body{};
        bool keepAlive{true};
    };

    /**
     * @brief HTTP semantic response shared by the version-specific wire codecs.
     */
    struct Response
    {
        int statusCode{200};
        std::string statusText{};
        std::vector<Header> headers{};
        std::string body{};
        bool keepAlive{true};
    };

    /**
     * @brief Protocol-independent request metadata for asynchronous outbound requests.
     */
    struct RequestHead
    {
        std::string method{};
        std::string target{};
        std::string scheme{};
        std::string authority{};
        std::string protocol{};
        uint8_t majorVersion{1};
        uint8_t minorVersion{1};
        std::vector<Header> headers{};
        bool keepAlive{true};
    };

    /**
     * @brief Convert a RequestHead into a full Request structure.
     */
    [[nodiscard]] inline Request requestFromHead(RequestHead head)
    {
        Request request;
        request.method = std::move(head.method);
        request.target = std::move(head.target);
        request.scheme = std::move(head.scheme);
        request.authority = std::move(head.authority);
        request.protocol = std::move(head.protocol);
        request.majorVersion = head.majorVersion;
        request.minorVersion = head.minorVersion;
        request.headers = std::move(head.headers);
        request.keepAlive = head.keepAlive;
        return request;
    }

    /**
     * @brief Extract a RequestHead from a Request structure.
     */
    [[nodiscard]] inline RequestHead requestHeadFromRequest(const Request &request)
    {
        RequestHead head;
        head.method = request.method;
        head.target = request.target;
        head.scheme = request.scheme;
        head.authority = request.authority;
        head.protocol = request.protocol;
        head.majorVersion = request.majorVersion;
        head.minorVersion = request.minorVersion;
        head.headers = request.headers;
        head.keepAlive = request.keepAlive;
        return head;
    }

    /**
     * @brief Protocol-independent response metadata for asynchronous responses.
     */
    struct ResponseHead
    {
        int statusCode{200};
        std::string statusText{};
        std::vector<Header> headers{};
        bool keepAlive{true};
    };

    /**
     * @brief Extract a ResponseHead from a Response structure.
     */
    [[nodiscard]] inline ResponseHead responseHeadFromResponse(const Response &response)
    {
        ResponseHead head;
        head.statusCode = response.statusCode;
        head.statusText = response.statusText;
        head.headers = response.headers;
        head.keepAlive = response.keepAlive;
        return head;
    }

    /**
     * @brief Protocol-independent push event callbacks for consuming an HTTP message stream.
     */
    template <typename Head>
    struct MessageEvents
    {
        std::function<void(const Head &)> onHeaders{};
        std::function<void(std::string_view)> onBodyChunk{};
        std::function<void(const std::vector<Header> &)> onTrailers{};
        std::function<void()> onComplete{};
        std::function<void(const char *)> onError{};
    };

    using RequestEvents = MessageEvents<RequestHead>;

    /**
     * @brief A shared, thread-safe push-event handle for consuming an HTTP message stream
     * with flow-control pause/resume/cancel semantics.
     */
    template <typename Head>
    class MessageReader
    {
    public:
        using Events = MessageEvents<Head>;
        using SetEventsCallback = std::function<void(Events)>;
        using ControlCallback = std::function<void()>;

    private:
        struct SharedState
        {
            std::mutex mutex{};
            bool paused{false};
            bool closed{false};
            SetEventsCallback setEvents{};
            ControlCallback pause{};
            ControlCallback resume{};
            ControlCallback cancel{};
        };

        std::shared_ptr<SharedState> state_{};

    public:
        MessageReader() = default;

        MessageReader(SetEventsCallback setEvents, ControlCallback pause = {}, ControlCallback resume = {},
                      ControlCallback cancel = {})
            : state_(std::make_shared<SharedState>())
        {
            state_->setEvents = std::move(setEvents);
            state_->pause = std::move(pause);
            state_->resume = std::move(resume);
            state_->cancel = std::move(cancel);
        }

        void setEvents(Events events) const
        {
            SetEventsCallback cb;
            {
                if (!state_)
                {
                    return;
                }
                std::lock_guard lock(state_->mutex);
                if (state_->closed)
                {
                    return;
                }
                cb = state_->setEvents;
            }
            if (cb)
            {
                cb(std::move(events));
            }
        }

        void pause() const
        {
            ControlCallback cb;
            {
                if (!state_)
                {
                    return;
                }
                std::lock_guard lock(state_->mutex);
                if (state_->closed || state_->paused)
                {
                    return;
                }
                state_->paused = true;
                cb = state_->pause;
            }
            if (cb)
            {
                cb();
            }
        }

        void resume() const
        {
            ControlCallback cb;
            {
                if (!state_)
                {
                    return;
                }
                std::lock_guard lock(state_->mutex);
                if (state_->closed || !state_->paused)
                {
                    return;
                }
                state_->paused = false;
                cb = state_->resume;
            }
            if (cb)
            {
                cb();
            }
        }

        void cancel() const
        {
            ControlCallback cb;
            {
                if (!state_)
                    return;
                std::lock_guard lock(state_->mutex);
                if (state_->closed)
                {
                    return;
                }
                state_->closed = true;
                cb = state_->cancel;
            }
            if (cb)
            {
                cb();
            }
        }

        [[nodiscard]] bool isPaused() const noexcept
        {
            if (!state_)
            {
                return false;
            }
            std::lock_guard lock(state_->mutex);
            return state_->paused;
        }

        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(state_); }
    };

    using RequestReader = MessageReader<RequestHead>;
    using ResponseReader = MessageReader<ResponseHead>;

    /**
     * @brief Helper to buffer a streaming RequestReader body into a single std::string.
     */
    inline void collectRequestBody(const RequestReader &reader, std::function<void(std::string)> onBody,
                                   std::function<void(const char *)> onError = {})
    {
        auto buffer = std::make_shared<std::string>();
        reader.setEvents({
            .onBodyChunk = [buffer](std::string_view chunk) { buffer->append(chunk); },
            .onComplete =
                [buffer, onBody = std::move(onBody)]() mutable
            {
                if (onBody)
                {
                    onBody(std::move(*buffer));
                }
            },
            .onError = std::move(onError),
        });
    }

    /**
     * @brief A shared, thread-safe handle for producing an HTTP message (request or response) in ordered events.
     *
     * The transport adapter owns framing and scheduling. Body chunks are passed by
     * value so a producer may release or reuse its buffer as soon as write returns.
     * WriteStatus::WOULD_BLOCK leaves the sink in STARTED so the caller may retry.
     */
    template <typename Head>
    class MessageSink
    {
    public:
        using BeginCallback = std::function<bool(Head)>;
        using WriteCallback = std::function<WriteStatus(std::string)>;
        using FinishCallback = std::function<bool()>;
        using FailCallback = std::function<void(std::string)>;
        using CancelCallback = std::function<void()>;

    private:
        enum class State : uint8_t
        {
            OPEN,
            STARTED,
            FINISHED,
            FAILED,
            CANCELLED
        };

        struct SharedState
        {
            std::mutex mutex{};
            State state{State::OPEN};
            BeginCallback begin{};
            WriteCallback write{};
            FinishCallback finish{};
            FailCallback fail{};
            CancelCallback cancel{};
        };

        std::shared_ptr<SharedState> state_{};

        MessageSink(State initialState, BeginCallback begin, WriteCallback write, FinishCallback finish,
                    FailCallback fail, CancelCallback cancel)
            : state_(std::make_shared<SharedState>())
        {
            state_->state = initialState;
            state_->begin = std::move(begin);
            state_->write = std::move(write);
            state_->finish = std::move(finish);
            state_->fail = std::move(fail);
            state_->cancel = std::move(cancel);
        }

    public:
        MessageSink() = default;

        MessageSink(BeginCallback begin, WriteCallback write, FinishCallback finish, FailCallback fail = {},
                    CancelCallback cancel = {})
            : MessageSink(State::OPEN, std::move(begin), std::move(write), std::move(finish), std::move(fail),
                          std::move(cancel))
        {
        }

        /**
         * @brief Create a sink whose message head has already been sent (e.g. from openRequest()).
         */
        [[nodiscard]] static MessageSink createStarted(WriteCallback write, FinishCallback finish,
                                                       FailCallback fail = {}, CancelCallback cancel = {})
        {
            return MessageSink(State::STARTED, {}, std::move(write), std::move(finish), std::move(fail),
                               std::move(cancel));
        }

        [[nodiscard]] bool begin(Head head) const
        {
            if (!state_)
            {
                return false;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state != State::OPEN || !state_->begin)
            {
                return false;
            }
            if (!state_->begin(std::move(head)))
            {
                state_->state = State::FAILED;
                return false;
            }
            state_->state = State::STARTED;
            return true;
        }

        [[nodiscard]] WriteStatus write(std::string chunk) const
        {
            if (!state_)
            {
                return WriteStatus::CLOSED;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state != State::STARTED || !state_->write)
            {
                return WriteStatus::CLOSED;
            }
            const WriteStatus status = state_->write(std::move(chunk));
            if (status == WriteStatus::CLOSED)
            {
                state_->state = State::FAILED;
            }
            return status;
        }

        [[nodiscard]] bool finish() const
        {
            if (!state_)
            {
                return false;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state != State::STARTED || !state_->finish)
            {
                return false;
            }
            state_->state = State::FINISHED;
            return state_->finish();
        }

        [[nodiscard]] bool fail(std::string reason) const
        {
            if (!state_)
            {
                return false;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state == State::FINISHED || state_->state == State::FAILED ||
                state_->state == State::CANCELLED)
            {
                return false;
            }
            state_->state = State::FAILED;
            if (state_->fail)
            {
                state_->fail(std::move(reason));
            }
            return true;
        }

        void cancel() const
        {
            if (!state_)
            {
                return;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state == State::FINISHED || state_->state == State::FAILED ||
                state_->state == State::CANCELLED)
            {
                return;
            }
            state_->state = State::CANCELLED;
            if (state_->cancel)
            {
                state_->cancel();
            }
        }

        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(state_); }
    };

    using RequestSink = MessageSink<RequestHead>;
    using ResponseSink = MessageSink<ResponseHead>;

    /**
     * @brief Symmetric inbound request handle (head + streaming body reader + response sink).
     */
    struct IncomingRequest
    {
        RequestHead head{};
        RequestReader body{};
        ResponseSink response{};
    };

    /**
     * @brief Symmetric outbound request handle returned by protocol client openRequest().
     */
    struct OutgoingRequest
    {
        RequestSink request{};
        ResponseReader response{};
    };

    /**
     * @brief 可替换 HTTP 入站底层契约（HTTP/1、HTTP/2、HTTP/3 通用）
     */
    template <typename T>
    concept HttpInboundHandler = requires(T &h, std::function<void(IncomingRequest)> cb) {
        h.setRequestHandler(std::move(cb));
    };

    /**
     * @brief 将统一的 http::MessageSink<Head> 异步消息写入接口适配到具体协议处理器（HTTP/1、HTTP/2、HTTP/3）。
     *
     * Context 需提供:
     *   - std::atomic<T *> owner
     *   - std::atomic<bool> active
     *   - std::function<void(std::function<void()>)> postTask
     * 可选提供:
     *   - std::function<bool()> isInLoopThread（为 true 时 write / finish 可同步返回真实结果）
     */
    template <typename Owner, typename Context, typename Head, typename Traits>
    class MessageSinkAdapter
    {
    public:
        [[nodiscard]] static MessageSink<Head> create(const std::shared_ptr<Context> &context)
        {
            const std::weak_ptr<Context> weakContext = context;
            return MessageSink<Head>(
                [weakContext](Head head) mutable
                {
                    return dispatch(weakContext, [head = std::move(head)](Owner &owner, Context &active) mutable
                                    { Traits::begin(owner, active, std::move(head)); });
                },
                [weakContext](std::string chunk) mutable { return dispatchWrite(weakContext, std::move(chunk)); },
                [weakContext]
                {
                    return dispatch(weakContext,
                                    [](Owner &owner, Context &active) { (void)Traits::finish(owner, active); });
                },
                [weakContext](std::string reason) mutable
                {
                    (void)dispatch(weakContext, [reason = std::move(reason)](Owner &owner, Context &active) mutable
                                   { Traits::fail(owner, active, std::move(reason)); });
                },
                [weakContext]
                { (void)dispatch(weakContext, [](Owner &owner, Context &active) { Traits::cancel(owner, active); }); });
        }

        [[nodiscard]] static MessageSink<Head> createStarted(const std::shared_ptr<Context> &context)
        {
            const std::weak_ptr<Context> weakContext = context;
            return MessageSink<Head>::createStarted(
                [weakContext](std::string chunk) mutable { return dispatchWrite(weakContext, std::move(chunk)); },
                [weakContext] { return dispatchFinish(weakContext); },
                [weakContext](std::string reason) mutable
                {
                    (void)dispatch(weakContext, [reason = std::move(reason)](Owner &owner, Context &active) mutable
                                   { Traits::fail(owner, active, std::move(reason)); });
                },
                [weakContext]
                { (void)dispatch(weakContext, [](Owner &owner, Context &active) { Traits::cancel(owner, active); }); });
        }

    private:
        [[nodiscard]] static bool canRunDirect(const Context &context)
        {
            if (!context.postTask)
            {
                return true;
            }
            if constexpr (requires { context.isInLoopThread; })
            {
                return context.isInLoopThread && context.isInLoopThread();
            }
            return false;
        }

        static WriteStatus dispatchWrite(const std::weak_ptr<Context> &weakContext, std::string chunk)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return WriteStatus::CLOSED;
            }
            auto *rawOwner = context->owner.load(std::memory_order_acquire);
            if (rawOwner == nullptr)
            {
                return WriteStatus::CLOSED;
            }
            if (canRunDirect(*context))
            {
                return Traits::write(*static_cast<Owner *>(rawOwner), *context, std::move(chunk));
            }
            auto postTask = context->postTask;
            postTask([context = std::move(context), chunk = std::move(chunk)]() mutable
                     {
                         if (!context->active.load(std::memory_order_acquire))
                         {
                             return;
                         }
                         if (auto *ownerPtr = context->owner.load(std::memory_order_acquire); ownerPtr != nullptr)
                         {
                             (void)Traits::write(*static_cast<Owner *>(ownerPtr), *context, std::move(chunk));
                         }
                     });
            return WriteStatus::OK;
        }

        static bool dispatchFinish(const std::weak_ptr<Context> &weakContext)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return false;
            }
            auto *rawOwner = context->owner.load(std::memory_order_acquire);
            if (rawOwner == nullptr)
            {
                return false;
            }
            if (canRunDirect(*context))
            {
                return Traits::finish(*static_cast<Owner *>(rawOwner), *context);
            }
            auto postTask = context->postTask;
            postTask([context = std::move(context)]() mutable
                     {
                         if (!context->active.load(std::memory_order_acquire))
                         {
                             return;
                         }
                         if (auto *ownerPtr = context->owner.load(std::memory_order_acquire); ownerPtr != nullptr)
                         {
                             (void)Traits::finish(*static_cast<Owner *>(ownerPtr), *context);
                         }
                     });
            return true;
        }

        template <typename F>
        static bool dispatch(const std::weak_ptr<Context> &weakContext, F &&fn)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return false;
            }
            auto *rawOwner = context->owner.load(std::memory_order_acquire);
            if (rawOwner == nullptr)
            {
                return false;
            }
            if (canRunDirect(*context))
            {
                fn(*static_cast<Owner *>(rawOwner), *context);
                return true;
            }
            auto postTask = context->postTask;
            postTask([context = std::move(context), fn = std::forward<F>(fn)]() mutable
                     {
                         if (!context->active.load(std::memory_order_acquire))
                         {
                             return;
                         }
                         if (auto *ownerPtr = context->owner.load(std::memory_order_acquire); ownerPtr != nullptr)
                         {
                             fn(*static_cast<Owner *>(ownerPtr), *context);
                         }
                     });
            return true;
        }
    };

    /**
     * @brief 将统一的 http::MessageReader<Head> 异步消息读取/流控接口适配到具体协议处理器。
     *
     * Context 需提供:
     *   - std::atomic<T *> owner
     *   - std::atomic<bool> active
     *   - std::function<void(std::function<void()>)> postTask
     * 可选提供:
     *   - std::function<bool()> isInLoopThread
     */
    template <typename Owner, typename Context, typename Head, typename Traits>
    class MessageReaderAdapter
    {
    public:
        [[nodiscard]] static MessageReader<Head> create(const std::shared_ptr<Context> &context)
        {
            const std::weak_ptr<Context> weakContext = context;
            return MessageReader<Head>(
                [weakContext](MessageEvents<Head> events) mutable
                {
                    dispatch(weakContext, [events = std::move(events)](Owner &owner, Context &active) mutable
                             { Traits::setEvents(owner, active, std::move(events)); });
                },
                [weakContext] { dispatch(weakContext, [](Owner &owner, Context &active) { Traits::pause(owner, active); }); },
                [weakContext] { dispatch(weakContext, [](Owner &owner, Context &active) { Traits::resume(owner, active); }); },
                [weakContext] { dispatch(weakContext, [](Owner &owner, Context &active) { Traits::cancel(owner, active); }); });
        }

    private:
        [[nodiscard]] static bool canRunDirect(const Context &context)
        {
            if (!context.postTask)
            {
                return true;
            }
            if constexpr (requires { context.isInLoopThread; })
            {
                return context.isInLoopThread && context.isInLoopThread();
            }
            return false;
        }

        template <typename F>
        static void dispatch(const std::weak_ptr<Context> &weakContext, F &&fn)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return;
            }
            auto *rawOwner = context->owner.load(std::memory_order_acquire);
            if (rawOwner == nullptr)
            {
                return;
            }
            if (canRunDirect(*context))
            {
                fn(*static_cast<Owner *>(rawOwner), *context);
                return;
            }
            auto postTask = context->postTask;
            postTask([context = std::move(context), fn = std::forward<F>(fn)]() mutable
                     {
                         if (!context->active.load(std::memory_order_acquire))
                         {
                             return;
                         }
                         if (auto *ownerPtr = context->owner.load(std::memory_order_acquire); ownerPtr != nullptr)
                         {
                             fn(*static_cast<Owner *>(ownerPtr), *context);
                         }
                     });
        }
    };

    [[nodiscard]] inline Request requestFromHeaderBlock(uint8_t majorVersion, std::span<const Header> headerBlock)
    {
        Request request;
        request.majorVersion = majorVersion;
        request.minorVersion = 0;
        if (const auto value = findHeader(headerBlock, pseudo::kMethod))
        {
            request.method = *value;
        }
        if (const auto value = findHeader(headerBlock, pseudo::kScheme))
        {
            request.scheme = *value;
        }
        if (const auto value = findHeader(headerBlock, pseudo::kAuthority))
        {
            request.authority = *value;
        }
        if (const auto value = findHeader(headerBlock, pseudo::kPath))
        {
            request.target = *value;
        }
        if (const auto value = findHeader(headerBlock, pseudo::kProtocol))
        {
            request.protocol = *value;
        }
        for (const auto &header : headerBlock)
        {
            if (header.name.empty() || header.name.front() != ':')
            {
                request.headers.push_back(header);
            }
        }
        if (request.method == method::kConnect && request.target.empty())
        {
            request.target = request.authority;
        }
        return request;
    }

    [[nodiscard]] inline std::vector<Header> requestToHeaderBlock(const Request &request)
    {
        std::vector<Header> headers;
        headers.reserve(request.headers.size() + 5);
        if (!request.method.empty())
        {
            headers.push_back({std::string(pseudo::kMethod), request.method});
        }
        if (!request.scheme.empty())
        {
            headers.push_back({std::string(pseudo::kScheme), request.scheme});
        }
        if (!request.authority.empty())
        {
            headers.push_back({std::string(pseudo::kAuthority), request.authority});
        }
        if (!request.target.empty())
        {
            headers.push_back({std::string(pseudo::kPath), request.target});
        }
        if (!request.protocol.empty())
        {
            headers.push_back({std::string(pseudo::kProtocol), request.protocol});
        }
        std::vector<std::string_view> connectionTokens;
        for (const Header &header : request.headers)
        {
            if (!iequals(header.name, "connection"))
            {
                continue;
            }
            std::string_view value = header.value;
            while (!value.empty())
            {
                const size_t comma = value.find(',');
                std::string_view token = value.substr(0, comma);
                value = comma == std::string_view::npos ? std::string_view{} : value.substr(comma + 1);
                while (!token.empty() && (token.front() == ' ' || token.front() == '\t'))
                {
                    token.remove_prefix(1);
                }
                while (!token.empty() && (token.back() == ' ' || token.back() == '\t'))
                {
                    token.remove_suffix(1);
                }
                if (!token.empty())
                {
                    connectionTokens.push_back(token);
                }
            }
        }
        for (const Header &header : request.headers)
        {
            const std::string_view name = header.name;
            if (iequals(name, "connection") || iequals(name, "proxy-connection") || iequals(name, "keep-alive") ||
                iequals(name, "transfer-encoding") || iequals(name, "upgrade"))
            {
                continue;
            }
            bool connectionSpecific = false;
            for (std::string_view token : connectionTokens)
            {
                if (iequals(name, token))
                {
                    connectionSpecific = true;
                    break;
                }
            }
            if (connectionSpecific)
            {
                continue;
            }
            if (iequals(name, "te"))
            {
                std::string_view value = header.value;
                while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                {
                    value.remove_prefix(1);
                }
                while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
                {
                    value.remove_suffix(1);
                }
                if (!iequals(value, "trailers"))
                {
                    continue;
                }
            }
            Header normalized = header;
            for (char &character : normalized.name)
            {
                if (character >= 'A' && character <= 'Z')
                {
                    character = static_cast<char>(character - 'A' + 'a');
                }
            }
            headers.push_back(std::move(normalized));
        }
        return headers;
    }

    [[nodiscard]] inline std::optional<Response> responseFromHeaderBlock(std::span<const Header> headerBlock)
    {
        const auto status = findHeader(headerBlock, pseudo::kStatus);
        if (!status || status->size() != 3)
        {
            return std::nullopt;
        }
        int statusCode = 0;
        const auto [end, error] = std::from_chars(status->data(), status->data() + status->size(), statusCode);
        if (error != std::errc{} || end != status->data() + status->size() || statusCode < 100 || statusCode > 599)
        {
            return std::nullopt;
        }

        Response response;
        response.statusCode = statusCode;
        for (const auto &header : headerBlock)
        {
            if (header.name.empty() || header.name.front() != ':')
            {
                response.headers.push_back(header);
            }
        }
        return response;
    }

    [[nodiscard]] inline std::vector<Header> responseToHeaderBlock(const Response &response)
    {
        std::vector<Header> headers;
        headers.reserve(response.headers.size() + 1);
        headers.push_back({std::string(pseudo::kStatus), std::to_string(response.statusCode)});
        headers.insert(headers.end(), response.headers.begin(), response.headers.end());
        return headers;
    }

    [[nodiscard]] inline std::vector<Header> responseToHeaderBlock(const ResponseHead &response)
    {
        std::vector<Header> headers;
        headers.reserve(response.headers.size() + 1);
        headers.push_back({std::string(pseudo::kStatus), std::to_string(response.statusCode)});
        headers.insert(headers.end(), response.headers.begin(), response.headers.end());
        return headers;
    }

} // namespace mynet::http
