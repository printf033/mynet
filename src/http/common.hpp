#pragma once

/**
 * @file http/common.hpp
 * @brief HTTP 跨版本 (HTTP/1.x, HTTP/2, HTTP/3) 统一通用基础设施与协议常量定义。
 */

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
    enum class HTTP_MODE : uint8_t
    {
        REQUEST = 0,
        RESPONSE = 1
    };

    enum class HTTP_VERSION : uint8_t
    {
        HTTP1 = 1,
        HTTP2 = 2,
        HTTP3 = 3
    };

    struct Request;
    class ResponseSink;

    /**
     * @brief 可替换 HTTP 入站底层契约（HTTP/1、HTTP/2、未来 HTTP/3 通用）
     */
    template <typename T>
    concept HttpInboundHandler = requires(T &h, std::function<void(Request, ResponseSink)> cb) {
        h.setRequestHandler(std::move(cb));
    };

    /**
     * @brief HTTP 统一首部字段键值对结构体 (Single Source of Truth)
     */
    struct Header
    {
        std::string name{};
        std::string value{};

        bool operator==(const Header &o) const noexcept = default;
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
     * @brief A shared, thread-safe handle for producing a response in ordered events.
     *
     * The transport adapter owns framing and scheduling. Body chunks are passed by
     * value so a producer may release or reuse its buffer as soon as write returns.
     */
    class ResponseSink
    {
    public:
        using BeginCallback = std::function<bool(ResponseHead)>;
        using WriteCallback = std::function<bool(std::string)>;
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

    public:
        ResponseSink() = default;

        ResponseSink(BeginCallback begin, WriteCallback write, FinishCallback finish, FailCallback fail = {},
                     CancelCallback cancel = {})
            : state_(std::make_shared<SharedState>())
        {
            state_->begin = std::move(begin);
            state_->write = std::move(write);
            state_->finish = std::move(finish);
            state_->fail = std::move(fail);
            state_->cancel = std::move(cancel);
        }

        [[nodiscard]] bool begin(ResponseHead head) const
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

        [[nodiscard]] bool write(std::string chunk) const
        {
            if (!state_)
            {
                return false;
            }
            std::lock_guard lock(state_->mutex);
            if (state_->state != State::STARTED || !state_->write)
            {
                return false;
            }
            if (!state_->write(std::move(chunk)))
            {
                state_->state = State::FAILED;
                return false;
            }
            return true;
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

    namespace proxy
    {
        inline constexpr uint8_t kCmdConnect = 0x01;
        inline constexpr uint8_t kCmdPlain = 0x02;
    } // namespace proxy

    /**
     * @brief ASCII 大小写不敏感字符比对
     */
    [[nodiscard]] constexpr bool icharEquals(char a, char b) noexcept
    {
        if (a >= 'A' && a <= 'Z')
        {
            a = static_cast<char>(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z')
        {
            b = static_cast<char>(b - 'A' + 'a');
        }
        return a == b;
    }

    /**
     * @brief ASCII 大小写不敏感字符串相等比对
     */
    [[nodiscard]] constexpr bool iequals(std::string_view a, std::string_view b) noexcept
    {
        if (a.size() != b.size())
        {
            return false;
        }
        for (size_t i = 0; i < a.size(); ++i)
        {
            if (!icharEquals(a[i], b[i]))
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief ASCII 大小写不敏感前缀比对
     */
    [[nodiscard]] constexpr bool istartsWith(std::string_view str, std::string_view prefix) noexcept
    {
        if (str.size() < prefix.size())
        {
            return false;
        }
        return iequals(str.substr(0, prefix.size()), prefix);
    }

    /**
     * @brief 在首部列表中大小写不敏感查找指定字段值
     */
    [[nodiscard]] inline std::optional<std::string_view> findHeader(std::span<const Header> headers,
                                                                    std::string_view name) noexcept
    {
        for (const auto &h : headers)
        {
            if (iequals(h.name, name))
            {
                return h.value;
            }
        }
        return std::nullopt;
    }

    /**
     * @brief HTTP/2 与 HTTP/3 标准伪首部字段定义 (RFC 7540 / RFC 9114)
     */
    namespace pseudo
    {
        inline constexpr std::string_view kMethod = ":method";
        inline constexpr std::string_view kScheme = ":scheme";
        inline constexpr std::string_view kAuthority = ":authority";
        inline constexpr std::string_view kPath = ":path";
        inline constexpr std::string_view kStatus = ":status";
        inline constexpr std::string_view kProtocol = ":protocol";
    } // namespace pseudo

    /**
     * @brief HTTP 标准请求方法字符串
     */
    namespace method
    {
        inline constexpr std::string_view kGet = "GET";
        inline constexpr std::string_view kHead = "HEAD";
        inline constexpr std::string_view kPost = "POST";
        inline constexpr std::string_view kPut = "PUT";
        inline constexpr std::string_view kDelete = "DELETE";
        inline constexpr std::string_view kConnect = "CONNECT";
        inline constexpr std::string_view kOptions = "OPTIONS";
        inline constexpr std::string_view kTrace = "TRACE";
        inline constexpr std::string_view kPatch = "PATCH";
    } // namespace method

    /**
     * @brief 常见 HTTP 状态码枚举
     */
    enum class StatusCode : uint16_t
    {
        Continue = 100,
        SwitchingProtocols = 101,
        EarlyHints = 103,
        OK = 200,
        Created = 201,
        Accepted = 202,
        NoContent = 204,
        PartialContent = 206,
        MultipleChoices = 300,
        MovedPermanently = 301,
        Found = 302,
        SeeOther = 303,
        NotModified = 304,
        TemporaryRedirect = 307,
        PermanentRedirect = 308,
        BadRequest = 400,
        Unauthorized = 401,
        Forbidden = 403,
        NotFound = 404,
        MethodNotAllowed = 405,
        ProxyAuthenticationRequired = 407,
        RequestTimeout = 408,
        PayloadTooLarge = 413,
        UriTooLong = 414,
        MisdirectedRequest = 421,
        TooEarly = 425,
        UpgradeRequired = 426,
        InternalServerError = 500,
        NotImplemented = 501,
        BadGateway = 502,
        ServiceUnavailable = 503,
        GatewayTimeout = 504,
        HttpVersionNotSupported = 505
    };

    /**
     * @brief 获取 HTTP 状态码对应的标准原因短语 (Reason Phrase)
     */
    [[nodiscard]] constexpr std::string_view statusReason(uint16_t code) noexcept
    {
        switch (code)
        {
        case 100:
            return "Continue";
        case 101:
            return "Switching Protocols";
        case 103:
            return "Early Hints";
        case 200:
            return "OK";
        case 201:
            return "Created";
        case 202:
            return "Accepted";
        case 204:
            return "No Content";
        case 206:
            return "Partial Content";
        case 300:
            return "Multiple Choices";
        case 301:
            return "Moved Permanently";
        case 302:
            return "Found";
        case 303:
            return "See Other";
        case 304:
            return "Not Modified";
        case 307:
            return "Temporary Redirect";
        case 308:
            return "Permanent Redirect";
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 407:
            return "Proxy Authentication Required";
        case 408:
            return "Request Timeout";
        case 413:
            return "Payload Too Large";
        case 414:
            return "URI Too Long";
        case 421:
            return "Misdirected Request";
        case 425:
            return "Too Early";
        case 426:
            return "Upgrade Required";
        case 500:
            return "Internal Server Error";
        case 501:
            return "Not Implemented";
        case 502:
            return "Bad Gateway";
        case 503:
            return "Service Unavailable";
        case 504:
            return "Gateway Timeout";
        case 505:
            return "HTTP Version Not Supported";
        default:
            return "Unknown";
        }
    }

    [[nodiscard]] constexpr std::string_view statusReason(StatusCode code) noexcept
    {
        return statusReason(std::to_underlying(code));
    }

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
