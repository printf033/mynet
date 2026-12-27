#pragma once

#include "common.hpp"
#include "configHolder.hpp"
#include <cstdint>
#include <cstring>
#include <llhttp.h>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mynet::http
{

    template <HTTP_MODE Mode>
    class HttpParser
    {
    public:
        struct ParseResult
        {
            size_t consumed{0};
            bool headersComplete{false};
            bool messageComplete{false};
            bool upgraded{false};
            bool failed{false};
        };

        struct Callbacks
        {
            void *ctx{nullptr};
            void (*onHeadersComplete)(void *) noexcept {nullptr};
            void (*onBodyChunk)(void *, std::string_view) noexcept {nullptr};
            void (*onMessageComplete)(void *) noexcept {nullptr};
            void (*onParseError)(void *, const char *) noexcept {nullptr};
            void (*onUpgrade)(void *) noexcept {nullptr};
        };

        HttpParser() noexcept { init(); }
        explicit HttpParser(Callbacks callbacks) noexcept : callbacks_(callbacks) { init(); }
        virtual ~HttpParser() noexcept = default;

        void setCallbacks(Callbacks callbacks) noexcept { callbacks_ = callbacks; }

        HttpParser(const HttpParser &) = delete;
        HttpParser &operator=(const HttpParser &) = delete;
        HttpParser(HttpParser &&) = delete;
        HttpParser &operator=(HttpParser &&) = delete;

        void resetParser() noexcept
        {
            init();
            url_.clear();
            headers_.clear();
            body_.clear();
            currentField_.clear();
            currentValue_.clear();
            totalHeaderBytes_ = 0;
            streamedBodyBytes_ = 0;
            paused_ = false;
            parseFailed_ = false;
            headersComplete_ = false;
            messageComplete_ = false;
        }

        void enableStreamingBody(bool enable = true) noexcept { streamingBody_ = enable; }
        [[nodiscard]] bool isStreamingBody() const noexcept { return streamingBody_; }
        void pauseAfterHeadersComplete(bool enable = true) noexcept { pauseAfterHeaders_ = enable; }

        [[nodiscard]] ParseResult parse(std::string_view input) noexcept
        {
            ParseResult result;
            if (parseFailed_ || input.empty())
            {
                result.failed = parseFailed_;
                return result;
            }

            headersComplete_ = false;
            messageComplete_ = false;
            if (paused_)
            {
                llhttp_resume(&parser_);
                paused_ = false;
            }

            const char *data = input.data();
            const auto err = static_cast<llhttp_errno_t>(llhttp_execute(&parser_, data, input.size()));
            const char *pos = llhttp_get_error_pos(&parser_);
            result.consumed = err == HPE_OK ? input.size()
                                            : ((pos != nullptr && pos >= data && pos <= data + input.size())
                                                   ? static_cast<size_t>(pos - data)
                                                   : 0);
            result.headersComplete = headersComplete_;
            result.messageComplete = messageComplete_;

            switch (err)
            {
            case HPE_OK:
                break;
            case HPE_PAUSED:
                paused_ = true;
                break;
            case HPE_PAUSED_UPGRADE:
                llhttp_resume_after_upgrade(&parser_);
                dispatchUpgrade();
                result.upgraded = true;
                break;
            default:
            {
                const char *reason = llhttp_get_error_reason(&parser_);
                parseFailed_ = true;
                result.failed = true;
                dispatchParseError(reason);
                break;
            }
            }
            return result;
        }

        void onEof() noexcept
        {
            if constexpr (Mode == HTTP_MODE::RESPONSE)
            {
                const auto err = llhttp_finish(&parser_);
                if (err != HPE_OK && err != HPE_PAUSED)
                {
                    parseFailed_ = true;
                    dispatchParseError(llhttp_get_error_reason(&parser_));
                }
            }
        }

        virtual void onHeadersComplete() noexcept {}
        virtual void onBodyChunk([[maybe_unused]] std::string_view chunk) noexcept {}
        virtual void onMessageComplete() noexcept {}
        virtual void onParseError([[maybe_unused]] const char *reason) noexcept {}
        virtual void onUpgrade() noexcept {}

        [[nodiscard]] const std::string &url() const noexcept { return url_; }
        [[nodiscard]] const std::string &body() const noexcept { return body_; }
        [[nodiscard]] const std::vector<std::pair<std::string, std::string>> &headers() const noexcept
        {
            return headers_;
        }
        [[nodiscard]] int statusCode() const noexcept { return static_cast<int>(parser_.status_code); }
        [[nodiscard]] int httpMajor() const noexcept { return parser_.http_major; }
        [[nodiscard]] int httpMinor() const noexcept { return parser_.http_minor; }
        [[nodiscard]] bool keepAlive() const noexcept { return llhttp_should_keep_alive(&parser_) != 0; }
        [[nodiscard]] uint8_t method() const noexcept { return parser_.method; }
        [[nodiscard]] const char *methodName() const noexcept
        {
            return llhttp_method_name(static_cast<llhttp_method_t>(parser_.method));
        }
        [[nodiscard]] bool parseFailed() const noexcept { return parseFailed_; }

        [[nodiscard]] std::string_view headerValue(const char *name) const noexcept
        {
            if (name == nullptr)
            {
                return {};
            }
            const std::string_view target(name);
            for (const auto &kv : headers_)
            {
                if (iequals(kv.first, target))
                {
                    return kv.second;
                }
            }
            return {};
        }

    private:
        [[nodiscard]] static const Http1Config &http1Config() noexcept { return getHttp1Config(); }

        llhttp_t parser_{};
        llhttp_settings_t settings_{};
        std::string url_{};
        std::vector<std::pair<std::string, std::string>> headers_{};
        std::string body_{};
        std::string currentField_{};
        std::string currentValue_{};
        size_t totalHeaderBytes_{0};
        bool streamingBody_{false};
        size_t streamedBodyBytes_{0};
        bool pauseAfterHeaders_{false};
        bool paused_{false};
        bool parseFailed_{false};
        bool headersComplete_{false};
        bool messageComplete_{false};
        Callbacks callbacks_{};

        void dispatchHeadersComplete() noexcept
        {
            if (callbacks_.onHeadersComplete != nullptr)
            {
                callbacks_.onHeadersComplete(callbacks_.ctx);
                return;
            }
            onHeadersComplete();
        }
        void dispatchBodyChunk(std::string_view chunk) noexcept
        {
            if (callbacks_.onBodyChunk != nullptr)
            {
                callbacks_.onBodyChunk(callbacks_.ctx, chunk);
                return;
            }
            onBodyChunk(chunk);
        }
        void dispatchMessageComplete() noexcept
        {
            if (callbacks_.onMessageComplete != nullptr)
            {
                callbacks_.onMessageComplete(callbacks_.ctx);
                return;
            }
            onMessageComplete();
        }
        void dispatchParseError(const char *reason) noexcept
        {
            if (callbacks_.onParseError != nullptr)
            {
                callbacks_.onParseError(callbacks_.ctx, reason);
                return;
            }
            onParseError(reason);
        }
        void dispatchUpgrade() noexcept
        {
            if (callbacks_.onUpgrade != nullptr)
            {
                callbacks_.onUpgrade(callbacks_.ctx);
                return;
            }
            onUpgrade();
        }

        void init() noexcept
        {
            llhttp_settings_init(&settings_);
            settings_.on_message_begin = &HttpParser::cbMessageBegin;
            settings_.on_url = &HttpParser::cbUrl;
            settings_.on_header_field = &HttpParser::cbHeaderField;
            settings_.on_header_value = &HttpParser::cbHeaderValue;
            settings_.on_header_value_complete = &HttpParser::cbHeaderValueComplete;
            settings_.on_headers_complete = &HttpParser::cbHeadersComplete;
            settings_.on_body = &HttpParser::cbBody;
            settings_.on_message_complete = &HttpParser::cbMessageComplete;
            llhttp_init(&parser_, Mode == HTTP_MODE::REQUEST ? HTTP_REQUEST : HTTP_RESPONSE, &settings_);
            parser_.data = this;
        }

        static int cbMessageBegin(llhttp_t *parser)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            self->url_.clear();
            self->headers_.clear();
            self->body_.clear();
            self->currentField_.clear();
            self->currentValue_.clear();
            self->totalHeaderBytes_ = 0;
            self->streamedBodyBytes_ = 0;
            self->headersComplete_ = false;
            self->messageComplete_ = false;
            return HPE_OK;
        }

        static int cbUrl(llhttp_t *parser, const char *at, size_t len)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self != nullptr)
            {
                if (self->url_.size() + len > http1Config().maxUrlLength)
                {
                    return HPE_USER;
                }
                self->url_.append(at, len);
            }
            return HPE_OK;
        }

        static int cbHeaderField(llhttp_t *parser, const char *at, size_t len)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            if (self->currentField_.size() + len > http1Config().maxHeaderFieldLength)
            {
                return HPE_USER;
            }
            self->currentField_.append(at, len);
            return HPE_OK;
        }

        static int cbHeaderValue(llhttp_t *parser, const char *at, size_t len)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            if (self->currentValue_.size() + len > http1Config().maxHeaderValueLength)
            {
                return HPE_USER;
            }
            self->currentValue_.append(at, len);
            return HPE_OK;
        }

        static int cbHeaderValueComplete(llhttp_t *parser)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            const auto &cfg = http1Config();
            if (self->headers_.size() >= cfg.maxHeadersCount)
            {
                return HPE_USER;
            }
            self->totalHeaderBytes_ += self->currentField_.size() + self->currentValue_.size();
            if (self->totalHeaderBytes_ > cfg.maxTotalHeadersLength)
            {
                return HPE_USER;
            }
            self->headers_.emplace_back(std::move(self->currentField_), std::move(self->currentValue_));
            self->currentField_.clear();
            self->currentValue_.clear();
            return HPE_OK;
        }

        static int cbHeadersComplete(llhttp_t *parser)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            if (!self->currentField_.empty())
            {
                const auto &cfg = http1Config();
                if (self->headers_.size() >= cfg.maxHeadersCount)
                {
                    return HPE_USER;
                }
                self->totalHeaderBytes_ += self->currentField_.size() + self->currentValue_.size();
                if (self->totalHeaderBytes_ > cfg.maxTotalHeadersLength)
                {
                    return HPE_USER;
                }
                self->headers_.emplace_back(std::move(self->currentField_), std::move(self->currentValue_));
                self->currentField_.clear();
                self->currentValue_.clear();
            }
            self->headersComplete_ = true;
            self->dispatchHeadersComplete();
            return self->pauseAfterHeaders_ ? HPE_PAUSED : HPE_OK;
        }

        static int cbBody(llhttp_t *parser, const char *at, size_t len)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self == nullptr)
            {
                return HPE_OK;
            }
            if (self->streamingBody_)
            {
                if (self->streamedBodyBytes_ + len > http1Config().maxBodyLength)
                {
                    return HPE_USER;
                }
                self->streamedBodyBytes_ += len;
                self->dispatchBodyChunk(std::string_view(at, len));
                return HPE_OK;
            }
            if (self->body_.size() + len > http1Config().maxBodyLength)
            {
                return HPE_USER;
            }
            self->body_.append(at, len);
            return HPE_OK;
        }

        static int cbMessageComplete(llhttp_t *parser)
        {
            auto *self = static_cast<HttpParser *>(parser->data);
            if (self != nullptr)
            {
                self->messageComplete_ = true;
                self->dispatchMessageComplete();
            }
            return HPE_PAUSED;
        }
    };

} // namespace mynet::http
