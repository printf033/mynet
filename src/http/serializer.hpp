#pragma once

#include "message.hpp"

namespace mynet::http
{

    /**
     * @brief HTTP/1.x 序列化器（与 HttpParser<HTTP_MODE> 对称）
     */
    template <HTTP_MODE Mode>
    class HttpSerializer
    {
    public:
        [[nodiscard]] static std::string serializeHead(const Request &message, bool chunked = false)
            requires(Mode == HTTP_MODE::REQUEST)
        {
            std::string request;
            request.reserve(128 + message.target.size() + message.authority.size());
            request.append(message.method.empty() ? "GET" : message.method);
            request.push_back(' ');
            request.append(message.target.empty() ? "/" : message.target);
            request.append(" HTTP/");
            request.append(std::to_string(message.majorVersion));
            request.push_back('.');
            request.append(std::to_string(message.minorVersion));
            if (!message.authority.empty())
            {
                request.append("\r\nHost: ").append(message.authority);
            }
            if (chunked)
            {
                request.append("\r\nTransfer-Encoding: chunked");
            }
            for (const auto &header : message.headers)
            {
                if (iequals(header.name, "host") && !message.authority.empty())
                {
                    continue;
                }
                if (iequals(header.name, "content-length") || iequals(header.name, "transfer-encoding"))
                {
                    continue;
                }
                request.append("\r\n").append(header.name).append(": ").append(header.value);
            }
            request.append("\r\n\r\n");
            return request;
        }

        [[nodiscard]] static std::string serialize(const Request &message)
            requires(Mode == HTTP_MODE::REQUEST)
        {
            std::string request;
            request.reserve(128 + message.target.size() + message.authority.size() + message.body.size());
            request.append(message.method.empty() ? "GET" : message.method);
            request.push_back(' ');
            request.append(message.target.empty() ? "/" : message.target);
            request.append(" HTTP/");
            request.append(std::to_string(message.majorVersion));
            request.push_back('.');
            request.append(std::to_string(message.minorVersion));
            if (!message.authority.empty())
            {
                request.append("\r\nHost: ").append(message.authority);
            }
            if (!message.body.empty())
            {
                request.append("\r\nContent-Length: ").append(std::to_string(message.body.size()));
            }
            for (const auto &header : message.headers)
            {
                if (iequals(header.name, "host") && !message.authority.empty())
                {
                    continue;
                }
                if (iequals(header.name, "content-length"))
                {
                    continue;
                }
                request.append("\r\n").append(header.name).append(": ").append(header.value);
            }
            request.append("\r\n\r\n").append(message.body);
            return request;
        }

        [[nodiscard]] static std::string serializeHead(const ResponseHead &message, bool keepAlive, bool chunked)
            requires(Mode == HTTP_MODE::RESPONSE)
        {
            std::string response;
            response.reserve(128);
            response.append("HTTP/1.1 ");
            response.append(std::to_string(message.statusCode));
            response.push_back(' ');
            response.append(message.statusText.empty() ? statusReason(static_cast<uint16_t>(message.statusCode))
                                                       : message.statusText);
            response.append("\r\nConnection: ");
            response.append(keepAlive ? "keep-alive" : "close");
            if (chunked)
            {
                response.append("\r\nTransfer-Encoding: chunked");
            }
            for (const auto &header : message.headers)
            {
                if (iequals(header.name, "content-length") || iequals(header.name, "transfer-encoding") ||
                    iequals(header.name, "connection"))
                {
                    continue;
                }
                response.append("\r\n").append(header.name).append(": ").append(header.value);
            }
            response.append("\r\n\r\n");
            return response;
        }

        [[nodiscard]] static std::string serialize(const Response &message)
            requires(Mode == HTTP_MODE::RESPONSE)
        {
            std::string response;
            response.reserve(128 + message.body.size());
            response.append("HTTP/1.1 ");
            response.append(std::to_string(message.statusCode));
            response.push_back(' ');
            response.append(message.statusText.empty() ? statusReason(static_cast<uint16_t>(message.statusCode))
                                                       : message.statusText);
            response.append("\r\nContent-Length: ");
            response.append(std::to_string(message.body.size()));
            response.append("\r\nConnection: ");
            response.append(message.keepAlive ? "keep-alive" : "close");
            for (const auto &header : message.headers)
            {
                if (iequals(header.name, "content-length") || iequals(header.name, "connection"))
                {
                    continue;
                }
                response.append("\r\n").append(header.name).append(": ").append(header.value);
            }
            response.append("\r\n\r\n").append(message.body);
            return response;
        }

        [[nodiscard]] static std::string serializeChunk(std::string_view chunk)
        {
            char sizeBuffer[2 * sizeof(size_t) + 1]{};
            const auto [end, error] = std::to_chars(sizeBuffer, sizeBuffer + sizeof(sizeBuffer), chunk.size(), 16);
            if (error != std::errc{})
            {
                return {};
            }
            std::string encoded;
            encoded.reserve(static_cast<size_t>(end - sizeBuffer) + chunk.size() + 4);
            encoded.append(sizeBuffer, end).append("\r\n").append(chunk).append("\r\n");
            return encoded;
        }

        [[nodiscard]] static constexpr std::string_view serializeChunkTerminator() noexcept { return "0\r\n\r\n"; }
    };

} // namespace mynet::http
