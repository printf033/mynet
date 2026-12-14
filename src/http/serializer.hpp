#pragma once

#include "common.hpp"

namespace mynet::http::v1
{

    [[nodiscard]] inline std::string serializeResponseHead(const mynet::http::ResponseHead &message, bool keepAlive,
                                                           bool chunked)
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

    [[nodiscard]] inline std::string serializeChunk(std::string_view chunk)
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

    [[nodiscard]] inline constexpr std::string_view serializeChunkTerminator() noexcept { return "0\r\n\r\n"; }

    [[nodiscard]] inline std::string serializeResponse(const mynet::http::Response &message)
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

} // namespace mynet::http::v1
