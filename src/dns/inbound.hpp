#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief TCP DNS 入站连接处理器 (RFC 1035 Section 4.2.2)
     *
     * 满足 HandlerConstraint 与 MandatoryMethodConnection。
     * 每个 TCP DNS 报文均拥有 2 字节大端序长度前缀。
     */
    class HandlerInboundConnectionDns : public HandlerInbound
    {
    public:
        using QueryResponder = std::function<std::optional<dns::DnsMessage>(const dns::DnsMessage &)>;

    private:
        QueryResponder responder_{nullptr};
        std::optional<dns::DnsMessage> lastQuery_{std::nullopt};
        std::optional<dns::DnsMessage> lastResponse_{std::nullopt};

    public:
        HandlerInboundConnectionDns() noexcept = default;
        ~HandlerInboundConnectionDns() noexcept override = default;

        HandlerInboundConnectionDns(const HandlerInboundConnectionDns &) = delete;
        HandlerInboundConnectionDns &operator=(const HandlerInboundConnectionDns &) = delete;
        HandlerInboundConnectionDns(HandlerInboundConnectionDns &&) = delete;
        HandlerInboundConnectionDns &operator=(HandlerInboundConnectionDns &&) = delete;

        /**
         * @brief 设置自定义 DNS 查询应答处理器（服务端场景）
         */
        void setResponder(QueryResponder responder) noexcept { responder_ = std::move(responder); }

        [[nodiscard]] const std::optional<dns::DnsMessage> &lastQuery() const noexcept { return lastQuery_; }
        [[nodiscard]] const std::optional<dns::DnsMessage> &lastResponse() const noexcept { return lastResponse_; }

        void reset() noexcept override
        {
            Handler::reset();
            lastQuery_.reset();
            lastResponse_.reset();
        }

        void onMessageComplete() noexcept override {}

        void onParseError(const char *reason) noexcept override
        {
            (void)reason;
            setCloseAfterResponse(true);
        }

        /**
         * @brief 驱动协议解析状态机
         */
        void handle()
        {
            while (requestBytes() >= 2)
            {
                const auto *raw = reinterpret_cast<const uint8_t *>(requestBegin());
                const uint16_t msgLen = (static_cast<uint16_t>(raw[0]) << 8) | raw[1];

                if (requestBytes() < static_cast<size_t>(2 + msgLen))
                {
                    return; // 报文载荷尚未收齐
                }

                // 提取报文体
                std::span<const uint8_t> payload(raw + 2, msgLen);
                auto parsed = dns::DnsMessage::decode(payload);
                if (!parsed.has_value())
                {
                    onParseError("HandlerInboundConnectionDns: malformed DNS packet");
                    return;
                }

                if (parsed->header.isResponse())
                {
                    // 客户端收到响应场景：自动注入反向域名缓存
                    dns::DnsReverseCache::instance().insertFromDnsMessage(*parsed);
                    lastResponse_ = std::move(parsed);
                }
                else
                {
                    // 服务端收到查询场景
                    lastQuery_ = *parsed;
                    if (responder_)
                    {
                        if (auto reply = responder_(*parsed); reply.has_value())
                        {
                            sendDnsResponse(*reply);
                        }
                    }
                }

                requestConsume(2 + msgLen);
            }
        }

        /**
         * @brief 主动推送一个 DNS 响应报文（带 2 字节长度前缀）
         */
        bool sendDnsResponse(const dns::DnsMessage &msg)
        {
            auto bytes = msg.encode();
            if (bytes.size() > 65535)
            {
                return false;
            }

            std::vector<uint8_t> frame;
            frame.reserve(2 + bytes.size());
            frame.push_back(static_cast<uint8_t>(bytes.size() >> 8));
            frame.push_back(static_cast<uint8_t>(bytes.size() & 0xFF));
            frame.insert(frame.end(), bytes.begin(), bytes.end());

            auto res = pushResponse(std::string_view(reinterpret_cast<const char *>(frame.data()), frame.size()));
            return res.has_value();
        }
    };
/**
     * @brief UDP DNS 数据报入站处理器
     *
     * 满足 DatagramConstraint 静态约束，直连 UDP 53 端口。
     */
    class HandlerInboundDatagramDns : public HandlerInbound
    {
    public:
        using QueryResponder = std::function<std::optional<dns::DnsMessage>(const dns::DnsMessage &)>;

    private:
        QueryResponder responder_{nullptr};

    public:
        HandlerInboundDatagramDns() noexcept = default;
        ~HandlerInboundDatagramDns() noexcept override = default;

        void setResponder(QueryResponder responder) noexcept { responder_ = std::move(responder); }

        void reset() noexcept override { HandlerInbound::reset(); }

        /**
         * @brief 数据报入站事件
         */
        void onDatagram(const sockaddr_in &peer, const char *data, size_t n) noexcept override
        {
            if (data == nullptr || n == 0)
            {
                return;
            }
            std::span<const uint8_t> payload(reinterpret_cast<const uint8_t *>(data), n);
            auto parsed = dns::DnsMessage::decode(payload);
            if (!parsed.has_value())
            {
                return;
            }

            if (parsed->header.isResponse())
            {
                dns::DnsReverseCache::instance().insertFromDnsMessage(*parsed);
            }
            else if (responder_)
            {
                if (auto reply = responder_(*parsed); reply.has_value())
                {
                    auto bytes = reply->encode();
                    std::string respData(reinterpret_cast<const char *>(bytes.data()), bytes.size());
                    sendTo(peer, std::move(respData));
                }
            }
        }
    };
} // namespace mynet::handler
