#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief 客户端出站 DNS 处理器 (HandlerOutboundConnectionDns)
     *
     * 负责向上游 DNS 服务器发起标准 TCP DNS 递归查询。
     */
    class HandlerOutboundConnectionDns : public Handler
    {
    private:
        std::string queryDomain_{};
        uint16_t queryType_{dns::kTypeA};
        uint16_t txid_{0x5678};
        bool querySent_{false};
        std::optional<dns::DnsMessage> responseMessage_{std::nullopt};

    public:
        HandlerOutboundConnectionDns() noexcept = default;
        [[nodiscard]] inline OutboundStage stage() const noexcept { return outboundStage(); }
        HandlerOutboundConnectionDns(std::string domain, uint16_t qtype = dns::kTypeA, uint16_t txid = 0x5678)
            : queryDomain_(std::move(domain)),
              queryType_(qtype),
              txid_(txid)
        {
        }

        void setQuery(std::string domain, uint16_t qtype = dns::kTypeA, uint16_t txid = 0x5678)
        {
            queryDomain_ = std::move(domain);
            queryType_ = qtype;
            txid_ = txid;
            querySent_ = false;
            responseMessage_.reset();
        }

        [[nodiscard]] const std::optional<dns::DnsMessage> &response() const noexcept { return responseMessage_; }

        void reset() noexcept override
        {
            Handler::reset();
            querySent_ = false;
            responseMessage_.reset();
        }

        void handle() override
        {
            if (!querySent_ && !queryDomain_.empty())
            {
                auto queryBytes = dns::encodeQuery(queryDomain_, queryType_, txid_);
                std::vector<uint8_t> frame;
                frame.reserve(2 + queryBytes.size());
                frame.push_back(static_cast<uint8_t>(queryBytes.size() >> 8));
                frame.push_back(static_cast<uint8_t>(queryBytes.size() & 0xFF));
                frame.insert(frame.end(), queryBytes.begin(), queryBytes.end());

                [[maybe_unused]] auto _ =
                    pushResponse(std::string_view(reinterpret_cast<const char *>(frame.data()), frame.size()));
                querySent_ = true;
                setStage(OutboundStage::CONNECTING);
            }

            if (outboundStage() == OutboundStage::CONNECTING && requestBytes() >= 2)
            {
                const auto *raw = reinterpret_cast<const uint8_t *>(requestBegin());
                const uint16_t msgLen = (static_cast<uint16_t>(raw[0]) << 8) | raw[1];

                if (requestBytes() >= static_cast<size_t>(2 + msgLen))
                {
                    std::span<const uint8_t> payload(raw + 2, msgLen);
                    auto resp = dns::DnsMessage::decode(payload);
                    if (resp.has_value() && resp->header.id == txid_)
                    {
                        dns::DnsReverseCache::instance().insertFromDnsMessage(*resp);
                        responseMessage_ = std::move(resp);
                        requestConsume(2 + msgLen);
                        setStage(OutboundStage::STREAMING);
                    }
                    else
                    {
                        onParseError("HandlerOutboundConnectionDns: TxID mismatch or malformed packet");
                    }
                }
            }
        }
    };
/**
     * @brief UDP DNS 数据报客户端出站处理器
     */
    class HandlerOutboundDatagramDns : public Handler
    {
    private:
        std::string queryDomain_{};
        uint16_t queryType_{dns::kTypeA};
        uint16_t txid_{0x1234};
        std::optional<dns::DnsMessage> responseMessage_{std::nullopt};

    public:
        HandlerOutboundDatagramDns() noexcept = default;
        HandlerOutboundDatagramDns(const sockaddr_in &server, std::string domain, uint16_t qtype = dns::kTypeA,
                                   uint16_t txid = 0x1234)
            : Handler(server),
              queryDomain_(std::move(domain)),
              queryType_(qtype),
              txid_(txid)
        {
        }

        [[nodiscard]] const std::optional<dns::DnsMessage> &response() const noexcept { return responseMessage_; }

        void reset() noexcept override
        {
            Handler::reset();
            responseMessage_.reset();
        }

        void sendQuery()
        {
            const sockaddr_in &peer = remotePeer();
            if (!queryDomain_.empty() && peer.sin_port != 0)
            {
                auto queryBytes = dns::encodeQuery(queryDomain_, queryType_, txid_);
                sendTo(peer, reinterpret_cast<const char *>(queryBytes.data()), queryBytes.size());
            }
        }

        void onDatagram(const sockaddr_in &peer, const char *data, size_t n) noexcept override
        {
            (void)peer;
            if (data == nullptr || n == 0)
            {
                return;
            }
            std::span<const uint8_t> payload(reinterpret_cast<const uint8_t *>(data), n);
            auto resp = dns::DnsMessage::decode(payload);
            if (resp.has_value() && resp->header.id == txid_)
            {
                dns::DnsReverseCache::instance().insertFromDnsMessage(*resp);
                responseMessage_ = std::move(resp);
            }
        }
    };
} // namespace mynet::handler
