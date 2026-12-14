#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief Linux Redirect 透明代理入站处理器 (iptables -j REDIRECT)
     */
    class HandlerInboundRedirect : public HandlerInbound
    {
    protected:
        TransparentStage transparentStage_{TransparentStage::RESOLVING};
        int clientFd_{-1};
        bool sniffingEnabled_{true};
        size_t maxSniffBytes_{4096};

    public:
        HandlerInboundRedirect() noexcept = default;
        explicit HandlerInboundRedirect(int clientFd) noexcept
            : clientFd_(clientFd)
        {
        }
        ~HandlerInboundRedirect() noexcept override = default;

        HandlerInboundRedirect(const HandlerInboundRedirect &) = delete;
        HandlerInboundRedirect &operator=(const HandlerInboundRedirect &) = delete;
        HandlerInboundRedirect(HandlerInboundRedirect &&) = delete;
        HandlerInboundRedirect &operator=(HandlerInboundRedirect &&) = delete;

        void setClientFd(int fd) noexcept { clientFd_ = fd; }
        void setSniffing(bool enable) noexcept { sniffingEnabled_ = enable; }
        [[nodiscard]] bool isSniffingEnabled() const noexcept { return sniffingEnabled_; }
        void setMaxSniffBytes(size_t maxBytes) noexcept { maxSniffBytes_ = maxBytes; }

        [[nodiscard]] TransparentStage stage() const noexcept { return transparentStage_; }

        void onConnect(int fd) noexcept override
        {
            HandlerInbound::onConnect(fd);
            clientFd_ = fd;
        }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            transparentStage_ = TransparentStage::RESOLVING;
            clientFd_ = -1;
        }

        void onMessageComplete() noexcept override {}

        void onParseError(const char *reason) noexcept override
        {
            (void)reason;
            transparentStage_ = TransparentStage::ERROR;
            setStage(InboundStage::ERROR);
        }

        void handle() override
        {
            if (transparentStage_ == TransparentStage::RESOLVING)
            {
                resolveOriginalDst();
                if (transparentStage_ != TransparentStage::SNIFFING && transparentStage_ != TransparentStage::STREAMING)
                {
                    return;
                }
            }

            if (transparentStage_ == TransparentStage::SNIFFING)
            {
                sniffPayload();
            }
        }

    protected:
        virtual std::optional<Address> fetchOriginalDst()
        {
            const int targetFd = (clientFd_ >= 0) ? clientFd_ : fd();
            if (targetFd >= 0)
            {
                return extractOriginalDst(targetFd);
            }
            return std::nullopt;
        }

        void resolveOriginalDst()
        {
            targetAddress_ = fetchOriginalDst();
            if (!targetAddress_.has_value())
            {
                onParseError("Redirect: SO_ORIGINAL_DST not found on socket");
                transparentStage_ = TransparentStage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return;
            }

            if (!sniffingEnabled_)
            {
                // 若禁用嗅探，尝试反查 DNS 逆向缓存后直接就绪
                tryFallbackReverseDns();
                transparentStage_ = TransparentStage::STREAMING;
                setStage(InboundStage::STREAMING);
                command_ = 0x01;
                onMessageComplete();
                if (requestCallback_)
                {
                    requestCallback_(0x01, *targetAddress_);
                }
                return;
            }

            // 进入嗅探状态，等待首包负载到达
            transparentStage_ = TransparentStage::SNIFFING;
            setStage(InboundStage::HANDSHAKE);
        }

        void sniffPayload()
        {
            const size_t avail = requestBytes();
            if (avail == 0)
            {
                setStage(InboundStage::HANDSHAKE);
                return;
            }

            std::span<const uint8_t> data(reinterpret_cast<const uint8_t *>(requestBegin()), avail);
            auto sniffResult = DomainSniffer::sniff(data, SniffTransport::TCP, targetAddress_->port);

            if (sniffResult.has_value())
            {
                if (!sniffResult->host.empty())
                {
                    const uint16_t port = sniffResult->port != 0 ? sniffResult->port : targetAddress_->port;
                    targetAddress_ = Address::fromDomain(sniffResult->host, port);
                }
                transitionToStreaming();
                return;
            }

            // 报文长度已超过嗅探窗口，或首字节不可能属于已知 TCP 嗅探协议，执行 DNS 反向还原兜底
            if (avail >= maxSniffBytes_ || !DomainSniffer::couldBeSniffable(data[0], SniffTransport::TCP) ||
                avail >= 512)
            {
                tryFallbackReverseDns();
                transitionToStreaming();
            }
            else
            {
                setStage(InboundStage::HANDSHAKE);
            }
        }

        void tryFallbackReverseDns()
        {
            if (!targetAddress_.has_value())
            {
                return;
            }
            if (auto rev = dns::DnsReverseCache::instance().lookup(*targetAddress_); rev.has_value())
            {
                targetAddress_ = *rev;
            }
        }

        void transitionToStreaming()
        {
            transparentStage_ = TransparentStage::STREAMING;
            setStage(InboundStage::STREAMING);
            command_ = 0x01;
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(0x01, *targetAddress_);
            }
        }
    };
/**
     * @brief Linux TProxy 透明代理处理器 (iptables -j TPROXY)
     *
     * 与 Redirect 相比，TProxy 连接通过 getsockname 直接读取真实目的地址，
     * 具备原生全锥型保留特性。
     */
    class HandlerInboundTProxy : public HandlerInboundRedirect
    {
    public:
        using HandlerInboundRedirect::HandlerInboundRedirect;

    protected:
        std::optional<Address> fetchOriginalDst() override
        {
            const int targetFd = (clientFd_ >= 0) ? clientFd_ : fd();
            if (targetFd >= 0)
            {
                return extractTProxyDst(targetFd);
            }
            return std::nullopt;
        }
    };
/**
     * @brief UDP TProxy 数据报透明代理入站处理器
     *
     * 负责解析带有 IP_RECVORIGDSTADDR 原始目的地址控制消息的 UDP 报文，
     * 联动 QUIC Initial 与 DNS 嗅探器还原目标域名。
     */
    class HandlerInboundDatagramTProxy : public HandlerInbound
    {
    public:
        using TProxyPacketCallback =
            std::function<void(const sockaddr_in &clientPeer, const Address &target, const char *data, size_t n)>;

    private:
        TProxyPacketCallback packetCallback_{nullptr};
        bool sniffingEnabled_{true};

    public:
        HandlerInboundDatagramTProxy() noexcept = default;
        explicit HandlerInboundDatagramTProxy(TProxyPacketCallback cb) noexcept
            : packetCallback_(std::move(cb))
        {
        }
        ~HandlerInboundDatagramTProxy() noexcept override = default;

        void setPacketCallback(TProxyPacketCallback cb) noexcept { packetCallback_ = std::move(cb); }
        void setSniffing(bool enable) noexcept { sniffingEnabled_ = enable; }
        [[nodiscard]] bool isSniffingEnabled() const noexcept { return sniffingEnabled_; }

        void reset() noexcept override { HandlerInbound::reset(); }

        /**
         * @brief 处理带有原始目的地址的入站 UDP 报文
         *
         * @param peer 客户端真实源地址
         * @param origDst 报文原本要发往的目标地址
         * @param data 报文载荷
         * @param n 报文有效长度
         */
        void onDatagramWithDst(const sockaddr_in &peer, const sockaddr_in &origDst, const char *data, size_t n) noexcept
        {
            if (data == nullptr || n == 0)
            {
                return;
            }

            Address target = Address::fromIPv4(origDst.sin_addr.s_addr, ntohs(origDst.sin_port));

            // 尝试应用层深度嗅探（UDP 链：QUIC Initial SNI / DNS 等 + 负缓存防抖）
            const uint32_t ipBe = origDst.sin_addr.s_addr;
            const uint8_t udpProtoKey = static_cast<uint8_t>(SniffTransport::UDP);
            bool sniffMatched = false;
            if (sniffingEnabled_ && !SniffNegativeCache::instance().isNegative(ipBe, target.port, udpProtoKey))
            {
                std::span<const uint8_t> payload(reinterpret_cast<const uint8_t *>(data), n);
                if (auto res = DomainSniffer::sniff(payload, SniffTransport::UDP, target.port); res.has_value())
                {
                    SniffNegativeCache::instance().recordSuccess(ipBe, target.port, udpProtoKey);
                    sniffMatched = true;
                    if (!res->host.empty())
                    {
                        const uint16_t p = res->port != 0 ? res->port : target.port;
                        target = Address::fromDomain(res->host, p);
                    }
                }
                else
                {
                    SniffNegativeCache::instance().recordFailure(ipBe, target.port, udpProtoKey);
                }
            }
            if (!sniffMatched)
            {
                if (auto rev = dns::DnsReverseCache::instance().lookup(target); rev.has_value())
                {
                    target = *rev;
                }
            }

            if (packetCallback_)
            {
                packetCallback_(peer, target, data, n);
            }
        }

        /**
         * @brief 从 msghdr 辅助控制信息中提取原始目的 IPv4 地址 (Linux IP_ORIGDSTADDR / IP_RECVORIGDSTADDR)
         */
        [[nodiscard]] static std::optional<sockaddr_in> extractOrigDst(const msghdr &msg) noexcept
        {
            for (auto *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
                 cmsg = CMSG_NXTHDR(const_cast<msghdr *>(&msg), cmsg))
            {
                if (cmsg->cmsg_level == SOL_IP &&
                    (cmsg->cmsg_type == IP_ORIGDSTADDR || cmsg->cmsg_type == IP_RECVORIGDSTADDR))
                {
                    const auto *sin = reinterpret_cast<const sockaddr_in *>(CMSG_DATA(cmsg));
                    return *sin;
                }
            }
            return std::nullopt;
        }
    };
} // namespace mynet::handler
