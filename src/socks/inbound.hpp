#pragma once

#include "../handler.hpp"
#include "socks4_protocol.hpp"
#include "socks5_protocol.hpp"
#include "socks_protocol.hpp"
#include "../http/inbound.hpp"

namespace mynet::handler
{

/**
     * @brief SOCKS4 / SOCKS4a 协议入站状态机处理器
     */
    class HandlerInboundSocks4 : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(std::string_view userId)>;

    private:
        Socks4Stage socks4Stage_{Socks4Stage::REQUEST};
        AuthCallback authCallback_{nullptr};

        std::string userId_{};
        bool autoReplyConnectSuccess_{true};

    public:
        HandlerInboundSocks4() noexcept
            : autoReplyConnectSuccess_(getProxyConfig().autoReplyConnectSuccess)
        {
        }
        explicit HandlerInboundSocks4(const ProxyConfig &cfg) noexcept
            : autoReplyConnectSuccess_(cfg.autoReplyConnectSuccess)
        {
        }
        ~HandlerInboundSocks4() noexcept override = default;

        HandlerInboundSocks4(const HandlerInboundSocks4 &) = delete;
        HandlerInboundSocks4 &operator=(const HandlerInboundSocks4 &) = delete;
        HandlerInboundSocks4(HandlerInboundSocks4 &&) = delete;
        HandlerInboundSocks4 &operator=(HandlerInboundSocks4 &&) = delete;

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        [[nodiscard]] Socks4Stage stage() const noexcept { return socks4Stage_; }
        [[nodiscard]] std::string_view userId() const noexcept { return userId_; }

        void configure(const ProxyConfig &cfg) noexcept { autoReplyConnectSuccess_ = cfg.autoReplyConnectSuccess; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            socks4Stage_ = Socks4Stage::REQUEST;
            userId_.clear();
            autoReplyConnectSuccess_ = getProxyConfig().autoReplyConnectSuccess;
        }

        void onMessageComplete() noexcept {}
        void onParseError(const char *reason) noexcept
        {
            (void)reason;
            socks4Stage_ = Socks4Stage::ERROR;
            setStage(InboundStage::ERROR);
        }

        void handle()
        {
            if (socks4Stage_ == Socks4Stage::REQUEST)
            {
                if (!processRequest())
                {
                    return;
                }
            }
        }

        /**
         * @brief 向客户端发送 SOCKS4 响应包 (VN=0, CD, Port, IP)
         */
        void sendReply(uint8_t replyCode, uint16_t port = 0, uint32_t ipBe = 0)
        {
            uint8_t resp[8] = {socks4::kReplyVersion,
                               replyCode,
                               static_cast<uint8_t>((port >> 8) & 0xFF),
                               static_cast<uint8_t>(port & 0xFF),
                               static_cast<uint8_t>((ipBe) & 0xFF),
                               static_cast<uint8_t>((ipBe >> 8) & 0xFF),
                               static_cast<uint8_t>((ipBe >> 16) & 0xFF),
                               static_cast<uint8_t>((ipBe >> 24) & 0xFF)};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reinterpret_cast<const char *>(resp), 8));
        }

    private:
        bool processRequest()
        {
            const size_t avail = requestBytes();
            if (avail < 8)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != socks4::kVersion)
            {
                onParseError("SOCKS4: Invalid version");
                socks4Stage_ = Socks4Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const uint8_t cmd = data[1];
            const uint16_t port = (static_cast<uint16_t>(data[2]) << 8) | static_cast<uint16_t>(data[3]);
            uint32_t ipBe = 0;
            std::memcpy(&ipBe, data + 4, 4);

            // 寻找 USERID 的结尾 '\0'
            size_t userEnd = 8;
            while (userEnd < avail && data[userEnd] != 0)
            {
                ++userEnd;
            }
            if (userEnd >= avail)
            {
                return false; // 还需要等待更多数据
            }

            std::string_view uid(reinterpret_cast<const char *>(data + 8), userEnd - 8);

            // 检查是否为 SOCKS4a 域名形式：前 3 字节为 0，第 4 字节非 0 (0.0.0.x)
            const bool isSocks4a = (data[4] == 0 && data[5] == 0 && data[6] == 0 && data[7] != 0);
            size_t totalExpected = userEnd + 1;
            std::string domain{};

            if (isSocks4a)
            {
                size_t domainEnd = totalExpected;
                while (domainEnd < avail && data[domainEnd] != 0)
                {
                    ++domainEnd;
                }
                if (domainEnd >= avail)
                {
                    return false; // 还需要等待域名结尾
                }
                domain = std::string(reinterpret_cast<const char *>(data + totalExpected), domainEnd - totalExpected);
                totalExpected = domainEnd + 1;
            }

            // 认证校验
            if (authCallback_ && !authCallback_(uid))
            {
                sendReply(socks4::kRepRejected);
                socks4Stage_ = Socks4Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                requestConsume(totalExpected);
                return false;
            }

            // 构造地址
            if (isSocks4a)
            {
                targetAddress_ = Address::fromDomain(domain, port);
            }
            else
            {
                targetAddress_ = Address::fromIPv4(ipBe, port);
            }

            command_ = cmd;
            userId_ = std::string(uid);
            requestConsume(totalExpected);

            if (cmd != socks4::kCmdConnect)
            {
                sendReply(socks4::kRepRejected);
                socks4Stage_ = Socks4Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            if (autoReplyConnectSuccess_)
            {
                sendReply(socks4::kRepSuccess, port, ipBe);
            }

            socks4Stage_ = Socks4Stage::STREAMING;
            setStage(InboundStage::STREAMING);
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
            return true;
        }
    };
/**
     * @brief SOCKS5 协议入站状态机处理器
     *
     * 派生自 HandlerInboundConnectionBase，满足 HandlerConstraint 与 MandatoryMethodConnection。
     */
    class HandlerInboundSocks5 : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(std::string_view username, std::string_view password)>;

    private:
        Socks5Stage socks5Stage_{Socks5Stage::METHOD_SELECT};
        AuthCallback authCallback_{nullptr};

        uint8_t selectedMethod_{socks5::kMethodNoAcceptable};
        bool autoReplyConnectSuccess_{true};

    public:
        HandlerInboundSocks5() noexcept
            : autoReplyConnectSuccess_(getProxyConfig().autoReplyConnectSuccess)
        {
        }
        explicit HandlerInboundSocks5(const ProxyConfig &cfg) noexcept
            : autoReplyConnectSuccess_(cfg.autoReplyConnectSuccess)
        {
        }
        ~HandlerInboundSocks5() noexcept override = default;

        HandlerInboundSocks5(const HandlerInboundSocks5 &) = delete;
        HandlerInboundSocks5 &operator=(const HandlerInboundSocks5 &) = delete;
        HandlerInboundSocks5(HandlerInboundSocks5 &&) = delete;
        HandlerInboundSocks5 &operator=(HandlerInboundSocks5 &&) = delete;

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }
        void setAutoReply(bool autoReply) noexcept { autoReplyConnectSuccess_ = autoReply; }
        void configure(const ProxyConfig &cfg) noexcept { autoReplyConnectSuccess_ = cfg.autoReplyConnectSuccess; }

        [[nodiscard]] Socks5Stage stage() const noexcept { return socks5Stage_; }
        [[nodiscard]] uint8_t selectedMethod() const noexcept { return selectedMethod_; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            socks5Stage_ = Socks5Stage::METHOD_SELECT;
            selectedMethod_ = socks5::kMethodNoAcceptable;
        }

        void handle() override
        {
            while (requestBytes() > 0)
            {
                switch (socks5Stage_)
                {
                case Socks5Stage::METHOD_SELECT:
                    if (!processMethodSelect())
                    {
                        return;
                    }
                    break;
                case Socks5Stage::AUTH:
                    if (!processAuth())
                    {
                        return;
                    }
                    break;
                case Socks5Stage::REQUEST:
                    if (!processRequest())
                    {
                        return;
                    }
                    break;
                case Socks5Stage::STREAMING:
                    return;
                case Socks5Stage::ERROR:
                    return;
                }
            }
        }

        /**
         * @brief 发送标准的 SOCKS5 握手回复包（默认 0x00 表示成功）
         *
         * 格式：VER(0x05) | REP | RSV(0x00) | ATYP(0x01) | BND.ADDR(0.0.0.0) | BND.PORT(0)
         */
        void sendReply(uint8_t replyCode, const Address *bindAddr = nullptr)
        {
            std::vector<uint8_t> frame;
            frame.reserve(32);
            frame.push_back(socks5::kVersion);
            frame.push_back(replyCode);
            frame.push_back(0x00); // RSV

            if (bindAddr != nullptr)
            {
                bindAddr->encodeSocks5(frame);
            }
            else
            {
                // 默认返回 0.0.0.0:0 (IPv4)
                frame.push_back(static_cast<uint8_t>(AddressType::IPV4));
                frame.push_back(0);
                frame.push_back(0);
                frame.push_back(0);
                frame.push_back(0);
                frame.push_back(0);
                frame.push_back(0);
            }

            [[maybe_unused]] auto _ =
                pushResponse(std::string_view(reinterpret_cast<const char *>(frame.data()), frame.size()));
        }

    private:
        /**
         * @brief 解析方法协商包
         * 格式：VER(1) | NMETHODS(1) | METHODS(NMETHODS)
         */
        bool processMethodSelect()
        {
            const size_t avail = requestBytes();
            if (avail < 2)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != socks5::kVersion)
            {
                onParseError("SOCKS5: Unsupported version");
                socks5Stage_ = Socks5Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const uint8_t nmethods = data[1];
            if (avail < static_cast<size_t>(2 + nmethods))
            {
                return false;
            }

            // 检查客户端支持的方法列表
            bool hasNoAuth = false;
            bool hasUserPass = false;
            for (size_t i = 0; i < nmethods; ++i)
            {
                uint8_t m = data[2 + i];
                if (m == socks5::kMethodNoAuth)
                {
                    hasNoAuth = true;
                }
                else if (m == socks5::kMethodUserPass)
                {
                    hasUserPass = true;
                }
            }

            requestConsume(2 + nmethods);

            // 服务端决策：若设置了 authenticator，必须走用户名密码认证；否则免密
            uint8_t chosen = socks5::kMethodNoAcceptable;
            if (authCallback_)
            {
                if (hasUserPass)
                {
                    chosen = socks5::kMethodUserPass;
                    socks5Stage_ = Socks5Stage::AUTH;
                }
                else
                {
                    chosen = socks5::kMethodNoAcceptable;
                    socks5Stage_ = Socks5Stage::ERROR;
                    setStage(InboundStage::ERROR);
                    setCloseAfterResponse(true);
                }
            }
            else
            {
                if (hasNoAuth)
                {
                    chosen = socks5::kMethodNoAuth;
                    socks5Stage_ = Socks5Stage::REQUEST;
                }
                else
                {
                    chosen = socks5::kMethodNoAcceptable;
                    socks5Stage_ = Socks5Stage::ERROR;
                    setStage(InboundStage::ERROR);
                    setCloseAfterResponse(true);
                }
            }

            selectedMethod_ = chosen;

            // 回复客户端协商结果：VER(0x05) | METHOD(1B)
            char reply[2] = {static_cast<char>(socks5::kVersion), static_cast<char>(chosen)};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reply, 2));

            return socks5Stage_ != Socks5Stage::ERROR;
        }

        /**
         * @brief 解析用户名/密码认证包 (RFC 1929)
         * 格式：VER(1=0x01) | ULEN(1) | UNAME(ULEN) | PLEN(1) | PASSWD(PLEN)
         */
        bool processAuth()
        {
            const size_t avail = requestBytes();
            if (avail < 2)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != socks5::kSubnegotiationVersion)
            {
                onParseError("SOCKS5 Auth: Invalid subnegotiation version");
                socks5Stage_ = Socks5Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const uint8_t ulen = data[1];
            if (avail < static_cast<size_t>(2 + ulen + 1))
            {
                return false;
            }

            const uint8_t plen = data[2 + ulen];
            const size_t totalExpected = 2 + ulen + 1 + plen;
            if (avail < totalExpected)
            {
                return false;
            }

            std::string_view uname(reinterpret_cast<const char *>(data + 2), ulen);
            std::string_view passwd(reinterpret_cast<const char *>(data + 2 + ulen + 1), plen);

            bool ok = false;
            if (authCallback_)
            {
                ok = authCallback_(uname, passwd);
            }

            requestConsume(totalExpected);

            // 回复认证状态包：VER(0x01) | STATUS(0x00=成功, 其余=失败)
            char reply[2] = {static_cast<char>(socks5::kSubnegotiationVersion), static_cast<char>(ok ? 0x00 : 0xFF)};
            [[maybe_unused]] auto _ = pushResponse(std::string_view(reply, 2));

            if (ok)
            {
                socks5Stage_ = Socks5Stage::REQUEST;
                return true;
            }
            else
            {
                socks5Stage_ = Socks5Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }
        }

        /**
         * @brief 解析目标命令请求包
         * 格式：VER(1=0x05) | CMD(1) | RSV(1=0x00) | ATYP + ADDR + PORT
         */
        bool processRequest()
        {
            const size_t avail = requestBytes();
            if (avail < 4)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            if (data[0] != socks5::kVersion)
            {
                onParseError("SOCKS5: Invalid request version");
                socks5Stage_ = Socks5Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            const uint8_t cmd = data[1];
            // data[2] 为 RSV (0x00)

            size_t addrConsumed = 0;
            std::span<const uint8_t> addrSpan(data + 3, avail - 3);
            auto target = Address::decodeSocks5(addrSpan, addrConsumed);
            if (!target.has_value())
            {
                return false;
            }

            const size_t totalConsumed = 3 + addrConsumed;
            command_ = cmd;
            targetAddress_ = std::move(target);
            requestConsume(totalConsumed);

            if (cmd != socks5::kCmdConnect)
            {
                sendReply(socks5::kRepCommandNotSupported);
                socks5Stage_ = Socks5Stage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            if (autoReplyConnectSuccess_)
            {
                sendReply(socks5::kRepSuccess);
            }

            socks5Stage_ = Socks5Stage::STREAMING;
            setStage(InboundStage::STREAMING);
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
            return true;
        }
    };
/**
     * @brief 统一 SOCKS 入站服务端处理器
     *
     * 自动嗅探客户端发起的首字节协议版本号：
     * - 0x04: 路由至 SOCKS4 / SOCKS4a 处理逻辑
     * - 0x05: 路由至 SOCKS5 (RFC 1928 / RFC 1929) 处理逻辑
     */
    class HandlerInboundSocks : public MuxInboundHandler<HandlerInboundSocks4, HandlerInboundSocks5>
    {
    public:
        using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

    private:
        SocksProtocolVersion version_{SocksProtocolVersion::UNKNOWN};
        ProxyConfig proxyCfg_{};
        bool hasCustomProxyCfg_{false};
        AuthCallback authCallback_{nullptr};
        HandlerInboundSocks4 *s4Ptr_{nullptr};
        HandlerInboundSocks5 *s5Ptr_{nullptr};

    public:
        HandlerInboundSocks() noexcept = default;
        explicit HandlerInboundSocks(const ProxyConfig &cfg) noexcept
            : proxyCfg_(cfg),
              hasCustomProxyCfg_(true)
        {
        }
        ~HandlerInboundSocks() noexcept override = default;

        HandlerInboundSocks(const HandlerInboundSocks &) = delete;
        HandlerInboundSocks &operator=(const HandlerInboundSocks &) = delete;
        HandlerInboundSocks(HandlerInboundSocks &&) = delete;
        HandlerInboundSocks &operator=(HandlerInboundSocks &&) = delete;

        void setAuthenticator(AuthCallback cb) noexcept
        {
            authCallback_ = std::move(cb);
            if (s5Ptr_ != nullptr)
            {
                s5Ptr_->setAuthenticator(authCallback_);
            }
            if (s4Ptr_ != nullptr && authCallback_)
            {
                auto fn = authCallback_;
                s4Ptr_->setAuthenticator([fn](std::string_view uid) { return fn(uid, ""); });
            }
        }

        [[nodiscard]] SocksProtocolVersion version() const noexcept { return version_; }

        [[nodiscard]] const std::optional<Address> &targetAddress() const noexcept
        {
            if (s4Ptr_ != nullptr)
            {
                return s4Ptr_->targetAddress();
            }
            if (s5Ptr_ != nullptr)
            {
                return s5Ptr_->targetAddress();
            }
            return targetAddress_;
        }

        void configure(const ProxyConfig &cfg) noexcept
        {
            proxyCfg_ = cfg;
            hasCustomProxyCfg_ = true;
            if (s4Ptr_ != nullptr)
                s4Ptr_->configure(cfg);
            if (s5Ptr_ != nullptr)
                s5Ptr_->configure(cfg);
        }

        void reset() noexcept override
        {
            MuxInboundHandler::reset();
            version_ = SocksProtocolVersion::UNKNOWN;
            s4Ptr_ = nullptr;
            s5Ptr_ = nullptr;
        }

        void handle() override
        {
            if (version_ == SocksProtocolVersion::UNKNOWN)
            {
                if (requestBytes() == 0)
                {
                    return;
                }
                const uint8_t firstByte = static_cast<uint8_t>(*requestBegin());
                if (firstByte == socks4::kVersion)
                {
                    version_ = SocksProtocolVersion::SOCKS4;
                    s4Ptr_ = hasCustomProxyCfg_ ? &emplaceChild<HandlerInboundSocks4>(proxyCfg_)
                                                : &emplaceChild<HandlerInboundSocks4>();
                    if (authCallback_)
                    {
                        auto fn = authCallback_;
                        s4Ptr_->setAuthenticator([fn](std::string_view uid) { return fn(uid, ""); });
                    }
                }
                else if (firstByte == socks5::kVersion)
                {
                    version_ = SocksProtocolVersion::SOCKS5;
                    s5Ptr_ = hasCustomProxyCfg_ ? &emplaceChild<HandlerInboundSocks5>(proxyCfg_)
                                                : &emplaceChild<HandlerInboundSocks5>();
                    if (authCallback_)
                    {
                        s5Ptr_->setAuthenticator(authCallback_);
                    }
                }
                else
                {
                    onParseError("SOCKS: Unknown protocol version");
                    setCloseAfterResponse(true);
                    return;
                }
            }

            if (Handler *child = activeChild(); child != nullptr)
            {
                driveChild(*child);
            }
        }
    };
/**
         * @brief 混合代理入站状态机 (自动自适应 SOCKS4 / SOCKS5 与 HTTP Proxy)
         */
        class HandlerInboundMixed : public MuxInboundHandler<HandlerInboundSocks, HandlerInboundHttpProxy>
        {
        public:
            using AuthCallback = std::function<bool(std::string_view user, std::string_view pass)>;

        private:
            enum class Mode
            {
                UNKNOWN,
                SOCKS,
                HTTP
            };
            Mode mode_{Mode::UNKNOWN};
            AuthCallback authCallback_{nullptr};

        public:
            HandlerInboundMixed() noexcept = default;

            void setAuthenticator(AuthCallback cb) noexcept
            {
                authCallback_ = std::move(cb);
                if (auto *s = std::get_if<HandlerInboundSocks>(&activeVariant_); s != nullptr)
                {
                    s->setAuthenticator(authCallback_);
                }
                else if (auto *h = std::get_if<HandlerInboundHttpProxy>(&activeVariant_); h != nullptr)
                {
                    h->setAuthenticator(authCallback_);
                }
            }

            void reset() noexcept override
            {
                MuxInboundHandler::reset();
                mode_ = Mode::UNKNOWN;
            }

            void handle() override
            {
                if (mode_ == Mode::UNKNOWN)
                {
                    if (requestBytes() == 0)
                        return;
                    const uint8_t b = static_cast<uint8_t>(*requestBegin());
                    if (b == 0x04 || b == 0x05)
                    {
                        mode_ = Mode::SOCKS;
                        auto &s = emplaceChild<HandlerInboundSocks>();
                        if (authCallback_)
                            s.setAuthenticator(authCallback_);
                    }
                    else
                    {
                        mode_ = Mode::HTTP;
                        auto &h = emplaceChild<HandlerInboundHttpProxy>();
                        if (authCallback_)
                            h.setAuthenticator(authCallback_);
                    }
                }

                if (Handler *child = activeChild(); child != nullptr)
                {
                    driveChild(*child);
                }
            }
        };
} // namespace mynet::handler
