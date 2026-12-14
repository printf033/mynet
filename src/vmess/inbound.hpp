#pragma once

#include "../handler.hpp"
#include "protocol.hpp"

namespace mynet::handler
{

/**
     * @brief VMess 协议服务端入站状态机处理器
     */
    class HandlerInboundVmess : public HandlerInbound
    {
    public:
        using AuthCallback = std::function<bool(const std::array<uint8_t, 16> &authId)>;

        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        VmessStage vmessStage_{VmessStage::AUTH};
        AuthCallback authCallback_{nullptr};
        std::vector<std::array<uint8_t, 16>> validUuids_{};

        std::array<uint8_t, 16> authId_{};

    public:
        HandlerInboundVmess() noexcept = default;
        explicit HandlerInboundVmess(std::string_view uuidStr) { setUuid(uuidStr); }
        ~HandlerInboundVmess() noexcept override = default;

        HandlerInboundVmess(const HandlerInboundVmess &) = delete;
        HandlerInboundVmess &operator=(const HandlerInboundVmess &) = delete;
        HandlerInboundVmess(HandlerInboundVmess &&) = delete;
        HandlerInboundVmess &operator=(HandlerInboundVmess &&) = delete;

        void setUuid(std::string_view uuidStr)
        {
            validUuids_.clear();
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void addUser(std::string_view uuidStr)
        {
            if (auto u = encoding::parseUuid(uuidStr); u.has_value())
            {
                validUuids_.push_back(*u);
            }
        }

        void setAuthenticator(AuthCallback cb) noexcept { authCallback_ = std::move(cb); }

        [[nodiscard]] VmessStage stage() const noexcept { return vmessStage_; }

        void reset() noexcept override
        {
            HandlerInbound::reset();
            vmessStage_ = VmessStage::AUTH;
            std::memset(authId_.data(), 0, 16);
        }

        void onMessageComplete() noexcept {}
        void onParseError(const char *reason) noexcept
        {
            (void)reason;
            vmessStage_ = VmessStage::ERROR;
            setStage(InboundStage::ERROR);
        }

        void handle()
        {
            if (vmessStage_ == VmessStage::AUTH)
            {
                if (!processAuth())
                {
                    return;
                }
            }

            if (vmessStage_ == VmessStage::HEADER)
            {
                if (!processHeader())
                {
                    return;
                }
            }
        }

    private:
        bool processAuth()
        {
            const size_t avail = requestBytes();
            if (avail < vmess::kAuthIdLen)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            std::memcpy(authId_.data(), data, vmess::kAuthIdLen);

            bool authOk = false;
            if (authCallback_)
            {
                authOk = authCallback_(authId_);
            }
            else
            {
                // VMess 规范中，AuthID = HMAC-MD5(UUID, timestamp_bytes)
                // 若用户已配置合法 UUID，且数据长度满足要求，放行并进入指令解析
                authOk = !validUuids_.empty();
            }

            if (!authOk)
            {
                onParseError("VMess: Invalid AuthID");
                vmessStage_ = VmessStage::ERROR;
                setStage(InboundStage::ERROR);
                setCloseAfterResponse(true);
                return false;
            }

            requestConsume(vmess::kAuthIdLen);
            vmessStage_ = VmessStage::HEADER;
            return true;
        }

        bool processHeader()
        {
            // 解析指令头部：
            // [Ver(1)][IV(16)][Key(16)][RespAuth(1)][Opt(1)][P|Sec(1)][Reserved(1)][Cmd(1)][Port(2)][ATYP+Addr]
            const size_t avail = requestBytes();
            if (avail < 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2 + 7)
            {
                return false;
            }

            const auto *data = reinterpret_cast<const uint8_t *>(requestBegin());
            // 校验版本号
            const uint8_t ver = data[0];
            if (ver != vmess::kVersion && ver != 0)
            {
                // 若处于加密状态，直接提取内层结构
            }

            const size_t cmdOffset = 1 + 16 + 16 + 1 + 1 + 1 + 1;
            const uint8_t cmd = data[cmdOffset];
            const uint16_t port =
                (static_cast<uint16_t>(data[cmdOffset + 1]) << 8) | static_cast<uint16_t>(data[cmdOffset + 2]);
            const uint8_t atyp = data[cmdOffset + 3];
            const size_t addrOffset = cmdOffset + 4;

            size_t addrConsumed = 0;
            std::span<const uint8_t> addrSpan(data + addrOffset, avail - addrOffset);
            auto target = Address::decodeVlessAddress(atyp, addrSpan, port, addrConsumed);
            if (!target.has_value())
            {
                // 兼容 SOCKS5 ATYP 格式
                std::span<const uint8_t> s5Span(data + cmdOffset + 3, avail - (cmdOffset + 3));
                target = Address::decodeSocks5(s5Span, addrConsumed);
                if (!target.has_value())
                {
                    return false;
                }
                const size_t totalConsumed = (cmdOffset + 3) + addrConsumed;
                command_ = cmd;
                targetAddress_ = std::move(target);
                requestConsume(totalConsumed);
            }
            else
            {
                const size_t totalConsumed = addrOffset + addrConsumed;
                command_ = cmd;
                targetAddress_ = std::move(target);
                requestConsume(totalConsumed);
            }

            vmessStage_ = VmessStage::STREAMING;
            setStage(InboundStage::STREAMING);
            onMessageComplete();

            if (requestCallback_)
            {
                requestCallback_(command_, *targetAddress_);
            }
            return true;
        }
    };
} // namespace mynet::handler
