#pragma once

/**
 * @file proxyTunnelTransport.hpp
 * @brief 将任意代理出站协议处理器 (HandlerOutbound) 适配为 TransportPipeline 中的一层 (ITransport)。
 *
 * 用于在不引入 socketpair / 假入站 / Forwarder 额外转发的情况下，将 OpenAI / HTTP 客户端
 * 协议栈直接叠在任意代理节点之上：
 *   Line <-> [Proxy TLS/REALITY/WS/gRPC] <-> ProxyTunnelTransport(SOCKS5/Trojan/VLESS/SS/HTTP...)
 *        <-> [Target TLS] <-> HandlerOutboundOpenAi / HandlerWebFetchClient
 */

#include "handler.hpp"
#include "transport.hpp"

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace mynet::transport
{

    class ProxyTunnelTransport final : public ITransport
    {
    private:
        std::unique_ptr<Handler> proxy_{nullptr};
        TransportState state_{TransportState::INITIAL};
        RequestBuffer codecRxBuf_{};

        [[nodiscard]] TransportState syncState() noexcept
        {
            if (proxy_ == nullptr)
            {
                state_ = TransportState::FAILED;
                return state_;
            }
            switch (proxy_->outboundStage())
            {
            case handler::OutboundStage::STREAMING:
                state_ = TransportState::STREAMING;
                break;
            case handler::OutboundStage::ERROR:
                state_ = TransportState::FAILED;
                break;
            case handler::OutboundStage::CONNECTING:
                if (state_ == TransportState::INITIAL)
                {
                    state_ = TransportState::HANDSHAKING;
                }
                break;
            case handler::OutboundStage::INITIAL:
            default:
                break;
            }
            return state_;
        }

        [[nodiscard]] static Result<> drainQueue(ResponseQueue &src, ResponseQueue &dst) noexcept
        {
            while (!src.empty())
            {
                auto pkt = std::move(src.front());
                src.pop();
                if (!pkt.bytes.empty())
                {
                    if (auto r = dst.emplace(std::move(pkt.bytes)); !r)
                    {
                        return r;
                    }
                }
            }
            return {};
        }

        [[nodiscard]] static std::string drainQueueToString(ResponseQueue &src)
        {
            std::string out;
            while (!src.empty())
            {
                auto pkt = std::move(src.front());
                src.pop();
                if (!pkt.bytes.empty())
                {
                    out.append(pkt.bytes);
                }
            }
            return out;
        }

    public:
        explicit ProxyTunnelTransport(std::unique_ptr<Handler> proxyHandler) noexcept
            : proxy_(std::move(proxyHandler))
        {
            if (proxy_ == nullptr)
            {
                state_ = TransportState::FAILED;
            }
        }

        [[nodiscard]] TransportType type() const noexcept override { return TransportType::TCP; }
        [[nodiscard]] TransportState state() const noexcept override
        {
            return const_cast<ProxyTunnelTransport *>(this)->syncState();
        }
        [[nodiscard]] bool isReady() const noexcept override
        {
            return const_cast<ProxyTunnelTransport *>(this)->syncState() == TransportState::STREAMING;
        }
        [[nodiscard]] bool isPassthrough() const noexcept override { return false; }
        [[nodiscard]] bool blocksOuterSslOffload() const noexcept override { return true; }

        void reset() noexcept override
        {
            codecRxBuf_.reset();
            if (proxy_ != nullptr)
            {
                proxy_->reset();
                state_ = TransportState::INITIAL;
            }
            else
            {
                state_ = TransportState::FAILED;
            }
        }

        [[nodiscard]] std::optional<std::string> startHandshake() override
        {
            if (proxy_ == nullptr)
            {
                state_ = TransportState::FAILED;
                return std::nullopt;
            }
            state_ = TransportState::HANDSHAKING;
            proxy_->handle();
            std::string out = drainQueueToString(proxy_->responseQueue());
            (void)syncState();
            if (state_ == TransportState::FAILED || out.empty())
            {
                return std::nullopt;
            }
            return out;
        }

        [[nodiscard]] Result<> onWireInput(std::span<const uint8_t> wireIn, RequestBuffer &appOut,
                                           ResponseQueue &wireOut) override
        {
            if (proxy_ == nullptr || syncState() == TransportState::FAILED)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }

            if (proxy_->codecMode())
            {
                if (!wireIn.empty())
                {
                    if (auto r = codecRxBuf_.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size()); !r)
                    {
                        return r;
                    }
                }
                if (codecRxBuf_.readableBytes() > 0)
                {
                    if (auto r = proxy_->onWireDecode(codecRxBuf_, appOut); !r)
                    {
                        state_ = TransportState::FAILED;
                        return r;
                    }
                }
                if (auto r = drainQueue(proxy_->responseQueue(), wireOut); !r)
                {
                    return r;
                }
                if (syncState() == TransportState::FAILED)
                {
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                return {};
            }

            if (proxy_->outboundStage() == handler::OutboundStage::STREAMING)
            {
                if (!wireIn.empty())
                {
                    return appOut.append(reinterpret_cast<const char *>(wireIn.data()), wireIn.size());
                }
                return {};
            }

            if (!wireIn.empty())
            {
                if (auto r = proxy_->appendRequest(reinterpret_cast<const char *>(wireIn.data()),
                                                   static_cast<ssize_t>(wireIn.size()));
                    !r)
                {
                    return r;
                }
            }

            proxy_->handle();
            if (auto r = drainQueue(proxy_->responseQueue(), wireOut); !r)
            {
                return r;
            }
            if (syncState() == TransportState::FAILED)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (proxy_->outboundStage() == handler::OutboundStage::STREAMING && proxy_->requestBytes() > 0)
            {
                const size_t avail = proxy_->requestBytes();
                if (auto r = appOut.append(proxy_->requestBegin(), avail); !r)
                {
                    return r;
                }
                proxy_->requestConsume(avail);
            }
            return {};
        }

        [[nodiscard]] Result<> onAppOutput(std::span<const uint8_t> appIn, ResponseQueue &wireOut) override
        {
            if (appIn.empty())
            {
                return {};
            }
            if (proxy_ == nullptr || syncState() == TransportState::FAILED)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (proxy_->codecMode())
            {
                std::string_view sv(reinterpret_cast<const char *>(appIn.data()), appIn.size());
                return proxy_->onEncodePayload(sv, wireOut);
            }
            return wireOut.emplace(reinterpret_cast<const char *>(appIn.data()), appIn.size());
        }
    };

} // namespace mynet::transport
