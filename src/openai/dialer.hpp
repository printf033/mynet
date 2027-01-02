#pragma once

#include "../connection.hpp"
#include "../dialer.hpp"
#include "outbound.hpp"
#include "../http/outbound.hpp"
#include "../reactor.hpp"

#include <chrono>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

namespace mynet
{

    /**
     * @brief OpenAI 兼容协议出站拨号器 (DialerOpenAi)
     *
     * 与 DialerVless / DialerHttp 对等：
     *  - 复用 Dialer/Connector 完成非阻塞 TCP 建连、SO_MARK / bindInterface / StickyIpCache；
     *  - 复用 TransportPipeline (TlsTransport) 完成 HTTPS/TLS 握手；
     *  - 复用通用 HTTP outbound 与 Reactor<>
     *    实现流式与非流式 Chat Completions 调用。
     */
    class DialerOpenAi : public Dialer
    {
    private:
        std::string serverHost_{};
        uint16_t serverPort_{443};
        std::string basePath_{std::string(openai::kDefaultBasePath)};
        std::string apiKey_{};
        std::string defaultModel_{std::string(openai::kDefaultModel)};
        http::HTTP_VERSION httpVersion_{http::HTTP_VERSION::HTTP1};
        handler::HandlerOutboundHttp::ClientLoopHooks loopHooks_{};

        [[nodiscard]] static std::string withoutHttp2Alpn(std::string_view protocols)
        {
            std::string result;
            while (!protocols.empty())
            {
                const size_t comma = protocols.find(',');
                std::string_view token = protocols.substr(0, comma);
                protocols = comma == std::string_view::npos ? std::string_view{} : protocols.substr(comma + 1);
                while (!token.empty() && (token.front() == ' ' || token.front() == '\t'))
                {
                    token.remove_prefix(1);
                }
                while (!token.empty() && (token.back() == ' ' || token.back() == '\t'))
                {
                    token.remove_suffix(1);
                }
                if (!token.empty() && token != "h2")
                {
                    if (!result.empty())
                    {
                        result.push_back(',');
                    }
                    result.append(token);
                }
            }
            return result;
        }

    public:
        DialerOpenAi(std::string tag, std::string serverHost, uint16_t serverPort, std::string apiKey = "",
                     std::string defaultModel = std::string(openai::kDefaultModel),
                     std::string basePath = std::string(openai::kDefaultBasePath), DialerOptions options = {})
            : Dialer(std::move(tag), "openai", std::move(options)),
              serverHost_(std::move(serverHost)),
              serverPort_(serverPort == 0 ? 443 : serverPort),
              basePath_(basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath)),
              apiKey_(std::move(apiKey)),
              defaultModel_(defaultModel.empty() ? std::string(openai::kDefaultModel) : std::move(defaultModel))
        {
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
        }

        /**
         * @brief 从 URL（如 https://api.openai.com/v1 或 http://127.0.0.1:8080/v1）构造拨号器
         */
        [[nodiscard]] static Result<std::shared_ptr<DialerOpenAi>>
        fromUrl(std::string tag, std::string_view baseUrl, std::string apiKey = "",
                std::string defaultModel = std::string(openai::kDefaultModel), DialerOptions options = {})
        {
            auto parsed = handler::HandlerOutboundHttp::parseUrl(baseUrl);
            if (!parsed)
            {
                return std::unexpected(ERR::ADDR_INVALID);
            }
            std::string bp = parsed->path;
            while (bp.size() > 1 && bp.back() == '/')
            {
                bp.pop_back();
            }
            if (bp.empty())
            {
                bp = "/";
            }
            auto dl = std::make_shared<DialerOpenAi>(std::move(tag), parsed->host, parsed->port, std::move(apiKey),
                                                     std::move(defaultModel), std::move(bp), std::move(options));
            transport::TransportConfig tCfg = dl->transportConfig();
            tCfg.enableTls = parsed->https;
            if (parsed->https && !tCfg.tlsConfigured)
            {
                return std::unexpected(ERR::SSL_CONFIG_FAILED);
            }
            if (parsed->https && tCfg.sni.empty())
            {
                tCfg.sni = parsed->host;
            }
            dl->setTransportConfig(std::move(tCfg));
            return dl;
        }

        [[nodiscard]] std::string_view serverHost() const noexcept override { return serverHost_; }
        [[nodiscard]] uint16_t serverPort() const noexcept override { return serverPort_; }
        [[nodiscard]] std::string_view basePath() const noexcept { return basePath_; }
        [[nodiscard]] std::string_view apiKey() const noexcept { return apiKey_; }
        [[nodiscard]] std::string_view defaultModel() const noexcept { return defaultModel_; }

        inline void setApiKey(std::string apiKey) { apiKey_ = std::move(apiKey); }
        inline void setDefaultModel(std::string model) { defaultModel_ = std::move(model); }

        /**
         * @brief 设置 OpenAI 上游的 HTTP 版本。
         *
         * HTTPS prefers HTTP/2 through TLS ALPN and falls back to HTTP/1.1 when needed.
         * Plain HTTP uses HTTP/2 prior knowledge.
         */
        inline void setHttpVersion(http::HTTP_VERSION version)
        {
            auto cfg = transportConfig_;
            httpVersion_ = version;
            cfg.tls.alpnProtocols =
                version == http::HTTP_VERSION::HTTP2 ? "h2,http/1.1" : withoutHttp2Alpn(cfg.tls.alpnProtocols);
            setTransportConfig(std::move(cfg));
        }
        [[nodiscard]] inline http::HTTP_VERSION httpVersion() const noexcept { return httpVersion_; }

        inline void setLoopHooks(handler::HandlerOutboundHttp::ClientLoopHooks hooks)
        {
            loopHooks_ = std::move(hooks);
        }
        [[nodiscard]] inline const handler::HandlerOutboundHttp::ClientLoopHooks &loopHooks() const noexcept
        {
            return loopHooks_;
        }
        inline void setBasePath(std::string basePath)
        {
            basePath_ = basePath.empty() ? std::string(openai::kDefaultBasePath) : std::move(basePath);
            while (basePath_.size() > 1 && basePath_.back() == '/')
            {
                basePath_.pop_back();
            }
        }

        Result<OutboundDialResult> dialForwarder(const Address &target, DialContext ctx = {}) override
        {
            if (httpVersion_ == http::HTTP_VERSION::HTTP2)
            {
                return dialForwarderHelper<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2>>(serverHost_, serverPort_, target,
                                                                                 ctx);
            }
            return dialForwarderHelper<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>>(serverHost_, serverPort_, target, ctx);
        }

        Result<int> dialDatagram(const Address &target) override
        {
            (void)target;
            return std::unexpected(ERR::CONNECT_FAILED);
        }

        /**
         * @brief 通过 mynet 连接与协议栈向 OpenAI 兼容上游发起一次 Chat Completions 调用（支持实时 SSE 流式）
         */
        [[nodiscard]] openai::ChatCompletionOutcome
        dialChat(openai::ChatCompletionRequest req,
                 handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>::DeltaCallback onDelta = nullptr,
                 std::stop_token stopToken = {},
                 std::chrono::milliseconds timeout = std::chrono::seconds(120),
                 const handler::HandlerOutboundHttp::ClientLoopHooks *hooksOverride = nullptr,
                 std::string_view outboundOverride = {},
                 std::string_view inboundTag = "agent")
        {
            openai::ChatCompletionOutcome errOut;
            if (serverHost_.empty() || serverPort_ == 0)
            {
                errOut.error = "OpenAI upstream host/port is not configured";
                return errOut;
            }
            if (stopToken.stop_requested())
            {
                errOut.error = "request cancelled";
                return errOut;
            }
            if (req.model.empty())
            {
                req.model = defaultModel_;
            }

            const handler::HandlerOutboundHttp::ClientLoopHooks &hooks =
                (hooksOverride != nullptr) ? *hooksOverride : loopHooks_;

            const Address target = Address::fromHostPort(serverHost_, serverPort_);
            if (httpVersion_ == http::HTTP_VERSION::HTTP3)
            {
                auto udpRes = dialUdp(serverHost_, serverPort_);
                if (!udpRes)
                {
                    errOut.error = "cannot open UDP socket to " + serverHost_ + ":" + std::to_string(serverPort_);
                    return errOut;
                }
                const int udpFd = *udpRes;
                sockaddr_in peerAddr{};
                socklen_t peerLen = sizeof(peerAddr);
                (void)::getpeername(udpFd, reinterpret_cast<sockaddr *>(&peerAddr), &peerLen);

                auto state = std::make_shared<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>::SharedState>();
                auto wait = std::make_shared<handler::HandlerOutboundHttp::ClientWaitBlock>();
                wait->touchActivity();

                auto h = std::make_unique<handler::HandlerOutboundOpenAiHttp3>(
                    udpFd, serverHost_, serverPort_, basePath_, apiKey_, std::move(req), target, state,
                    [onDelta = std::move(onDelta), wait](const openai::StreamDelta &d)
                    {
                        wait->touchActivity();
                        if (onDelta)
                        {
                            onDelta(d);
                        }
                    },
                    [wait](openai::ChatCompletionOutcome)
                    {
                        std::function<void()> notify;
                        {
                            std::lock_guard<std::mutex> lk(wait->mu);
                            notify = wait->onDoneNotify;
                        }
                        if (notify)
                        {
                            notify();
                        }
                    },
                    transportConfig_.tls.caFile);

                handler::HandlerOutboundHttp::runClientHandlerOnEngine(
                    udpFd, peerAddr, std::move(h), state, state->outcome.error,
                    nullptr, serverHost_, hooks, wait, timeout, stopToken,
                    "incomplete OpenAI HTTP/3 response", nullptr);
                return std::move(state->outcome);
            }

            auto state = std::make_shared<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>::SharedState>();
            auto makeDeltaCallback = [onDelta](const std::shared_ptr<handler::HandlerOutboundHttp::ClientWaitBlock> &wait)
            {
                return [onDelta, wait](const openai::StreamDelta &d)
                {
                    wait->touchActivity();
                    if (onDelta)
                    {
                        onDelta(d);
                    }
                };
            };
            auto makeCompleteCallback =
                [](const std::shared_ptr<handler::HandlerOutboundHttp::ClientWaitBlock> &wait)
            {
                return [wait](openai::ChatCompletionOutcome)
                {
                    std::function<void()> notify;
                    {
                        std::lock_guard<std::mutex> lk(wait->mu);
                        notify = wait->onDoneNotify;
                    }
                    if (notify)
                    {
                        notify();
                    }
                };
            };

            int dialFd = -1;
            sockaddr_in peerAddr{};
            std::unique_ptr<Handler> proxyHandler;
            auto openConnection = [&]() -> bool
            {
                dialFd = -1;
                peerAddr = {};
                proxyHandler.reset();
                if (hooks.routeAndDialTunnel)
                {
                    handler::HandlerOutboundHttp::RoutedDialResult routed;
                    if (!hooks.routeAndDialTunnel(target, outboundOverride, inboundTag, routed, errOut.error))
                    {
                        return false;
                    }
                    dialFd = routed.fd;
                    peerAddr = routed.peerAddr;
                    proxyHandler = std::move(routed.proxyHandler);
                }
                else if (hooks.routeAndDial)
                {
                    if (!hooks.routeAndDial(target, dialFd, peerAddr, errOut.error))
                    {
                        return false;
                    }
                }
                else
                {
                    auto dialRes = dialTcp(serverHost_, serverPort_);
                    if (!dialRes)
                    {
                        errOut.error = "cannot connect to " + serverHost_ + ":" + std::to_string(serverPort_);
                        return false;
                    }
                    dialFd = dialRes->fd;
                    peerAddr = dialRes->peerAddr;
                }
                return true;
            };
            auto makeClient = [&](http::HTTP_VERSION version,
                                  const std::shared_ptr<handler::HandlerOutboundHttp::ClientWaitBlock> &wait)
                -> std::unique_ptr<Handler>
            {
                auto deltaCallback = makeDeltaCallback(wait);
                auto completeCallback = makeCompleteCallback(wait);
                if (version == http::HTTP_VERSION::HTTP2)
                {
                    return std::make_unique<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp2>>(
                        serverHost_, serverPort_, basePath_, apiKey_, req, target, state, deltaCallback,
                        completeCallback, transportConfig_.enableTls);
                }
                return std::make_unique<handler::HandlerOutboundOpenAi<handler::HandlerOutboundHttp>>(
                    serverHost_, serverPort_, basePath_, apiKey_, req, target, state, deltaCallback,
                    completeCallback, transportConfig_.enableTls);
            };

            const bool useTransport =
                transportConfig_.enableTls || transportConfig_.type != transport::TransportType::TCP;
            auto runAttempt = [&](http::HTTP_VERSION version) -> bool
            {
                if (!openConnection())
                {
                    return false;
                }
                auto wait = std::make_shared<handler::HandlerOutboundHttp::ClientWaitBlock>();
                wait->touchActivity();
                auto client = makeClient(version, wait);
                transport::TransportConfig attemptTransportConfig = transportConfig_;
                if (version == http::HTTP_VERSION::HTTP1 && httpVersion_ == http::HTTP_VERSION::HTTP2)
                {
                    attemptTransportConfig.tls.alpnProtocols = withoutHttp2Alpn(attemptTransportConfig.tls.alpnProtocols);
                }
                handler::HandlerOutboundHttp::runClientHandlerOnEngine(
                    dialFd, peerAddr, std::move(client), state, state->outcome.error,
                    useTransport ? &attemptTransportConfig : nullptr, serverHost_, hooks, wait, timeout, stopToken,
                    "incomplete OpenAI response", std::move(proxyHandler));
                return true;
            };
            if (!runAttempt(httpVersion_ == http::HTTP_VERSION::HTTP2 ? http::HTTP_VERSION::HTTP2
                                                                       : http::HTTP_VERSION::HTTP1))
            {
                return errOut;
            }
            if (state->retryHttp1 && httpVersion_ == http::HTTP_VERSION::HTTP2 && !stopToken.stop_requested())
            {
                state->outcome = {};
                state->completed = false;
                state->isSse = false;
                state->retryHttp1 = false;
                if (!runAttempt(http::HTTP_VERSION::HTTP1))
                {
                    return errOut;
                }
            }
            return std::move(state->outcome);
        }
    };

} // namespace mynet
