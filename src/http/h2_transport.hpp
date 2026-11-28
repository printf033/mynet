#pragma once

/**
 * @file http/h2_transport.hpp
 * @brief HTTP/2 流式传输层适配器 (ITransport, 兼容 v2rayhttp / H2)
 */

#include "../transport.hpp"
#include "v2/frame.hpp"
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace mynet::http
{

    class Http2Transport final : public mynet::transport::ITransport
    {
    private:
        bool isServer_{false};
        std::string path_{"/"};
        std::string host_{};
        mynet::transport::TransportState state_{mynet::transport::TransportState::INITIAL};
        std::vector<uint8_t> rxBuf_{};
        bool prefaceDone_{false};
        bool headersDone_{false};
        uint32_t streamId_{1};

        static constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        static void appendFrame(std::string &out, uint8_t type, uint8_t flags, uint32_t sid,
                                std::span<const uint8_t> payload)
        {
            const uint32_t len = static_cast<uint32_t>(payload.size());
            out.push_back(static_cast<char>((len >> 16) & 0xff));
            out.push_back(static_cast<char>((len >> 8) & 0xff));
            out.push_back(static_cast<char>(len & 0xff));
            out.push_back(static_cast<char>(type));
            out.push_back(static_cast<char>(flags));
            out.push_back(static_cast<char>((sid >> 24) & 0x7f));
            out.push_back(static_cast<char>((sid >> 16) & 0xff));
            out.push_back(static_cast<char>((sid >> 8) & 0xff));
            out.push_back(static_cast<char>(sid & 0xff));
            if (!payload.empty())
            {
                out.append(reinterpret_cast<const char *>(payload.data()), payload.size());
            }
        }

        static std::string encodeMinimalHeaders(bool isRequest, std::string_view path, std::string_view host)
        {
            std::string h;
            if (isRequest)
            {
                // :method PUT/POST (literal without indexing, idx 2)
                h.push_back(0x00);
                h.push_back(0x03);
                h.append("PUT");
                // :path
                h.push_back(0x04);
                h.push_back(static_cast<char>(path.size() & 0x7f));
                h.append(path);
                // :scheme https (index 7)
                h.push_back(static_cast<char>(0x87));
                if (!host.empty())
                {
                    h.push_back(0x01);
                    h.push_back(static_cast<char>(host.size() & 0x7f));
                    h.append(host);
                }
            }
            else
            {
                // :status 200 (index 8)
                h.push_back(static_cast<char>(0x88));
            }
            return h;
        }

    public:
        Http2Transport(bool isServer, std::string path = "/", std::string host = "")
            : isServer_(isServer),
              path_(path.empty() ? std::string("/") : std::move(path)),
              host_(std::move(host))
        {
        }

        [[nodiscard]] mynet::transport::TransportType type() const noexcept override
        {
            return mynet::transport::TransportType::HTTP2;
        }

        [[nodiscard]] mynet::transport::TransportState state() const noexcept override { return state_; }

        [[nodiscard]] bool isReady() const noexcept override
        {
            return state_ == mynet::transport::TransportState::STREAMING;
        }

        void reset() noexcept override
        {
            state_ = mynet::transport::TransportState::INITIAL;
            rxBuf_.clear();
            prefaceDone_ = false;
            headersDone_ = false;
        }

        [[nodiscard]] std::optional<std::string> startHandshake() override
        {
            if (isServer_ || state_ != mynet::transport::TransportState::INITIAL)
            {
                return std::nullopt;
            }
            state_ = mynet::transport::TransportState::HANDSHAKING;
            std::string out(kClientPreface);
            appendFrame(out, 0x04, 0x00, 0, {}); // SETTINGS
            std::string hdr = encodeMinimalHeaders(true, path_, host_);
            appendFrame(out, 0x01, 0x04, streamId_,
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(hdr.data()), hdr.size()));
            return out;
        }

        [[nodiscard]] Result<> onWireInput(std::span<const uint8_t> wireIn, RequestBuffer &appOut,
                                           ResponseQueue &wireOut) override
        {
            if (!wireIn.empty())
            {
                rxBuf_.insert(rxBuf_.end(), wireIn.begin(), wireIn.end());
            }

            if (isServer_ && !prefaceDone_)
            {
                if (rxBuf_.size() < kClientPreface.size())
                {
                    state_ = mynet::transport::TransportState::HANDSHAKING;
                    return {};
                }
                if (std::memcmp(rxBuf_.data(), kClientPreface.data(), kClientPreface.size()) != 0)
                {
                    state_ = mynet::transport::TransportState::FAILED;
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + static_cast<ptrdiff_t>(kClientPreface.size()));
                prefaceDone_ = true;
                std::string srvInit;
                appendFrame(srvInit, 0x04, 0x00, 0, {}); // Server SETTINGS
                if (auto res = wireOut.emplace(srvInit.data(), srvInit.size()); !res)
                    return res;
            }

            while (rxBuf_.size() >= 9)
            {
                const uint32_t len = (static_cast<uint32_t>(rxBuf_[0]) << 16) |
                                     (static_cast<uint32_t>(rxBuf_[1]) << 8) |
                                     static_cast<uint32_t>(rxBuf_[2]);
                const uint8_t ftype = rxBuf_[3];
                const uint8_t flags = rxBuf_[4];
                const uint32_t sid = ((static_cast<uint32_t>(rxBuf_[5]) & 0x7f) << 24) |
                                     (static_cast<uint32_t>(rxBuf_[6]) << 16) |
                                     (static_cast<uint32_t>(rxBuf_[7]) << 8) |
                                     static_cast<uint32_t>(rxBuf_[8]);
                if (len > (1u << 20))
                {
                    state_ = mynet::transport::TransportState::FAILED;
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                if (rxBuf_.size() < 9 + len)
                    break;

                std::span<const uint8_t> payload(rxBuf_.data() + 9, len);
                if (ftype == 0x04 && (flags & 0x01) == 0) // SETTINGS -> ACK
                {
                    std::string ack;
                    appendFrame(ack, 0x04, 0x01, 0, {});
                    if (auto res = wireOut.emplace(ack.data(), ack.size()); !res)
                        return res;
                }
                else if (ftype == 0x01) // HEADERS
                {
                    if (sid != 0)
                        streamId_ = sid;
                    if (!headersDone_)
                    {
                        headersDone_ = true;
                        state_ = mynet::transport::TransportState::STREAMING;
                        if (isServer_)
                        {
                            std::string hdr = encodeMinimalHeaders(false, path_, host_);
                            std::string resp;
                            appendFrame(resp, 0x01, 0x04, streamId_,
                                        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(hdr.data()),
                                                                 hdr.size()));
                            if (auto res = wireOut.emplace(resp.data(), resp.size()); !res)
                                return res;
                        }
                    }
                }
                else if (ftype == 0x00 && !payload.empty()) // DATA
                {
                    if (auto res = appOut.append(reinterpret_cast<const char *>(payload.data()), payload.size());
                        !res)
                    {
                        return res;
                    }
                }
                else if (ftype == 0x03 || ftype == 0x07) // RST_STREAM / GOAWAY
                {
                    state_ = mynet::transport::TransportState::CLOSED;
                }

                rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + static_cast<ptrdiff_t>(9 + len));
            }
            return {};
        }

        [[nodiscard]] Result<> onAppOutput(std::span<const uint8_t> appIn, ResponseQueue &wireOut) override
        {
            if (state_ != mynet::transport::TransportState::STREAMING)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            std::string frame;
            appendFrame(frame, 0x00, 0x00, streamId_, appIn);
            return wireOut.emplace(frame.data(), frame.size());
        }
    };

} // namespace mynet::http
