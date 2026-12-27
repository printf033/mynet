#pragma once

#include "../forwarder.hpp"
#include "../handler.hpp"
#include "../http/message.hpp"

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>

namespace mynet::http3
{
    class ClientChannel final : public Stream
    {
    public:
        struct RequestContext
        {
            std::atomic<ClientChannel *> owner{nullptr};
            std::atomic<bool> active{true};
            std::function<void(std::function<void()>)> postTask{};
            std::function<bool()> isInLoopThread{};
            http::MessageEvents<http::ResponseHead> responseEvents{};
            http::ResponseHead responseHead{};
            std::string pendingResponseBody{};
            bool responseHeadersReceived{false};
            bool responsePaused{false};
            bool responseCompleted{false};
        };

    private:
        static constexpr size_t kMaxBufferedBytes = 16 * 1024 * 1024;
        static constexpr size_t kMaxQueuedPackets = 1024;

        Handler *handler_{};
        int fd_{-1};
        sockaddr_in local_{};
        sockaddr_in remote_{};
        ngtcp2_path path_{};
        ngtcp2_conn *quic_{};
        nghttp3_conn *http_{};
        SSL_CTX *sslContext_{};
        SSL *ssl_{};
        ngtcp2_crypto_ossl_ctx *tls_{};
        ngtcp2_crypto_conn_ref connRef_{};
        int64_t streamId_{-1};
        bool tunnelOpen_{false};
        bool statusSeen_{false};
        bool failed_{false};
        bool closed_{false};
        bool responseEnded_{false};
        bool requestMode_{false};
        bool streamingRequestMode_{false};
        bool requestUploadFinished_{false};
        http::Request request_{};
        http::RequestHead requestHead_{};
        http::Response response_{};
        std::shared_ptr<RequestContext> requestContext_{};
        std::vector<std::pair<std::string, std::string>> requestHeaderStorage_{};
        std::function<void(const http::Response &)> onResponseHeaders_{};
        std::function<void(std::string_view)> onBodyChunk_{};
        std::function<void()> onComplete_{};
        std::function<void(const char *)> onError_{};
        size_t bodyReadOffset_{};
        size_t bodyWriteOffset_{};
        std::string receivedBody_{};
        std::string outgoingBody_{};
        std::deque<std::string> pendingPackets_{};

        struct RequestSinkTraits
        {
            static void begin(ClientChannel &, RequestContext &, http::RequestHead) {}
            static http::WriteStatus write(ClientChannel &owner, RequestContext &, std::string chunk)
            {
                return owner.writeRequestBody(std::move(chunk), false);
            }
            static bool finish(ClientChannel &owner, RequestContext &)
            {
                return owner.writeRequestBody({}, true) == http::WriteStatus::OK;
            }
            static void fail(ClientChannel &owner, RequestContext &, std::string) { owner.closeChannel(); }
            static void cancel(ClientChannel &owner, RequestContext &) { owner.closeChannel(); }
        };

        struct ResponseReaderTraits
        {
            static void setEvents(ClientChannel &owner, RequestContext &context,
                                  http::MessageEvents<http::ResponseHead> events)
            {
                context.responseEvents = std::move(events);
                owner.flushResponseEvents(context);
            }
            static void pause(ClientChannel &, RequestContext &context) { context.responsePaused = true; }
            static void resume(ClientChannel &owner, RequestContext &context)
            {
                context.responsePaused = false;
                owner.flushResponseEvents(context);
            }
            static void cancel(ClientChannel &owner, RequestContext &) { owner.closeChannel(); }
        };

        void flushResponseEvents(RequestContext &context)
        {
            if (context.responsePaused || !context.responseHeadersReceived)
            {
                return;
            }
            if (context.responseEvents.onHeaders)
            {
                context.responseEvents.onHeaders(context.responseHead);
                context.responseEvents.onHeaders = {};
            }
            if (!context.pendingResponseBody.empty() && context.responseEvents.onBodyChunk)
            {
                auto body = std::move(context.pendingResponseBody);
                context.pendingResponseBody.clear();
                context.responseEvents.onBodyChunk(body);
            }
            if (context.responseCompleted)
            {
                if (context.responseEvents.onComplete)
                {
                    context.responseEvents.onComplete();
                }
                context.responseEvents = {};
                context.active.store(false, std::memory_order_release);
                context.owner.store(nullptr, std::memory_order_release);
            }
        }

        void notifyRequestError(const char *reason)
        {
            if (streamingRequestMode_ && requestContext_ != nullptr && requestContext_->responseEvents.onError)
            {
                requestContext_->responseEvents.onError(reason);
                requestContext_->responseEvents.onError = {};
            }
        }

        [[nodiscard]] bool submitStreamingRequest()
        {
            if (!streamingRequestMode_ || requestContext_ == nullptr || http_ == nullptr || streamId_ >= 0)
            {
                return false;
            }
            if (ngtcp2_conn_open_bidi_stream(quic_, &streamId_, nullptr) != 0)
            {
                return false;
            }
            std::string method = requestHead_.method.empty() ? std::string("GET") : requestHead_.method;
            std::string scheme = requestHead_.scheme.empty() ? std::string("https") : requestHead_.scheme;
            std::string authority = requestHead_.authority;
            std::string path = requestHead_.target.empty() ? std::string("/") : requestHead_.target;
            requestHeaderStorage_.clear();
            requestHeaderStorage_.reserve(requestHead_.headers.size());
            for (const auto &header : requestHead_.headers)
            {
                std::string lowerName = header.name;
                for (char &c : lowerName)
                {
                    if (c >= 'A' && c <= 'Z')
                    {
                        c = static_cast<char>(c - 'A' + 'a');
                    }
                }
                if (lowerName == "connection" || lowerName == "host" || lowerName == "transfer-encoding")
                {
                    continue;
                }
                requestHeaderStorage_.emplace_back(std::move(lowerName), header.value);
            }
            std::vector<nghttp3_nv> fields;
            fields.reserve(4 + requestHeaderStorage_.size());
            fields.push_back(makeNv(":method", method));
            fields.push_back(makeNv(":scheme", scheme));
            fields.push_back(makeNv(":authority", authority));
            fields.push_back(makeNv(":path", path));
            for (auto &[name, value] : requestHeaderStorage_)
            {
                fields.push_back(makeNv(name.c_str(), value));
            }
            const nghttp3_data_reader reader{.read_data = readTunnelData};
            return nghttp3_conn_submit_request(http_, streamId_, fields.data(), fields.size(), &reader, nullptr) == 0;
        }

        [[nodiscard]] http::WriteStatus writeRequestBody(std::string chunk, bool endStream)
        {
            if (!streamingRequestMode_ || requestContext_ == nullptr || requestUploadFinished_ || failed_ || closed_)
            {
                return http::WriteStatus::CLOSED;
            }
            if (chunk.size() > kMaxBufferedBytes - std::min(kMaxBufferedBytes, outgoingBody_.size()))
            {
                return http::WriteStatus::WOULD_BLOCK;
            }
            outgoingBody_.append(chunk);
            if (endStream)
            {
                requestUploadFinished_ = true;
            }
            if (http_ != nullptr && streamId_ >= 0)
            {
                if (nghttp3_conn_resume_stream(http_, streamId_) != 0 || !flushQuic())
                {
                    fail();
                    return http::WriteStatus::CLOSED;
                }
            }
            return http::WriteStatus::OK;
        }

        static ngtcp2_tstamp now() noexcept
        {
            return static_cast<ngtcp2_tstamp>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now().time_since_epoch())
                    .count());
        }

        static void randomBytes(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *) noexcept
        {
            if (len <= static_cast<size_t>(INT_MAX))
            {
                (void)RAND_bytes(dest, static_cast<int>(len));
            }
        }

        static int newConnectionId(ngtcp2_conn *, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                                   size_t cidlen, void *) noexcept
        {
            cid->datalen = cidlen;
            if (cidlen > sizeof(cid->data) || cidlen > static_cast<size_t>(INT_MAX) ||
                RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1 ||
                RAND_bytes(token->data, sizeof(token->data)) != 1)
            {
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }

        static nghttp3_nv makeNv(const char *name, std::string &value)
        {
            return nghttp3_nv{reinterpret_cast<uint8_t *>(const_cast<char *>(name)),
                              reinterpret_cast<uint8_t *>(value.data()), std::strlen(name), value.size(),
                              NGHTTP3_NV_FLAG_NONE};
        }

        static nghttp3_ssize readTunnelData(nghttp3_conn *, int64_t, nghttp3_vec *vec, size_t veccnt,
                                            uint32_t *flags, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (veccnt == 0)
            {
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
            const size_t available = self.outgoingBody_.size() - self.bodyWriteOffset_;
            if (available == 0)
            {
                if (self.streamingRequestMode_ ? self.requestUploadFinished_ : self.closed_)
                {
                    *flags |= NGHTTP3_DATA_FLAG_EOF;
                    return 0;
                }
                return NGHTTP3_ERR_WOULDBLOCK;
            }
            vec[0].base = reinterpret_cast<uint8_t *>(self.outgoingBody_.data() + self.bodyWriteOffset_);
            vec[0].len = available;
            self.bodyWriteOffset_ += available;
            return 1;
        }

        static int ackedTunnelData(nghttp3_conn *, int64_t, uint64_t datalen, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            const size_t acknowledged = std::min<size_t>(static_cast<size_t>(datalen), self.bodyWriteOffset_);
            if (acknowledged != 0)
            {
                self.outgoingBody_.erase(0, acknowledged);
                self.bodyWriteOffset_ -= acknowledged;
            }
            return 0;
        }

        static int receiveHeader(nghttp3_conn *, int64_t streamId, int32_t, nghttp3_rcbuf *name,
                                 nghttp3_rcbuf *value, uint8_t, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (streamId != self.streamId_)
            {
                return 0;
            }
            const nghttp3_vec nameBuf = nghttp3_rcbuf_get_buf(name);
            const nghttp3_vec valueBuf = nghttp3_rcbuf_get_buf(value);
            const std::string_view key(reinterpret_cast<const char *>(nameBuf.base), nameBuf.len);
            const std::string_view field(reinterpret_cast<const char *>(valueBuf.base), valueBuf.len);
            if (self.requestMode_)
            {
                if (key == ":status")
                {
                    int status = 0;
                    const auto *begin = field.data();
                    const auto *end = begin + field.size();
                    std::from_chars(begin, end, status);
                    self.response_.statusCode = status;
                    self.statusSeen_ = true;
                }
                else
                {
                    self.response_.headers.push_back({std::string(key), std::string(field)});
                }
                return 0;
            }
            if (key == ":status")
            {
                self.statusSeen_ = true;
                self.tunnelOpen_ = field == "200";
                if (!self.tunnelOpen_)
                {
                    self.fail();
                }
            }
            return 0;
        }

        static int endHeaders(nghttp3_conn *, int64_t streamId, int, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (self.requestMode_)
            {
                if (streamId == self.streamId_ && self.streamingRequestMode_ && self.requestContext_ != nullptr)
                {
                    auto &context = *self.requestContext_;
                    context.responseHead = http::responseHeadFromResponse(self.response_);
                    context.responseHeadersReceived = true;
                    self.flushResponseEvents(context);
                }
                if (streamId == self.streamId_ && self.onResponseHeaders_)
                {
                    self.onResponseHeaders_(self.response_);
                }
                return 0;
            }
            if (streamId == self.streamId_ && (!self.statusSeen_ || !self.tunnelOpen_))
            {
                self.fail();
            }
            if (streamId == self.streamId_ && self.tunnelOpen_ && self.handler_ != nullptr)
            {
                self.handler_->setStage(handler::OutboundStage::STREAMING);
            }
            return 0;
        }

        static int receiveData(nghttp3_conn *, int64_t streamId, const uint8_t *data, size_t len, void *connData,
                               void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (streamId != self.streamId_)
            {
                return 0;
            }
            if (self.requestMode_)
            {
                if (self.streamingRequestMode_ && self.requestContext_ != nullptr)
                {
                    auto &context = *self.requestContext_;
                    const size_t buffered = context.pendingResponseBody.size();
                    if (len > kMaxBufferedBytes - std::min(kMaxBufferedBytes, buffered))
                    {
                        self.fail();
                        self.notifyRequestError("HTTP/3 response body exceeds buffer limit");
                        return NGHTTP3_ERR_CALLBACK_FAILURE;
                    }
                    if (len != 0)
                    {
                        const std::string_view body(reinterpret_cast<const char *>(data), len);
                        if (context.responseEvents.onBodyChunk && !context.responsePaused)
                        {
                            context.responseEvents.onBodyChunk(body);
                        }
                        else
                        {
                            context.pendingResponseBody.append(body);
                        }
                    }
                }
                else if (len > 0 && self.onBodyChunk_)
                {
                    self.onBodyChunk_(std::string_view(reinterpret_cast<const char *>(data), len));
                }
                return 0;
            }
            const size_t buffered = self.receivedBody_.size() - self.bodyReadOffset_;
            if (len > kMaxBufferedBytes - std::min(kMaxBufferedBytes, buffered))
            {
                self.fail();
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
            if (self.bodyReadOffset_ != 0)
            {
                self.receivedBody_.erase(0, self.bodyReadOffset_);
                self.bodyReadOffset_ = 0;
            }
            self.receivedBody_.append(reinterpret_cast<const char *>(data), len);
            return 0;
        }

        static int endStream(nghttp3_conn *, int64_t streamId, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (streamId == self.streamId_)
            {
                self.responseEnded_ = true;
                if (self.streamingRequestMode_ && self.requestContext_ != nullptr)
                {
                    self.requestContext_->responseCompleted = true;
                    self.flushResponseEvents(*self.requestContext_);
                }
                if (self.requestMode_ && self.onComplete_)
                {
                    self.onComplete_();
                }
            }
            return 0;
        }

        static int streamClose(nghttp3_conn *, int64_t streamId, uint64_t appErrorCode, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (streamId == self.streamId_ && self.requestMode_ && !self.responseEnded_)
            {
                self.fail();
                if (self.streamingRequestMode_ && self.requestContext_ != nullptr)
                {
                    const std::string message =
                        "HTTP/3 stream closed early (app_error_code=" + std::to_string(appErrorCode) + ")";
                    self.notifyRequestError(message.c_str());
                }
                if (self.onError_)
                {
                    const std::string msg =
                        "HTTP/3 stream closed early (app_error_code=" + std::to_string(appErrorCode) + ")";
                    self.onError_(msg.c_str());
                }
                return 0;
            }
            if (streamId == self.streamId_ && !self.closed_)
            {
                self.fail();
            }
            return 0;
        }

        static int setupHttp3(ngtcp2_conn *, void *connData)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            const unsigned char *selectedAlpn = nullptr;
            unsigned int selectedAlpnLen = 0;
            SSL_get0_alpn_selected(self.ssl_, &selectedAlpn, &selectedAlpnLen);
            if (selectedAlpnLen != 2 || std::memcmp(selectedAlpn, "h3", 2) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            nghttp3_callbacks callbacks{};
            callbacks.acked_stream_data = ackedTunnelData;
            callbacks.stream_close = streamClose;
            callbacks.recv_data = receiveData;
            callbacks.recv_header = receiveHeader;
            callbacks.end_headers = endHeaders;
            callbacks.end_stream = endStream;

            nghttp3_settings settings;
            nghttp3_settings_default(&settings);
            settings.qpack_max_dtable_capacity = 4096;
            settings.qpack_blocked_streams = 100;
            if (nghttp3_conn_client_new(&self.http_, &callbacks, &settings, nullptr, &self) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }

            int64_t controlId = -1;
            int64_t encoderId = -1;
            int64_t decoderId = -1;
            if (ngtcp2_conn_open_uni_stream(self.quic_, &controlId, nullptr) != 0 ||
                ngtcp2_conn_open_uni_stream(self.quic_, &encoderId, nullptr) != 0 ||
                ngtcp2_conn_open_uni_stream(self.quic_, &decoderId, nullptr) != 0 ||
                nghttp3_conn_bind_control_stream(self.http_, controlId) != 0 ||
                nghttp3_conn_bind_qpack_streams(self.http_, encoderId, decoderId) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }

            if (self.requestMode_)
            {
                if (self.streamingRequestMode_)
                {
                    if (self.requestContext_ != nullptr && !self.submitStreamingRequest())
                    {
                        self.fail();
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                    return 0;
                }
                if (ngtcp2_conn_open_bidi_stream(self.quic_, &self.streamId_, nullptr) != 0)
                {
                    self.fail();
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                std::string method = self.request_.method.empty() ? std::string("POST") : self.request_.method;
                std::string scheme = self.request_.scheme.empty() ? std::string("https") : self.request_.scheme;
                std::string authority = self.request_.authority;
                std::string path = self.request_.target.empty() ? std::string("/") : self.request_.target;
                std::vector<std::pair<std::string, std::string>> headerStorage;
                headerStorage.reserve(self.request_.headers.size() + 1);
                bool hasContentLength = false;
                for (const auto &hdr : self.request_.headers)
                {
                    std::string lowerName = hdr.name;
                    for (char &c : lowerName)
                    {
                        if (c >= 'A' && c <= 'Z')
                        {
                            c = static_cast<char>(c - 'A' + 'a');
                        }
                    }
                    if (lowerName == "connection" || lowerName == "host" || lowerName == "transfer-encoding")
                    {
                        continue;
                    }
                    if (lowerName == "content-length")
                    {
                        hasContentLength = true;
                    }
                    headerStorage.emplace_back(std::move(lowerName), hdr.value);
                }
                if (!hasContentLength && !self.request_.body.empty())
                {
                    headerStorage.emplace_back("content-length", std::to_string(self.request_.body.size()));
                }
                std::vector<nghttp3_nv> fields;
                fields.reserve(4 + headerStorage.size());
                fields.push_back(makeNv(":method", method));
                fields.push_back(makeNv(":scheme", scheme));
                fields.push_back(makeNv(":authority", authority));
                fields.push_back(makeNv(":path", path));
                for (auto &[k, v] : headerStorage)
                {
                    fields.push_back(makeNv(k.c_str(), v));
                }
                self.outgoingBody_ = self.request_.body;
                self.bodyWriteOffset_ = 0;
                self.closed_ = true; // Signal EOF after outgoingBody_ is drained
                const nghttp3_data_reader reader{.read_data = readTunnelData};
                if (nghttp3_conn_submit_request(self.http_, self.streamId_, fields.data(), fields.size(), &reader,
                                                nullptr) != 0)
                {
                    self.fail();
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                return 0;
            }
            if (ngtcp2_conn_open_bidi_stream(self.quic_, &self.streamId_, nullptr) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            std::string method{"CONNECT"};
            std::string authority{self.handler_->target().toString()};
            std::string userAgent{"mynet/1.0"};
            nghttp3_nv fields[] = {
                makeNv(":method", method),
                makeNv(":authority", authority),
                makeNv("user-agent", userAgent),
            };
            const nghttp3_data_reader reader{.read_data = readTunnelData};
            if (nghttp3_conn_submit_request(self.http_, self.streamId_, fields, std::size(fields), &reader, nullptr) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }

        static int receiveStreamData(ngtcp2_conn *conn, uint32_t flags, int64_t streamId, uint64_t,
                                     const uint8_t *data, size_t len, void *connData, void *)
        {
            auto &self = *static_cast<ClientChannel *>(connData);
            if (self.http_ == nullptr)
            {
                return 0;
            }
            const nghttp3_ssize consumed = nghttp3_conn_read_stream2(
                self.http_, streamId, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                ngtcp2_conn_get_timestamp(conn));
            if (consumed < 0 ||
                ngtcp2_conn_extend_max_stream_offset(conn, streamId, static_cast<uint64_t>(consumed)) != 0)
            {
                self.fail();
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            ngtcp2_conn_extend_max_offset(conn, static_cast<uint64_t>(consumed));
            return 0;
        }

        void fail() noexcept
        {
            failed_ = true;
            if (handler_ != nullptr)
            {
                handler_->setStage(handler::OutboundStage::ERROR);
            }
        }

        bool sendPacket(const uint8_t *packet, size_t len)
        {
            const ssize_t sent = ::send(fd_, packet, len, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent == static_cast<ssize_t>(len))
            {
                return true;
            }
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            {
                if (pendingPackets_.size() >= kMaxQueuedPackets)
                {
                    return false;
                }
                pendingPackets_.emplace_back(reinterpret_cast<const char *>(packet), len);
                return true;
            }
            return false;
        }

        bool flushPendingPackets()
        {
            while (!pendingPackets_.empty())
            {
                const std::string &packet = pendingPackets_.front();
                const ssize_t sent = ::send(fd_, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
                if (sent == static_cast<ssize_t>(packet.size()))
                {
                    pendingPackets_.pop_front();
                    continue;
                }
                if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                {
                    return true;
                }
                return false;
            }
            return true;
        }

        bool flushQuic()
        {
            if (failed_ || quic_ == nullptr || !flushPendingPackets())
            {
                return false;
            }
            std::array<uint8_t, 64 * 1024> packet{};
            std::array<nghttp3_vec, 16> vectors{};
            for (size_t attempts = 0; attempts < 64; ++attempts)
            {
                ngtcp2_pkt_info packetInfo{};
                ngtcp2_ssize written = 0;
                if (http_ == nullptr)
                {
                    written = ngtcp2_conn_write_pkt(quic_, &path_, &packetInfo, packet.data(), packet.size(), now());
                }
                else
                {
                    int64_t streamId = -1;
                    int fin = 0;
                    const nghttp3_ssize vectorCount =
                        nghttp3_conn_writev_stream(http_, &streamId, &fin, vectors.data(), vectors.size());
                    if (vectorCount < 0)
                    {
                        return false;
                    }
                    ngtcp2_ssize dataLen = -1;
                    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE | NGTCP2_WRITE_STREAM_FLAG_PADDING;
                    if (fin)
                    {
                        flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
                    }
                    written = ngtcp2_conn_writev_stream(
                        quic_, &path_, &packetInfo, packet.data(), packet.size(), &dataLen, flags, streamId,
                        reinterpret_cast<const ngtcp2_vec *>(vectors.data()), static_cast<size_t>(vectorCount), now());
                    if (written == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                    {
                        nghttp3_conn_block_stream(http_, streamId);
                        continue;
                    }
                    if (written == NGTCP2_ERR_WRITE_MORE)
                    {
                        if (nghttp3_conn_add_write_offset(http_, streamId, static_cast<size_t>(dataLen)) != 0)
                        {
                            return false;
                        }
                        continue;
                    }
                    if (written >= 0 && dataLen >= 0 &&
                        nghttp3_conn_add_write_offset(http_, streamId, static_cast<size_t>(dataLen)) != 0)
                    {
                        return false;
                    }
                }
                if (written < 0)
                {
                    return false;
                }
                if (written == 0)
                {
                    return true;
                }
                if (!sendPacket(packet.data(), static_cast<size_t>(written)))
                {
                    return false;
                }
            }
            return true;
        }

        bool receivePackets()
        {
            std::array<uint8_t, 64 * 1024> packet{};
            for (size_t i = 0; i < 64; ++i)
            {
                const ssize_t len = ::recv(fd_, packet.data(), packet.size(), MSG_DONTWAIT);
                if (len < 0)
                {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    {
                        return true;
                    }
                    return false;
                }
                if (len == 0)
                {
                    continue;
                }
                ngtcp2_pkt_info packetInfo{};
                const int rv = ngtcp2_conn_read_pkt(quic_, &path_, &packetInfo, packet.data(),
                                                    static_cast<size_t>(len), now());
                if (rv != 0 && rv != NGTCP2_ERR_DISCARD_PKT)
                {
                    return false;
                }
                if (!flushQuic())
                {
                    return false;
                }
            }
            return true;
        }

        bool initialize(std::string_view host, std::string_view caFile)
        {
            static const int cryptoInitResult = ngtcp2_crypto_ossl_init();
            if (cryptoInitResult != 0)
            {
                return false;
            }
            socklen_t localLen = sizeof(local_);
            if (::getsockname(fd_, reinterpret_cast<sockaddr *>(&local_), &localLen) != 0)
            {
                return false;
            }
            socklen_t remoteLen = sizeof(remote_);
            if (::getpeername(fd_, reinterpret_cast<sockaddr *>(&remote_), &remoteLen) != 0)
            {
                return false;
            }
            path_.local = {reinterpret_cast<ngtcp2_sockaddr *>(&local_), sizeof(local_)};
            path_.remote = {reinterpret_cast<ngtcp2_sockaddr *>(&remote_), sizeof(remote_)};
            path_.user_data = this;
            connRef_.get_conn = [](ngtcp2_crypto_conn_ref *ref) {
                return static_cast<ClientChannel *>(ref->user_data)->quic_;
            };
            connRef_.user_data = this;

            ngtcp2_callbacks callbacks{};
            callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
            callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
            callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
            callbacks.handshake_completed = setupHttp3;
            callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
            callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
            callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
            callbacks.recv_stream_data = receiveStreamData;
            callbacks.rand = randomBytes;
            callbacks.update_key = ngtcp2_crypto_update_key_cb;
            callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
            callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
            callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
            callbacks.get_new_connection_id2 = newConnectionId;
            callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;

            ngtcp2_cid dcid{};
            ngtcp2_cid scid{};
            dcid.datalen = 8;
            scid.datalen = 8;
            if (RAND_bytes(dcid.data, static_cast<int>(dcid.datalen)) != 1 ||
                RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1)
            {
                return false;
            }
            ngtcp2_settings quicSettings;
            ngtcp2_settings_default(&quicSettings);
            quicSettings.initial_ts = now();
            ngtcp2_transport_params params;
            ngtcp2_transport_params_default(&params);
            params.initial_max_stream_data_bidi_local = 1 << 20;
            params.initial_max_stream_data_bidi_remote = 1 << 20;
            params.initial_max_stream_data_uni = 1 << 20;
            params.initial_max_data = 16 << 20;
            params.initial_max_streams_bidi = 100;
            params.initial_max_streams_uni = 10;
            params.max_idle_timeout = 30 * NGTCP2_SECONDS;
            if (ngtcp2_conn_client_new(&quic_, &dcid, &scid, &path_, NGTCP2_PROTO_VER_V1, &callbacks,
                                       &quicSettings, &params, nullptr, this) != 0)
            {
                return false;
            }

            sslContext_ = SSL_CTX_new(TLS_client_method());
            if (sslContext_ == nullptr)
            {
                return false;
            }
            if (caFile.empty())
            {
                if (SSL_CTX_set_default_verify_paths(sslContext_) != 1)
                {
                    return false;
                }
            }
            else
            {
                const std::string caPath(caFile);
                if (SSL_CTX_load_verify_locations(sslContext_, caPath.c_str(), nullptr) != 1)
                {
                    return false;
                }
            }
            SSL_CTX_set_verify(sslContext_, SSL_VERIFY_PEER, nullptr);
            if (ngtcp2_crypto_ossl_ctx_new(&tls_, nullptr) != 0)
            {
                return false;
            }
            ssl_ = SSL_new(sslContext_);
            if (ssl_ == nullptr)
            {
                return false;
            }
            ngtcp2_crypto_ossl_ctx_set_ssl(tls_, ssl_);
            if (ngtcp2_crypto_ossl_configure_client_session(ssl_) != 0)
            {
                return false;
            }
            SSL_set_app_data(ssl_, &connRef_);
            SSL_set_connect_state(ssl_);
            if (host.empty() || (host.find('\0') != std::string_view::npos))
            {
                return false;
            }
            const std::string hostString(host);
            in_addr ip{};
            if (::inet_pton(AF_INET, hostString.c_str(), &ip) == 1)
            {
                if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_), hostString.c_str()) != 1)
                {
                    return false;
                }
            }
            else
            {
                if (SSL_set_tlsext_host_name(ssl_, hostString.c_str()) != 1 ||
                    X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl_), hostString.c_str(), 0) != 1)
                {
                    return false;
                }
            }
            const uint8_t alpn[] = {2, 'h', '3'};
            if (SSL_set_alpn_protos(ssl_, alpn, sizeof(alpn)) != 0)
            {
                return false;
            }
            ngtcp2_conn_set_tls_native_handle(quic_, tls_);
            return flushQuic();
        }

    public:
        ClientChannel(Handler *handler, int fd, std::string_view host, std::string_view caFile = {})
            : handler_(handler),
              fd_(fd)
        {
            if (!initialize(host, caFile))
            {
                fail();
            }
        }

        ClientChannel(int fd, std::string_view host, std::string_view caFile = {})
            : fd_(fd),
              requestMode_(true),
              streamingRequestMode_(true)
        {
            if (!initialize(host, caFile))
            {
                fail();
            }
        }

        ~ClientChannel() override
        {
            if (requestContext_ != nullptr)
            {
                requestContext_->active.store(false, std::memory_order_release);
                requestContext_->owner.store(nullptr, std::memory_order_release);
            }
            nghttp3_conn_del(http_);
            ngtcp2_conn_del(quic_);
            if (ssl_ != nullptr)
            {
                SSL_set_app_data(ssl_, nullptr);
                SSL_free(ssl_);
            }
            if (tls_ != nullptr)
            {
                ngtcp2_crypto_ossl_ctx_del(tls_);
            }
            SSL_CTX_free(sslContext_);
        }

        [[nodiscard]] Result<http::OutgoingRequest> openRequest(http::RequestHead head)
        {
            if (!streamingRequestMode_ || requestContext_ != nullptr || failed_ || closed_)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            auto context = std::make_shared<RequestContext>();
            context->owner.store(this, std::memory_order_release);
            requestHead_ = std::move(head);
            requestContext_ = context;
            if (http_ != nullptr && !submitStreamingRequest())
            {
                context->active.store(false, std::memory_order_release);
                context->owner.store(nullptr, std::memory_order_release);
                requestContext_.reset();
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            auto requestSink = http::MessageSinkAdapter<ClientChannel, RequestContext, http::RequestHead,
                                                        RequestSinkTraits>::createStarted(context);
            auto responseReader = http::MessageReaderAdapter<ClientChannel, RequestContext, http::ResponseHead,
                                                             ResponseReaderTraits>::create(context);
            return http::OutgoingRequest{.request = std::move(requestSink), .response = std::move(responseReader)};
        }

        [[nodiscard]] int fd() const noexcept override { return fd_; }
        [[nodiscard]] bool isOpen() const noexcept override { return !closed_ && !failed_; }

        void onTimer() noexcept override
        {
            if (failed_ || quic_ == nullptr || now() < ngtcp2_conn_get_expiry2(quic_))
            {
                return;
            }
            const int rv = ngtcp2_conn_handle_expiry(quic_, now());
            if (rv != 0)
            {
                fail();
                if (onError_)
                {
                    const std::string msg = std::string("HTTP/3 timer error: ") + ngtcp2_strerror(rv);
                    onError_(msg.c_str());
                }
                notifyRequestError("HTTP/3 timer error");
                return;
            }
            if (!flushQuic())
            {
                fail();
                if (onError_)
                {
                    onError_("HTTP/3 flush error on timer");
                }
                notifyRequestError("HTTP/3 flush error on timer");
            }
        }

        Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
        {
            if (failed_ || closed_)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            if (!receivePackets() || !flushQuic())
            {
                fail();
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            const size_t available = receivedBody_.size() - bodyReadOffset_;
            if (available == 0)
            {
                if (responseEnded_)
                {
                    fail();
                    return std::unexpected(ERR::CONNECT_FAILED);
                }
                return size_t{0};
            }
            const size_t count = std::min(available, dst.size());
            std::memcpy(dst.data(), receivedBody_.data() + bodyReadOffset_, count);
            bodyReadOffset_ += count;
            if (bodyReadOffset_ == receivedBody_.size())
            {
                receivedBody_.clear();
                bodyReadOffset_ = 0;
            }
            return count;
        }

        Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
        {
            if (src.empty())
            {
                return size_t{0};
            }
            if (failed_ || closed_ || !tunnelOpen_ ||
                src.size() > kMaxBufferedBytes -
                                 std::min(kMaxBufferedBytes, outgoingBody_.size()))
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            outgoingBody_.append(reinterpret_cast<const char *>(src.data()), src.size());
            if (http_ == nullptr || nghttp3_conn_resume_stream(http_, streamId_) != 0 || !flushQuic())
            {
                fail();
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            return src.size();
        }

        ClientChannel(int fd, std::string_view host, http::Request request, std::string_view caFile = {},
                      std::function<void(const http::Response &)> onResponseHeaders = {},
                      std::function<void(std::string_view)> onBodyChunk = {},
                      std::function<void()> onComplete = {},
                      std::function<void(const char *)> onError = {})
            : fd_(fd),
              requestMode_(true),
              request_(std::move(request)),
              onResponseHeaders_(std::move(onResponseHeaders)),
              onBodyChunk_(std::move(onBodyChunk)),
              onComplete_(std::move(onComplete)),
              onError_(std::move(onError))
        {
            if (!initialize(host, caFile))
            {
                fail();
            }
        }

        [[nodiscard]] bool isFailed() const noexcept { return failed_; }
        [[nodiscard]] bool isResponseEnded() const noexcept { return responseEnded_; }
        [[nodiscard]] bool driveOnce() noexcept
        {
            if (failed_)
            {
                return false;
            }
            if (!receivePackets() || !flushQuic())
            {
                fail();
                if (onError_)
                {
                    onError_("HTTP/3 QUIC transport error");
                }
                notifyRequestError("HTTP/3 QUIC transport error");
                return false;
            }
            onTimer();
            return !failed_;
        }

        void closeChannel() noexcept override
        {
            if (closed_)
            {
                return;
            }
            closed_ = true;
            if (http_ != nullptr && streamId_ >= 0)
            {
                (void)nghttp3_conn_resume_stream(http_, streamId_);
                (void)flushQuic();
            }
        }
    };
} // namespace mynet::http3

namespace mynet::handler
{
    /**
     * @brief HTTP/3 client handler that exposes the shared proxy request interface.
     */
    class HandlerOutboundHttp3 : public Handler
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        std::shared_ptr<Stream> channel_{};
        std::shared_ptr<http3::ClientChannel> requestChannel_{};

    public:
        HandlerOutboundHttp3() noexcept = default;
        explicit HandlerOutboundHttp3(const Address &target)
            : Handler(target)
        {
            setStage(OutboundStage::CONNECTING);
        }

        void reset() noexcept override
        {
            Handler::reset();
            channel_.reset();
            requestChannel_.reset();
        }

        [[nodiscard]] bool requiresHandshakeBeforePayload() const noexcept override
        {
            return outboundStage() != OutboundStage::STREAMING;
        }

        void setChannel(std::shared_ptr<Stream> channel) noexcept { channel_ = std::move(channel); }
        void setRequestChannel(std::shared_ptr<http3::ClientChannel> channel) noexcept
        {
            requestChannel_ = std::move(channel);
        }

        [[nodiscard]] Result<http::OutgoingRequest> openRequest(http::RequestHead head)
        {
            if (requestChannel_ == nullptr)
            {
                return std::unexpected(ERR::NOT_INITIALISED);
            }
            return requestChannel_->openRequest(std::move(head));
        }

        [[nodiscard]] Result<> sendPayload(std::string_view payload) noexcept override
        {
            if (channel_ == nullptr || outboundStage() != OutboundStage::STREAMING)
            {
                return std::unexpected(ERR::CONNECT_FAILED);
            }
            auto result = channel_->writeBytes(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(payload.data()), payload.size()));
            if (!result)
            {
                return std::unexpected(result.error());
            }
            return {};
        }

        void handle() override {}
    };
} // namespace mynet::handler
