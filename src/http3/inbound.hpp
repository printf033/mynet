#pragma once

#include "../handler.hpp"
#include "../http/message.hpp"
#include "../listener.hpp"
#include "../forwarder.hpp"
#include "frame.hpp"
#include "qpack.hpp"

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include <array>
#include <climits>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mynet::http3
{
    class HandlerNativeHttp3 final : public Handler
    {
    public:
        static constexpr mynet::TransportType transport = mynet::TransportType::UDP;

    private:
        struct PeerKey
        {
            uint32_t address{};
            uint16_t port{};

            bool operator==(const PeerKey &) const noexcept = default;
        };

        struct PeerHash
        {
            size_t operator()(const PeerKey &key) const noexcept
            {
                return static_cast<size_t>(key.address) ^ (static_cast<size_t>(key.port) << 16);
            }
        };

        struct RequestState
        {
            http::Request request{};
            bool isConnect{false};
            bool responseSubmitted{false};
            std::string receivedBody{};
            size_t bodyReadOffset{0};
            std::string responseBody{};
            size_t responseReadOffset{0};
            bool requestFinished{false};
            bool responseFinished{false};
            std::function<void()> readReady{};
            bool channelClosed{false};

            RequestState() { request.majorVersion = 3; }
        };

        class Session : public std::enable_shared_from_this<Session>
        {
        public:
            HandlerNativeHttp3 *owner{};
            sockaddr_in peer{};
            sockaddr_in local{};
            ngtcp2_path path{};
            ngtcp2_conn *quic{};
            nghttp3_conn *http{};
            SSL *ssl{};
            ngtcp2_crypto_ossl_ctx *tls{};
            ngtcp2_crypto_conn_ref connRef{};
            std::unordered_map<int64_t, std::shared_ptr<RequestState>> requests{};
            bool closed{false};

            Session(HandlerNativeHttp3 *owner, const sockaddr_in &peer, const sockaddr_in &local)
                : owner(owner), peer(peer), local(local)
            {
                path.local = {reinterpret_cast<ngtcp2_sockaddr *>(&this->local), sizeof(this->local)};
                path.remote = {reinterpret_cast<ngtcp2_sockaddr *>(&this->peer), sizeof(this->peer)};
                path.user_data = this;
                connRef.get_conn = [](ngtcp2_crypto_conn_ref *ref) {
                    return static_cast<Session *>(ref->user_data)->quic;
                };
                connRef.user_data = this;
            }

            ~Session()
            {
                nghttp3_conn_del(http);
                ngtcp2_conn_del(quic);
                if (ssl != nullptr)
                {
                    SSL_set_app_data(ssl, nullptr);
                    SSL_free(ssl);
                }
                if (tls != nullptr)
                {
                    ngtcp2_crypto_ossl_ctx_del(tls);
                }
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

            class StreamChannel final : public Stream
            {
                std::shared_ptr<Session> session_{};
                int64_t streamId_{-1};

                RequestState *state() const noexcept
                {
                    if (!session_)
                    {
                        return nullptr;
                    }
                    auto it = session_->requests.find(streamId_);
                    return it == session_->requests.end() ? nullptr : it->second.get();
                }

            public:
                StreamChannel(std::shared_ptr<Session> session, int64_t streamId)
                    : session_(std::move(session)), streamId_(streamId)
                {
                }

                bool acceptTunnel()
                {
                    return session_ && session_->submitStatus(streamId_, 200, true);
                }

                bool isOpen() const noexcept override
                {
                    const auto *s = state();
                    return s != nullptr && !s->channelClosed;
                }

                Result<size_t> readBytes(std::span<uint8_t> dst) noexcept override
                {
                    auto *s = state();
                    if (s == nullptr || s->channelClosed)
                    {
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    const size_t available = s->receivedBody.size() - s->bodyReadOffset;
                    if (available == 0)
                    {
                        return s->requestFinished ? Result<size_t>(std::unexpected(ERR::CONNECT_FAILED))
                                                  : Result<size_t>(size_t{0});
                    }
                    const size_t count = std::min(available, dst.size());
                    std::memcpy(dst.data(), s->receivedBody.data() + s->bodyReadOffset, count);
                    s->bodyReadOffset += count;
                    if (s->bodyReadOffset == s->receivedBody.size())
                    {
                        s->receivedBody.clear();
                        s->bodyReadOffset = 0;
                    }
                    return count;
                }

                Result<size_t> writeBytes(std::span<const uint8_t> src) noexcept override
                {
                    auto *s = state();
                    if (s != nullptr && s->responseReadOffset > 0)
                    {
                        s->responseBody.erase(0, s->responseReadOffset);
                        s->responseReadOffset = 0;
                    }
                    if (s == nullptr || s->channelClosed || src.size() > 16 * 1024 * 1024 -
                                                                        std::min<size_t>(16 * 1024 * 1024,
                                                                                         s->responseBody.size()))
                    {
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    s->responseBody.append(reinterpret_cast<const char *>(src.data()), src.size());
                    if (session_->http == nullptr ||
                        nghttp3_conn_resume_stream(session_->http, streamId_) != 0 || !session_->flush())
                    {
                        return std::unexpected(ERR::CONNECT_FAILED);
                    }
                    session_->owner->flushAsyncWrite();
                    return src.size();
                }

                void setReadReadyCallback(std::function<void()> callback) override
                {
                    if (auto *s = state())
                    {
                        std::weak_ptr<Session> weakSession = session_;
                        s->readReady = [weakSession, callback = std::move(callback)]() mutable
                        {
                            auto session = weakSession.lock();
                            if (session == nullptr)
                            {
                                return;
                            }
                            auto task = [callback]() mutable { callback(); };
                            auto post = session->owner->loopSchedulerPost();
                            if (post)
                            {
                                post(std::move(task));
                            }
                            else
                            {
                                task();
                            }
                        };
                    }
                }

                void closeChannel() noexcept override
                {
                    auto *s = state();
                    if (s == nullptr || s->channelClosed)
                    {
                        return;
                    }
                    s->channelClosed = true;
                    s->responseFinished = true;
                    if (session_->http != nullptr)
                    {
                        (void)nghttp3_conn_resume_stream(session_->http, streamId_);
                        (void)session_->flush();
                        session_->owner->flushAsyncWrite();
                    }
                }
            };

            static int beginHeaders(nghttp3_conn *, int64_t streamId, void *connData, void *)
            {
                auto &self = *static_cast<Session *>(connData);
                self.requests.insert_or_assign(streamId, std::make_shared<RequestState>());
                return 0;
            }

            static int receiveHeader(nghttp3_conn *, int64_t streamId, int32_t, nghttp3_rcbuf *name,
                                     nghttp3_rcbuf *value, uint8_t, void *connData, void *)
            {
                auto &self = *static_cast<Session *>(connData);
                auto it = self.requests.find(streamId);
                if (it == self.requests.end())
                {
                    return NGHTTP3_ERR_CALLBACK_FAILURE;
                }

                const nghttp3_vec nameBuf = nghttp3_rcbuf_get_buf(name);
                const nghttp3_vec valueBuf = nghttp3_rcbuf_get_buf(value);
                std::string_view key(reinterpret_cast<const char *>(nameBuf.base), nameBuf.len);
                std::string_view field(reinterpret_cast<const char *>(valueBuf.base), valueBuf.len);
                if (key == ":method")
                {
                    it->second->isConnect = field == "CONNECT";
                    it->second->request.method = field;
                }
                else if (key == ":scheme")
                {
                    it->second->request.scheme = field;
                }
                else if (key == ":authority")
                {
                    it->second->request.authority = field;
                }
                else if (key == ":path")
                {
                    it->second->request.target = field;
                }
                else if (key == ":protocol")
                {
                    it->second->request.protocol = field;
                }
                if (key.empty() || key.front() != ':')
                {
                    it->second->request.headers.push_back({std::string(key), std::string(field)});
                }
                return 0;
            }

            static int endHeaders(nghttp3_conn *, int64_t streamId, int fin, void *connData, void *)
            {
                auto &self = *static_cast<Session *>(connData);
                auto it = self.requests.find(streamId);
                if (it != self.requests.end() && it->second->isConnect && !it->second->responseSubmitted)
                {
                    auto channel = std::make_shared<StreamChannel>(self.shared_from_this(), streamId);
                    const bool accepted = self.owner->connectHandler_ &&
                                          self.owner->connectHandler_(it->second->request, channel);
                    if (accepted)
                    {
                        if (!channel->acceptTunnel())
                        {
                            return NGHTTP3_ERR_CALLBACK_FAILURE;
                        }
                    }
                    else if (!self.submitStatus(streamId, 501))
                    {
                        return NGHTTP3_ERR_CALLBACK_FAILURE;
                    }
                }
                if (fin)
                {
                    return endStream(nullptr, streamId, connData, nullptr);
                }
                return 0;
            }

            static int endStream(nghttp3_conn *, int64_t streamId, void *connData, void *)
            {
                auto &self = *static_cast<Session *>(connData);
                auto it = self.requests.find(streamId);
                if (it != self.requests.end())
                {
                    it->second->requestFinished = true;
                    if (it->second->readReady)
                    {
                        it->second->readReady();
                    }
                    if (!it->second->responseSubmitted && !self.submitStatus(streamId, 501))
                    {
                        return NGHTTP3_ERR_CALLBACK_FAILURE;
                    }
                }
                return 0;
            }

            static int receiveData(nghttp3_conn *, int64_t streamId, const uint8_t *data, size_t len, void *connData,
                                   void *)
            {
                auto &self = *static_cast<Session *>(connData);
                auto it = self.requests.find(streamId);
                if (it == self.requests.end() ||
                    len > 16 * 1024 * 1024 - std::min<size_t>(16 * 1024 * 1024, it->second->receivedBody.size()))
                {
                    return NGHTTP3_ERR_CALLBACK_FAILURE;
                }
                it->second->receivedBody.append(reinterpret_cast<const char *>(data), len);
                if (it->second->readReady)
                {
                    it->second->readReady();
                }
                return 0;
            }

            static int streamClose(nghttp3_conn *, int64_t streamId, uint64_t, void *connData, void *)
            {
                static_cast<Session *>(connData)->requests.erase(streamId);
                return 0;
            }

            static nghttp3_ssize readResponse(nghttp3_conn *, int64_t streamId, nghttp3_vec *vec, size_t veccnt,
                                              uint32_t *flags, void *connData, void *)
            {
                auto &self = *static_cast<Session *>(connData);
                auto it = self.requests.find(streamId);
                if (it == self.requests.end() || veccnt == 0)
                {
                    return NGHTTP3_ERR_CALLBACK_FAILURE;
                }
                auto &state = *it->second;
                const size_t available = state.responseBody.size() - state.responseReadOffset;
                if (available == 0)
                {
                    if (state.responseFinished)
                    {
                        *flags |= NGHTTP3_DATA_FLAG_EOF;
                        return 0;
                    }
                    return NGHTTP3_ERR_WOULDBLOCK;
                }
                vec[0].base = reinterpret_cast<uint8_t *>(state.responseBody.data() + state.responseReadOffset);
                vec[0].len = available;
                state.responseReadOffset += available;
                if (state.responseFinished)
                {
                    *flags |= NGHTTP3_DATA_FLAG_EOF;
                }
                return 1;
            }

            bool submitStatus(int64_t streamId, unsigned status, bool streamBody = false)
            {
                auto it = requests.find(streamId);
                if (it == requests.end() || it->second->responseSubmitted || http == nullptr)
                {
                    return false;
                }

                std::string statusValue = std::to_string(status);
                auto nv = [](const char *name, std::string &value) {
                    return nghttp3_nv{reinterpret_cast<uint8_t *>(const_cast<char *>(name)),
                                      reinterpret_cast<uint8_t *>(value.data()), std::strlen(name), value.size(),
                                      NGHTTP3_NV_FLAG_NONE};
                };
                std::string name{":status"};
                nghttp3_nv fields[] = {nv(name.c_str(), statusValue)};
                nghttp3_data_reader reader{.read_data = readResponse};
                if (nghttp3_conn_submit_response(http, streamId, fields, 1, streamBody ? &reader : nullptr) != 0)
                {
                    return false;
                }
                it->second->responseSubmitted = true;
                return true;
            }

            bool setupHttp3()
            {
                nghttp3_callbacks callbacks{};
                callbacks.stream_close = streamClose;
                callbacks.recv_data = receiveData;
                callbacks.begin_headers = beginHeaders;
                callbacks.recv_header = receiveHeader;
                callbacks.end_headers = endHeaders;
                callbacks.end_stream = endStream;
                nghttp3_settings settings;
                nghttp3_settings_default(&settings);
                settings.enable_connect_protocol = 1;
                settings.qpack_max_dtable_capacity = 4096;
                settings.qpack_blocked_streams = 100;
                if (nghttp3_conn_server_new(&http, &callbacks, &settings, nullptr, this) != 0)
                {
                    return false;
                }

                int64_t controlId = -1;
                int64_t encoderId = -1;
                int64_t decoderId = -1;
                if (ngtcp2_conn_open_uni_stream(quic, &controlId, nullptr) != 0 ||
                    ngtcp2_conn_open_uni_stream(quic, &encoderId, nullptr) != 0 ||
                    ngtcp2_conn_open_uni_stream(quic, &decoderId, nullptr) != 0)
                {
                    return false;
                }
                return nghttp3_conn_bind_control_stream(http, controlId) == 0 &&
                       nghttp3_conn_bind_qpack_streams(http, encoderId, decoderId) == 0;
            }

            static int handshakeCompleted(ngtcp2_conn *, void *userData)
            {
                auto &self = *static_cast<Session *>(userData);
                return self.setupHttp3() ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
            }

            static int receiveStreamData(ngtcp2_conn *conn, uint32_t flags, int64_t streamId, uint64_t,
                                         const uint8_t *data, size_t len, void *userData, void *)
            {
                auto &self = *static_cast<Session *>(userData);
                if (self.http == nullptr)
                {
                    return 0;
                }
                auto consumed = nghttp3_conn_read_stream2(
                    self.http, streamId, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                    ngtcp2_conn_get_timestamp(conn));
                if (consumed < 0 ||
                    ngtcp2_conn_extend_max_stream_offset(conn, streamId, static_cast<uint64_t>(consumed)) != 0)
                {
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                ngtcp2_conn_extend_max_offset(conn, static_cast<uint64_t>(consumed));
                return 0;
            }

            bool initialize(uint32_t version, const ngtcp2_cid &clientDcid, const ngtcp2_cid &clientScid)
            {
                static const int cryptoInitResult = ngtcp2_crypto_ossl_init();
                if (cryptoInitResult != 0)
                {
                    return false;
                }
                ngtcp2_callbacks callbacks{};
                callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
                callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
                callbacks.handshake_completed = handshakeCompleted;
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

                ngtcp2_cid scid{};
                scid.datalen = 8;
                if (RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1)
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
                params.original_dcid = clientDcid;
                params.original_dcid_present = 1;

                int rv = ngtcp2_conn_server_new(&quic, &clientScid, &scid, &path, version, &callbacks,
                                                &quicSettings, &params, nullptr, this);
                if (rv != 0)
                {
                    LOG_WARN("HTTP/3: ngtcp2_conn_server_new failed: {}", ngtcp2_strerror(rv));
                    return false;
                }

                rv = ngtcp2_crypto_ossl_ctx_new(&tls, nullptr);
                if (rv != 0)
                {
                    LOG_WARN("HTTP/3: ngtcp2 OpenSSL context allocation failed: {}", rv);
                    return false;
                }
                ssl = SSL_new(owner->sslContext_);
                if (ssl == nullptr)
                {
                    char error[256]{};
                    ERR_error_string_n(ERR_get_error(), error, sizeof(error));
                    LOG_WARN("HTTP/3: SSL_new failed: {}", error);
                    return false;
                }
                ngtcp2_crypto_ossl_ctx_set_ssl(tls, ssl);
                if (ngtcp2_crypto_ossl_configure_server_session(ssl) != 0)
                {
                    LOG_WARN("HTTP/3: OpenSSL QUIC server session configuration failed");
                    return false;
                }
                SSL_set_app_data(ssl, &connRef);
                SSL_set_accept_state(ssl);
                ngtcp2_conn_set_tls_native_handle(quic, tls);
                return true;
            }

            bool receive(const uint8_t *packet, size_t len)
            {
                ngtcp2_pkt_info packetInfo{};
                int rv = ngtcp2_conn_read_pkt(quic, &path, &packetInfo, packet, len, now());
                if (rv != 0)
                {
                    LOG_WARN("HTTP/3: QUIC packet rejected: {}", ngtcp2_strerror(rv));
                    return false;
                }
                return flush();
            }

            bool expire()
            {
                if (now() < ngtcp2_conn_get_expiry2(quic))
                {
                    return true;
                }
                if (ngtcp2_conn_handle_expiry(quic, now()) != 0)
                {
                    return false;
                }
                return flush();
            }

            bool flush()
            {
                std::array<uint8_t, 64 * 1024> packet{};
                std::array<nghttp3_vec, 16> vectors{};
                for (size_t attempts = 0; attempts < 64; ++attempts)
                {
                    ngtcp2_pkt_info packetInfo{};
                    ngtcp2_ssize written = 0;
                    if (http == nullptr)
                    {
                        written = ngtcp2_conn_write_pkt(quic, &path, &packetInfo, packet.data(), packet.size(), now());
                    }
                    else
                    {
                        int64_t streamId = -1;
                        int fin = 0;
                        nghttp3_ssize vectorCount =
                            nghttp3_conn_writev_stream(http, &streamId, &fin, vectors.data(), vectors.size());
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
                            quic, &path, &packetInfo, packet.data(), packet.size(), &dataLen, flags, streamId,
                            reinterpret_cast<const ngtcp2_vec *>(vectors.data()), static_cast<size_t>(vectorCount),
                            now());
                        if (written == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                        {
                            nghttp3_conn_block_stream(http, streamId);
                            continue;
                        }
                        if (written == NGTCP2_ERR_WRITE_MORE)
                        {
                            if (nghttp3_conn_add_write_offset(http, streamId, static_cast<size_t>(dataLen)) != 0)
                            {
                                return false;
                            }
                            continue;
                        }
                        if (written >= 0 && dataLen >= 0 &&
                            nghttp3_conn_add_write_offset(http, streamId, static_cast<size_t>(dataLen)) != 0)
                        {
                            return false;
                        }
                    }
                    if (written < 0)
                    {
                        LOG_WARN("HTTP/3: QUIC packet generation failed: {}", ngtcp2_strerror(static_cast<int>(written)));
                        return false;
                    }
                    if (written == 0)
                    {
                        return true;
                    }
                    owner->sendTo(peer, std::string(reinterpret_cast<const char *>(packet.data()),
                                                    static_cast<size_t>(written)));
                }
                return true;
            }
        };

        SSL_CTX *sslContext_{};
        std::unordered_map<PeerKey, std::shared_ptr<Session>, PeerHash> sessions_{};
        std::function<bool(const http::Request &, std::shared_ptr<Stream>)> connectHandler_{};

    public:
        HandlerNativeHttp3() noexcept = default;
        explicit HandlerNativeHttp3(SSL_CTX *sslContext) noexcept : sslContext_(sslContext) {}

        void setConnectHandler(std::function<bool(const http::Request &, std::shared_ptr<Stream>)> handler)
        {
            connectHandler_ = std::move(handler);
        }

        void onDatagram(const sockaddr_in &peer, const char *data, size_t len) noexcept override
        {
            if (data == nullptr || len == 0 || sslContext_ == nullptr)
            {
                return;
            }
            PeerKey key{peer.sin_addr.s_addr, peer.sin_port};
            auto it = sessions_.find(key);
            if (it == sessions_.end())
            {
                if (sessions_.size() >= 1024)
                {
                    return;
                }
                if ((static_cast<uint8_t>(data[0]) & 0x80) == 0)
                {
                    return;
                }

                ngtcp2_version_cid versionCid{};
                if (ngtcp2_pkt_decode_version_cid(
                        &versionCid, reinterpret_cast<const uint8_t *>(data), len, 0) != 0)
                {
                    LOG_DEBUG("HTTP/3: ignored malformed QUIC long header");
                    return;
                }
                ngtcp2_pkt_hd header{};
                auto decodedHeader = ngtcp2_pkt_decode_hd_long(
                    &header, reinterpret_cast<const uint8_t *>(data), len);
                if (decodedHeader < 0 || header.type != NGTCP2_PKT_INITIAL || versionCid.scidlen == 0)
                {
                    LOG_DEBUG("HTTP/3: ignored non-Initial QUIC packet");
                    return;
                }

                sockaddr_in local{};
                socklen_t localLen = sizeof(local);
                if (::getsockname(fd(), reinterpret_cast<sockaddr *>(&local), &localLen) != 0)
                {
                    return;
                }

                auto session = std::make_shared<Session>(this, peer, local);
                ngtcp2_cid clientDcid{};
                ngtcp2_cid clientScid{};
                clientDcid.datalen = versionCid.dcidlen;
                clientScid.datalen = versionCid.scidlen;
                std::memcpy(clientDcid.data, versionCid.dcid, clientDcid.datalen);
                std::memcpy(clientScid.data, versionCid.scid, clientScid.datalen);
                if (!session->initialize(versionCid.version, clientDcid, clientScid))
                {
                    LOG_WARN("HTTP/3: failed to initialize QUIC session");
                    return;
                }
                it = sessions_.emplace(key, std::move(session)).first;
            }

            if (!it->second->receive(reinterpret_cast<const uint8_t *>(data), len))
            {
                LOG_WARN("HTTP/3: removing failed QUIC session");
                sessions_.erase(it);
                return;
            }
            flushAsyncWrite();
        }

        void onTimer() noexcept
        {
            for (auto it = sessions_.begin(); it != sessions_.end();)
            {
                if (!it->second->expire())
                {
                    LOG_WARN("HTTP/3: QUIC timer expired a session");
                    it = sessions_.erase(it);
                }
                else
                {
                    ++it;
                }
            }
            flushAsyncWrite();
        }
    };
} // namespace mynet::http3

namespace mynet::handler
{
    /**
     * @brief HTTP/3 代理协议服务端入站状态机处理器 (HTTP/3 Proxy Inbound)
     *
     * 接收客户端的 HTTP/3 CONNECT / CONNECT-UDP 隧道建立请求，
     * 解析目标 ProxyAddress，并回复 200 响应后进入 STREAMING 状态。
     */
    class HandlerInboundHttp3Proxy : public Handler
    {
    public:
        [[nodiscard]] bool canSplice() const noexcept override { return false; }

    private:
        enum class Step : uint8_t
        {
            REQUEST,
            STREAMING,
            ERROR
        };
        Step step_{Step::REQUEST};

    public:
        HandlerInboundHttp3Proxy() noexcept = default;
        ~HandlerInboundHttp3Proxy() noexcept override = default;

        void reset() noexcept override
        {
            Handler::reset();
            step_ = Step::REQUEST;
        }

        void handle() override
        {
            switch (step_)
            {
            case Step::REQUEST:
            {
                if (requestBytes() < 2)
                {
                    return;
                }
                http3::FrameDecoder decoder;
                while (requestBytes() > 0)
                {
                    auto fRes = decoder.nextView(requestBuffer_);
                    if (!fRes.has_value() || !fRes->has_value())
                    {
                        break;
                    }
                    const auto &f = **fRes;

                    if (f.type == std::to_underlying(http3::FRAME_TYPE::HEADERS))
                    {
                        auto decRes = http3::decodeHeaders(f.payload);
                        if (decRes.has_value())
                        {
                            auto request = http::requestFromHeaderBlock(3, *decRes);
                            if (request.method == "CONNECT" && !request.authority.empty())
                            {
                                auto parsed = Address::parseHostPort(request.authority, 443);
                                if (parsed.has_value())
                                {
                                    setTarget(*parsed);
                                    setCommand(http::proxy::kCmdConnect);

                                    std::string resp;
                                    http::Response response;
                                    response.statusCode = 200;
                                    std::string enc;
                                    http3::encodeHeaders(enc, http::responseToHeaderBlock(response));
                                    http3::appendFrame(resp, std::to_underlying(http3::FRAME_TYPE::HEADERS), enc);
                                    [[maybe_unused]] auto _p = pushResponse(std::move(resp));

                                    step_ = Step::STREAMING;
                                    setStage(InboundStage::STREAMING);
                                    return;
                                }
                            }
                        }
                    }
                }
                break;
            }
            case Step::STREAMING:
            case Step::ERROR:
                break;
            }
        }
    };
} // namespace mynet::handler
