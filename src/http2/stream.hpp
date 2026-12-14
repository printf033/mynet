#pragma once

#include "http/common.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace mynet::http2
{

    template <typename Owner>
    struct ResponseContext
    {
        std::atomic<Owner *> owner{nullptr};
        std::atomic<bool> active{true};
        std::function<void(std::function<void()>)> postTask{};
        uint32_t streamId{0};
        bool started{false};
    };

    template <typename StreamHandler, typename Owner>
    struct StreamSlot
    {
        StreamHandler *handler{nullptr};
        http::Request request{};
        std::shared_ptr<ResponseContext<Owner>> responseContext{};
        int64_t sendWindow{0};
        uint32_t recvWindow{0};
        uint32_t pendingOffset{0};
        bool headersReceived{false};
        bool remoteEnded{false};
        bool localEnded{false};
        bool finalSent{false};
        bool readPaused{false};
        std::string pending{};

        void initialize(StreamHandler *streamHandler, int64_t initialSendWindow, uint32_t initialRecvWindow)
        {
            handler = streamHandler;
            request = {};
            responseContext.reset();
            sendWindow = initialSendWindow;
            recvWindow = initialRecvWindow;
            pendingOffset = 0;
            headersReceived = false;
            remoteEnded = false;
            localEnded = false;
            finalSent = false;
            readPaused = false;
            pending.clear();
        }

        void invalidateResponse() noexcept
        {
            if (responseContext)
            {
                responseContext->active.store(false, std::memory_order_release);
                responseContext->owner.store(nullptr, std::memory_order_release);
                responseContext.reset();
            }
        }
    };

} // namespace mynet::http2
