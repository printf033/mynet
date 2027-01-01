#pragma once

#include "handler.hpp"
#include <type_traits>
#include <utility>
#include <variant>

namespace mynet
{
    /**
     * @brief 通用多协议入站嗅探分发器
     *
     * 按需实例化唯一命中的子协议处理器，并同步父子处理器的缓冲区、连接状态和响应。
     */
    template <typename... ChildHandlers>
    class Multiplexer : public Handler
    {
    protected:
        std::variant<std::monostate, ChildHandlers...> activeVariant_{std::monostate{}};
        bool requestNotified_{false};

        template <typename ChildT, typename... Args>
        inline ChildT &emplaceChild(Args &&...args)
        {
            return activeVariant_.template emplace<ChildT>(std::forward<Args>(args)...);
        }

        [[nodiscard]] inline Handler *activeChild() noexcept
        {
            return std::visit(
                [](auto &v) noexcept -> Handler *
                {
                    if constexpr (std::is_same_v<std::decay_t<decltype(v)>, std::monostate>)
                    {
                        return nullptr;
                    }
                    else
                    {
                        return &v;
                    }
                },
                activeVariant_);
        }

        [[nodiscard]] inline const Handler *activeChild() const noexcept
        {
            return std::visit(
                [](const auto &v) noexcept -> const Handler *
                {
                    if constexpr (std::is_same_v<std::decay_t<decltype(v)>, std::monostate>)
                    {
                        return nullptr;
                    }
                    else
                    {
                        return &v;
                    }
                },
                activeVariant_);
        }

        inline void syncToChild(Handler &child)
        {
            if (child.connection() != connection())
            {
                child.setConnection(connection());
            }
            if (child.fd() != fd() && fd() >= 0)
            {
                child.onConnect(fd());
            }
            const size_t available = requestBytes();
            if (available > child.requestBytes())
            {
                const size_t difference = available - child.requestBytes();
                const char *bytes = requestBegin() + child.requestBytes();
                [[maybe_unused]] auto _ = child.appendRequest(bytes, static_cast<ssize_t>(difference));
            }
        }

        inline void syncFromChild(Handler &child)
        {
            const size_t childAvailable = child.requestBytes();
            if (requestBytes() > childAvailable)
            {
                requestConsume(requestBytes() - childAvailable);
            }

            while (child.hasResponse())
            {
                std::string response = child.takeResponse();
                [[maybe_unused]] auto _ = pushResponse(std::move(response));
            }

            if (child.closeAfterResponse())
            {
                setCloseAfterResponse(true);
            }
        }

        inline bool driveChild(Handler &child)
        {
            if (isEstablished() && child.isPassthrough())
            {
                return true;
            }
            syncToChild(child);
            child.setOnConnectResult([this](bool success) { this->notifyConnectResult(success); });
            child.drive();
            syncFromChild(child);
            if (child.isEstablished())
            {
                setStage(handler::InboundStage::STREAMING);
                targetAddress_ = child.targetAddress();
                command_ = child.command();
                if (!requestNotified_)
                {
                    requestNotified_ = true;
                    if (requestCallback_ && targetAddress_.has_value())
                    {
                        requestCallback_(command_, *targetAddress_);
                    }
                }
                return true;
            }
            return false;
        }

    public:
        using Handler::Handler;
        ~Multiplexer() noexcept override = default;

        void notifyConnectResult(bool success) noexcept override
        {
            Handler::notifyConnectResult(success);
            if (auto *child = activeChild(); child != nullptr)
            {
                child->notifyConnectResult(success);
            }
        }

        [[nodiscard]] bool isPassthrough() const noexcept override
        {
            if (!Handler::isPassthrough())
            {
                return false;
            }
            if (const auto *child = activeChild(); child != nullptr)
            {
                return child->isPassthrough();
            }
            return true;
        }

        [[nodiscard]] bool canSplice() const noexcept override
        {
            if (!Handler::canSplice())
            {
                return false;
            }
            if (const auto *child = activeChild(); child != nullptr)
            {
                return child->canSplice();
            }
            return true;
        }

        [[nodiscard]] bool hasExternalDataPlane() const noexcept override
        {
            if (Handler::hasExternalDataPlane())
            {
                return true;
            }
            if (const auto *child = activeChild(); child != nullptr)
            {
                return child->hasExternalDataPlane();
            }
            return false;
        }

        [[nodiscard]] bool shouldSuppressConnRecv() const noexcept override
        {
            if (Handler::shouldSuppressConnRecv())
            {
                return true;
            }
            if (const auto *child = activeChild(); child != nullptr)
            {
                return child->shouldSuppressConnRecv();
            }
            return false;
        }

        void notifyExternalData() override
        {
            Handler::notifyExternalData();
            if (auto *child = activeChild(); child != nullptr)
            {
                child->notifyExternalData();
            }
        }

        [[nodiscard]] int handleExternalReactorIo(uint32_t events) override
        {
            if (const int result = Handler::handleExternalReactorIo(events); result >= 0)
            {
                return result;
            }
            if (auto *child = activeChild(); child != nullptr)
            {
                return child->handleExternalReactorIo(events);
            }
            return -1;
        }

        [[nodiscard]] bool isEstablished() const noexcept override
        {
            if (const auto *child = activeChild(); child != nullptr)
            {
                return child->isEstablished();
            }
            return Handler::isEstablished();
        }

        void reset() noexcept override
        {
            Handler::reset();
            requestNotified_ = false;
            activeVariant_.template emplace<std::monostate>();
        }
    };

} // namespace mynet
