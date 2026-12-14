#pragma once

#include "http/common.hpp"
#include "stream.hpp"
#include <functional>
#include <memory>
#include <utility>

namespace mynet::http2
{

    template <typename Owner>
    class ResponseSinkAdapter
    {
        using Context = ResponseContext<Owner>;

    public:
        [[nodiscard]] static http::ResponseSink create(const std::shared_ptr<Context> &context)
        {
            const std::weak_ptr<Context> weakContext = context;
            return http::ResponseSink(
                [weakContext](http::ResponseHead head) mutable
                {
                    return dispatch(weakContext, [head = std::move(head)](Owner &owner, Context &active) mutable
                                    { owner.beginResponse(active, std::move(head)); });
                },
                [weakContext](std::string chunk) mutable
                {
                    return dispatch(weakContext, [chunk = std::move(chunk)](Owner &owner, Context &active) mutable
                                    { owner.writeResponse(active, std::move(chunk)); });
                },
                [weakContext]
                { return dispatch(weakContext, [](Owner &owner, Context &active) { owner.finishResponse(active); }); },
                [weakContext](std::string reason) mutable
                {
                    (void)dispatch(weakContext, [reason = std::move(reason)](Owner &owner, Context &active) mutable
                                   { owner.failResponse(active, std::move(reason)); });
                },
                [weakContext]
                { (void)dispatch(weakContext, [](Owner &owner, Context &active) { owner.cancelResponse(active); }); });
        }

    private:
        template <typename F>
        static bool dispatch(const std::weak_ptr<Context> &weakContext, F &&fn)
        {
            auto context = weakContext.lock();
            if (!context || !context->active.load(std::memory_order_acquire))
            {
                return false;
            }
            if (context->owner.load(std::memory_order_acquire) == nullptr)
            {
                return false;
            }
            auto postTask = context->postTask;
            auto task = [context = std::move(context), fn = std::forward<F>(fn)]() mutable
            {
                if (!context->active.load(std::memory_order_acquire))
                {
                    return;
                }
                if (Owner *owner = context->owner.load(std::memory_order_acquire); owner != nullptr)
                {
                    fn(*owner, *context);
                }
            };
            if (postTask)
            {
                postTask(std::move(task));
            }
            else
            {
                task();
            }
            return true;
        }
    };

} // namespace mynet::http2
