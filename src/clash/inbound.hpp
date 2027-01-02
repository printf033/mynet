#pragma once

#include "../core.hpp"
#include "../http/common.hpp"
#include "common.hpp"

#include <memory>
#include <string>
#include <utility>

namespace mynet::clash
{
    template <typename CoreT = Core<>>
    class HandlerInboundClash final : public http::StreamHandler
    {
    private:
        std::shared_ptr<Controller<CoreT>> controller_{};

    public:
        explicit HandlerInboundClash(std::shared_ptr<Controller<CoreT>> controller)
            : controller_(std::move(controller))
        {
        }

        void onRequest(http::IncomingRequest incoming) override
        {
            auto controller = controller_;
            auto transport = incoming.transport;
            http::collectRequestBody(
                incoming.body,
                [controller, transport, head = std::move(incoming.head), response = std::move(incoming.response)](
                    std::string body) mutable
                {
                    http::Request request = http::requestFromHead(std::move(head));
                    request.body = std::move(body);
                    if (controller)
                    {
                        controller->handleRequest(std::move(request), std::move(response), transport);
                    }
                    else
                    {
                        http::ResponseHead error;
                        error.statusCode = 503;
                        error.keepAlive = false;
                        (void)response.begin(std::move(error));
                        (void)response.finish();
                    }
                });
        }
    };

} // namespace mynet::clash
