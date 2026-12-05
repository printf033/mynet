#include "agentGroup.hpp"
#include "common/endpoint.hpp"
#include "config/log.hpp"
#include "core.hpp"
#include "error.hpp"
#include "reactor.hpp"

#include <chrono>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>

// epoll 驱动的 OpenAI Chat Completions 兼容服务端。用法：
//
//     ./reactor_agent               # 监听 0.0.0.0:8080
//     ./reactor_agent 0.0.0.0:9000
//
// 端到端示例：
//     curl -s http://127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"mynet-agent","messages":[{"role":"user","content":"列出文件"}]}'
//
// 流式示例（追加 "stream": true，观察 chunked SSE 逐块输出）。

int main(int argc, char *argv[])
{
    mynet::log::init();

    if (argc >= 3 && std::string_view(argv[1]) == "--oneshot")
    {
        const std::string prompt = argv[2];
        const auto envRt = mynet::agent::AgentRuntime::fromEnv();

        mynet::MynetConfig cfg;
        mynet::InboundConfig inCfg;
        inCfg.tag = "ai-in";
        inCfg.protocol = "openai";
        inCfg.host = "127.0.0.1";
        inCfg.port = 0;
        cfg.inbounds.push_back(inCfg);

        mynet::Core<> core(cfg);
        if (auto res = core.start(); !res)
        {
            LOG_ERROR("core.start failed: {}", mynet::toString(res.error()));
            return EXIT_FAILURE;
        }
        core.agentRuntime()->workspace = envRt->workspace;
        core.agentRuntime()->upstreamUrl = envRt->upstreamUrl;
        core.agentRuntime()->upstreamApiKey = envRt->upstreamApiKey;
        core.agentRuntime()->upstreamModel = envRt->upstreamModel;
        if (!envRt->upstreamUrl.empty())
        {
            if (auto dl = mynet::DialerOpenAi::fromUrl("up", envRt->upstreamUrl, envRt->upstreamApiKey,
                                                       envRt->upstreamModel);
                dl)
            {
                core.agentRuntime()->dialer = *dl;
            }
        }

        const uint16_t port = core.acceptors().acceptors().front()->port();
        mynet::openai::ChatCompletionOutcome outcome;

        std::thread cli([&]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            auto c = mynet::DialerOpenAi::fromUrl("cli", "http://127.0.0.1:" + std::to_string(port) + "/v1", "",
                                                  envRt->upstreamModel);
            if (c)
            {
                mynet::openai::ChatCompletionRequest req;
                req.stream = true;
                req.messages = {mynet::openai::ChatMessage::user(prompt)};
                outcome = (*c)->dialChat(
                    req,
                    [](const mynet::openai::StreamDelta &d) {
                        if (!d.text.empty())
                        {
                            std::cout << d.text << std::flush;
                        }
                    },
                    {}, std::chrono::seconds(90));
            }
            core.quit();
        });

        if (auto r = core.run(); !r)
        {
            LOG_ERROR("core.run failed: {}", mynet::toString(r.error()));
        }
        cli.join();
        core.stop();
        std::cout << "\n";
        if (!outcome.ok())
        {
            std::cerr << "ERROR (http=" << outcome.httpStatus << "): " << outcome.error << "\n";
            return EXIT_FAILURE;
        }
        return 0;
    }

    mynet::example::Endpoint listen;
    if (!mynet::example::resolveEndpoint(argc > 1 ? argv[1] : nullptr, "0.0.0.0:8080", SOCK_STREAM, listen))
    {
        LOG_ERROR("mynet: cannot resolve endpoint '{}' (expected host:port)",
                  argc > 1 ? argv[1] : "0.0.0.0:8080");
        return EXIT_FAILURE;
    }
    const auto rt = mynet::agent::OpenAiChatHandler::defaultRuntime();
    LOG_INFO("listening on {} (OpenAI Chat Completions, reactor, workspace={}, upstream={})",
             listen.text, rt->workspace, rt->upstreamUrl.empty() ? "https://api.openai.com/v1" : rt->upstreamUrl);

    using Handler = mynet::agent::OpenAiChatHandler;
    if (auto res = mynet::Reactor<mynet::AcceptorBase<Handler>>().runTcp(listen.ip, listen.port()); !res)
    {
        LOG_ERROR("mynet: {}", mynet::toString(res.error()));
        return mynet::toExitCode(res.error());
    }
    return 0;
}
