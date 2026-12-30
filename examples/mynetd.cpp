/**
 * @file mynetd.cpp
 * @brief mynet 生产级统一代理内核守护进程入口 (mynetd Daemon Entrypoint)。
 *
 * 完全复用 mynet 现有代码架构：
 * 1. 采用 AcceptorMixed 接入混合代理（SOCKS4/SOCKS5/HTTP）；
 * 2. 支持根据 server.engine 动态运行 Reactor (epoll) 或 Proactor (io_uring)；
 * 3. 联动 Core 完成策略路由分流、域名嗅探、eBPF 旁路过滤与出站拨号；
 * 4. 联动 Forwarder 实现 Linux splice 零拷贝双向流中继与流量统计；
 * 5. 支持 -t 拓扑语法校验、-d 后台守护运行、SIGHUP 沙箱化 Lua 配置热重载与 SIGINT/SIGTERM 平滑停机。
 */

#include "clash/controller.hpp"
#include "core.hpp"
#include "throne/service.hpp"
#include "config/log.hpp"
#include "config/lua.hpp"
#include "configHolder.hpp"
#include "connection.hpp"
#include "http/inbound.hpp"
#include "http/outbound.hpp"
#include "openai/acceptor.hpp"
#include "socks/socks4_protocol.hpp"
#include "socks/inbound.hpp"
#include "socks/socks5_protocol.hpp"
#include "socks/outbound.hpp"
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <getopt.h>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>

#ifdef __ANDROID__
// Android ARM64 Bionic requires PT_TLS alignment >= 64 with zero skew.
[[gnu::used]] alignas(64) thread_local int g_android_tls_align_guard = 0;
#endif

namespace
{

    std::function<void()> g_stopHandler{nullptr};
    volatile std::sig_atomic_t g_reloadRequested{0};

    void handleSignal(int sig) noexcept
    {
        if (sig == SIGHUP)
        {
            g_reloadRequested = 1;
        }
        else if (sig == SIGINT || sig == SIGTERM)
        {
            if (g_stopHandler)
            {
                g_stopHandler();
            }
        }
    }

    void printBanner()
    {
        std::cout << R"(
  __  __ __   __ _   _ _____ _____     ____ ___  ____  _____ 
 |  \/  |\ \ / /| \ | | ____|_   _|   / ___/ _ \|  _ \| ____|
 | |\/| | \ V / |  \| |  _|   | |    | |  | | | | |_) |  _|  
 | |  | |  | |  | |\  | |___  | |    | |__| |_| |  _ <| |___ 
 |_|  |_|  |_|  |_| \_|_____| |_|     \____\___/|_| \_\_____|
)" << '\n';
        std::cout << " Modern, High-Performance Proxy Kernel in C++26 (Linux)\n";
        std::cout << " Version: 1.0.0 | Release: 2026.11\n";
        std::cout << " Built with: GCC " << __GNUC__ << "." << __GNUC_MINOR__ << "." << __GNUC_PATCHLEVEL__
                  << " | -std=c++26 -fno-exceptions\n\n";
    }

    void printUsage(const char *progName)
    {
        std::cout << "Usage: " << progName << " [options]\n\n"
                  << "Options:\n"
                  << "  -c, --config <file>     Path to configuration file (default: config.lua)\n"
                  << "  -t, --test              Test configuration file syntax and core topology validity, then exit\n"
                  << "  -v, --version           Display kernel version, build parameters and capabilities\n"
                  << "  -h, --help              Display this help message\n"
                  << "  -d, --daemon            Run in background as a daemon\n\n"
                  << "Signals:\n"
                  << "  SIGINT, SIGTERM         Graceful shutdown\n"
                  << "  SIGHUP                  Live reload Lua configuration without service interruption\n\n";
    }

    template <template <typename...> class EngineTpl>
    int runDaemonCore(const mynet::MynetConfig &cfg, const std::string &configPath, const std::string &throneSocket)
    {
        mynet::Core<EngineTpl> core(cfg);

        using ControllerT = mynet::clash::Controller<mynet::Core<EngineTpl>>;
        std::shared_ptr<ControllerT> apiController{nullptr};
        std::function<bool()> reloadConfigNow;
        auto registerExternalAcceptors = [&](const mynet::MynetConfig &currentCfg)
        {
            apiController.reset();
            core.acceptors().registerAcceptor(
                std::make_shared<mynet::AcceptorOpenAi>("openai-api", currentCfg.server.host, 4222));

            if (currentCfg.controller.enabled)
            {
                apiController = std::make_shared<ControllerT>(&core, currentCfg.controller);
                apiController->setReloadHandler([&reloadConfigNow]() { return reloadConfigNow(); });
                core.acceptors().registerAcceptor(std::make_shared<mynet::clash::AcceptorController<
                                                   mynet::Core<EngineTpl>>>(apiController, currentCfg.controller.host,
                                                                            currentCfg.controller.port));
                if (currentCfg.controller.port != currentCfg.server.port)
                {
                    core.acceptors().registerAcceptor(std::make_shared<mynet::clash::AcceptorController<
                                                       mynet::Core<EngineTpl>>>(apiController, currentCfg.server.host,
                                                                                currentCfg.server.port));
                }
            }

            bool hasMainTcpInbound = false;
            for (const auto &inbound : core.acceptors().acceptors())
            {
                if (inbound == nullptr)
                {
                    continue;
                }
                const bool sameHost = (currentCfg.server.host == "0.0.0.0" || inbound->host() == "0.0.0.0" ||
                                       inbound->host() == currentCfg.server.host);
                if (inbound->type() != "controller" && inbound->type() != "datagram" &&
                    inbound->type() != "udp" && inbound->type() != "tun" && sameHost &&
                    inbound->port() == currentCfg.server.port)
                {
                    hasMainTcpInbound = true;
                    break;
                }
            }
            if (!hasMainTcpInbound && currentCfg.server.port > 0)
            {
                core.acceptors().registerAcceptor(
                    std::make_shared<mynet::AcceptorMixed>("default-mixed", currentCfg.server.host,
                                                           currentCfg.server.port));
            }
        };
        reloadConfigNow = [&]() -> bool
        {
            if (!mynet::reloadConfig(configPath))
            {
                LOG_ERROR("Configuration reload failed, keeping current running config");
                return false;
            }

            const auto reloadedCfg = mynet::getMynetConfig();
            core.applyConfig(reloadedCfg);
            registerExternalAcceptors(reloadedCfg);
            if (core.isRunning())
            {
                if (auto res = core.restartAfterReconfigure(reloadedCfg.server.backlog); !res)
                {
                    LOG_ERROR("Configuration reload failed while restarting listeners: {}",
                              mynet::toString(res.error()));
                    return false;
                }
            }
            LOG_INFO("Configuration live reloaded successfully");
            return true;
        };
        registerExternalAcceptors(cfg);

        if (core.ebpf() != nullptr)
        {
            LOG_INFO("dae eBPF Engine: initialized on interface '{}' (Kernel BPF: {}, Mode: {})",
                     cfg.ebpf.wanInterface, core.ebpf()->isKernelBpfActive() ? "ACTIVE" : "EMULATION",
                     core.ebpf()->isKernelBpfActive() ? "Kernel TC Hook" : "User-space LPM Trie");
        }

        // 启动入站监听与出站管理器
        if (auto res = core.start(cfg.server.backlog); !res)
        {
            LOG_FATAL("Failed to start mynet core engine: {}", mynet::toString(res.error()));
            return 1;
        }

        // 打印就绪状态
        LOG_INFO("Core engine started successfully. Active listeners:");
        for (const auto &inbound : core.acceptors().acceptors())
        {
            LOG_INFO("  * Inbound [{}] protocol='{}' listening on {}:{} (fd: {})", inbound->tag(), inbound->type(),
                     inbound->host(), inbound->port(), inbound->listenFd());
        }
        LOG_INFO("Default outbound: '{}', active route rules: {}", core.router().defaultOutbound(),
                 core.router().rules().size());

        // 启动可选的 Throne UDS RPC 服务
        using ThroneServiceT = mynet::throne::ThroneIpcService<mynet::Core<EngineTpl>>;
        std::unique_ptr<ThroneServiceT> throneService{nullptr};
        if (!throneSocket.empty())
        {
            LOG_INFO("Starting Throne UDS IPC service on: {}", throneSocket);
            throneService = std::make_unique<ThroneServiceT>(
                std::shared_ptr<mynet::Core<EngineTpl>>(&core, [](auto *) {}));
            throneService->start(throneSocket);
        }

        // 运行编译期绑定的 Core 内置 I/O 引擎
        g_stopHandler = [&core]() { core.quit(); };
        g_reloadRequested = 0;
        const uint64_t reloadPollTimerId = core.engine().loop().runEvery(
            std::chrono::milliseconds(100),
            [&reloadConfigNow]()
            {
                if (g_reloadRequested != 0)
                {
                    g_reloadRequested = 0;
                    LOG_INFO("SIGHUP received: live reloading Lua configuration...");
                    (void)reloadConfigNow();
                }
            });
        int exitCode = 0;
        if (auto runRes = core.run(); !runRes)
        {
            LOG_ERROR("Server engine error: {}", mynet::toString(runRes.error()));
            exitCode = 1;
        }
        g_stopHandler = nullptr;
        if (reloadPollTimerId != 0)
        {
            [[maybe_unused]] auto _ = core.engine().loop().cancelTimer(reloadPollTimerId);
        }

        // 优雅关断
        LOG_INFO("Shutting down mynet proxy kernel gracefully...");
        if (throneService != nullptr)
        {
            throneService->stop();
        }
        core.stop();

        LOG_INFO("mynet kernel stopped. Statistics summary:");
        LOG_INFO("  - Total Bytes Uploaded:   {} bytes", core.totalBytesUp());
        LOG_INFO("  - Total Bytes Downloaded: {} bytes", core.totalBytesDown());
        LOG_INFO("  - Total Traffic Forwarded: {} bytes", core.totalBytes());
        return exitCode;
    }

} // namespace

int main(int argc, char *argv[])
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);

    // 1. 兼容 sing-box 风格子命令 (version, run, check)
    if (argc >= 2)
    {
        std::string_view subcmd = argv[1];
        if (subcmd == "version")
        {
            printBanner();
            std::cout << "mynet core version 1.0.0 (sing-box / throne compatible)\n";
            return 0;
        }
    }

    std::string configPath = "config.lua";
    std::string throneSocket = mynet::throne::ThroneIpcService<>::getSocketPathFromEnv();
    bool testConfigOnly = false;
    bool runDaemon = false;

    static struct option longOptions[] = {
        {"config", required_argument, nullptr, 'c'}, {"test", no_argument, nullptr, 't'},
        {"version", no_argument, nullptr, 'v'},      {"help", no_argument, nullptr, 'h'},
        {"daemon", no_argument, nullptr, 'd'},       {"socket", required_argument, nullptr, 's'},
        {nullptr, 0, nullptr, 0}};

    if (argc >= 2 && (std::string_view(argv[1]) == "run" || std::string_view(argv[1]) == "check"))
    {
        if (std::string_view(argv[1]) == "check")
        {
            testConfigOnly = true;
        }
        optind = 2;
    }

    int opt = 0;
    while ((opt = getopt_long(argc, argv, "c:tvhds:", longOptions, nullptr)) != -1)
    {
        switch (opt)
        {
        case 'c':
            configPath = optarg;
            break;
        case 's':
            throneSocket = optarg;
            break;
        case 't':
            testConfigOnly = true;
            break;
        case 'v':
            printBanner();
            std::cout << "mynet core version 1.0.0 (sing-box / throne compatible)\n";
            return 0;
        case 'h':
            printBanner();
            printUsage(argv[0]);
            return 0;
        case 'd':
            runDaemon = true;
            break;
        default:
            printUsage(argv[0]);
            return 1;
        }
    }

    // 2. 优先检测 Throne UDS IPC 环境变量与启动参数 (彻底解耦本地配置文件依赖)
    if (!throneSocket.empty())
    {
        LOG_INFO("==================================================================");
        LOG_INFO(" mynet proxy kernel running in Throne IPC Core mode");
        LOG_INFO(" Connecting to Throne UDS: {}", throneSocket);
        LOG_INFO("==================================================================");

        auto core = std::make_shared<mynet::Core<>>();
        mynet::throne::ThroneIpcService service(core);

        static mynet::throne::ThroneIpcService<> *g_thronePtr = nullptr;
        g_thronePtr = &service;

        std::signal(SIGINT, [](int) {
            if (g_thronePtr != nullptr)
                g_thronePtr->stop();
        });
        std::signal(SIGTERM, [](int) {
            if (g_thronePtr != nullptr)
                g_thronePtr->stop();
        });

        // 阻塞同步接入 Throne UDS 守护循环，等待 GUI 调度生命周期
        service.runSync(throneSocket);
        LOG_INFO("Throne IPC Core stopped cleanly");
        return 0;
    }

    // 3. 独立模式运行：加载 Lua 配置文件
    if (::access(configPath.c_str(), R_OK) != 0)
    {
        if (::access("config.lua", R_OK) == 0)
        {
            configPath = "config.lua";
        }
        else if (::access("../config.lua", R_OK) == 0)
        {
            configPath = "../config.lua";
        }
        else
        {
            std::cerr << "[ERROR] Cannot open configuration file: " << configPath << " (" << std::strerror(errno)
                      << ")\n";
            return 1;
        }
    }

    mynet::MynetConfig cfg{};
    if (!mynet::reloadConfig(configPath))
    {
        std::cerr << "[FATAL] Failed to parse configuration from: " << configPath << "\n";
        return 1;
    }
    cfg = mynet::getMynetConfig();

    // 模式 1：配置校验模式 (-t / --test)
    if (testConfigOnly)
    {
        std::cout << "[INFO] Validating configuration: " << configPath << " ...\n";
        mynet::Core testCore(cfg);

        // 执行拓扑闭包校验 (Fail-Fast)
        if (auto res = testCore.start(); !res)
        {
            std::cerr << "[ERROR] Configuration topology check FAILED: " << mynet::toString(res.error()) << "\n";
            return 1;
        }

        std::cout << "[OK] Configuration syntax is valid.\n"
                  << "[OK] Topology check PASSED:\n"
                  << "     - Engine selected:    " << cfg.server.engine << "\n"
                  << "     - Inbounds declared:  " << testCore.acceptors().size() << "\n"
                  << "     - Outbounds declared: " << testCore.dialers().size() << "\n"
                  << "     - Route rules loaded: " << testCore.router().rules().size() << "\n"
                  << "     - Default outbound:   '" << testCore.router().defaultOutbound() << "'\n"
                  << "     - Splice zero-copy:   " << (cfg.forwarder.enableSplice ? "ENABLED" : "DISABLED") << "\n";
        if (testCore.ebpf() != nullptr)
        {
            std::cout << "     - dae eBPF engine:    ENABLED (iface: " << cfg.ebpf.wanInterface << ")\n";
        }
        if (cfg.controller.enabled)
        {
            std::cout << "     - Control API:        ENABLED (" << cfg.controller.host << ":" << cfg.controller.port
                      << ")\n";
        }
        testCore.stop();
        return 0;
    }

    // 模式 2：守护进程后台化 (-d / --daemon)
    if (runDaemon)
    {
        if (::daemon(1, 0) < 0)
        {
            std::cerr << "[FATAL] daemon() failed: " << std::strerror(errno) << "\n";
            return 1;
        }
    }

    printBanner();
    LOG_INFO("Starting mynet proxy kernel (PID: {})", ::getpid());
    LOG_INFO("Loaded configuration from '{}'", configPath);

    // 注册信号处理器
    struct sigaction sa{};
    sa.sa_handler = handleSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGHUP, &sa, nullptr);

    // 忽略 SIGPIPE 避免对端异常断开导致进程崩溃
    struct sigaction saPipe{};
    saPipe.sa_handler = SIG_IGN;
    sigemptyset(&saPipe.sa_mask);
    ::sigaction(SIGPIPE, &saPipe, nullptr);

    // 根据配置在编译期绑定 Reactor 或 Proactor 模板实例化的 Core 并运行
#if defined(MYNET_ENABLE_URING)
    if (cfg.server.engine == "proactor")
    {
        return runDaemonCore<mynet::Proactor>(cfg, configPath, throneSocket);
    }
#else
    if (cfg.server.engine == "proactor")
    {
        LOG_WARN("Proactor (io_uring) is not enabled in this build; falling back to Reactor (epoll)");
    }
#endif
    return runDaemonCore<mynet::Reactor>(cfg, configPath, throneSocket);
}
