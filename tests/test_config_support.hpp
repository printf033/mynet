#pragma once

#include "configHolder.hpp"
#include <gtest/gtest.h>

namespace mynet::test
{
    inline MynetConfig makeRuntimeTestConfig()
    {
        MynetConfig cfg{};
        cfg.server.host = "127.0.0.1";
        cfg.server.port = 0;
        cfg.server.backlog = 128;
        cfg.server.maxConnections = 8192;
        cfg.server.idleTimeoutSecs = 0;
        cfg.server.tcpNoDelay = true;
        cfg.server.tcpQuickAck = false;
        cfg.server.enableSplice = true;
        cfg.server.reuseAddr = true;
        cfg.server.reusePort = true;
        cfg.server.engine = "reactor";
        cfg.reactor.maxEvents = 1024;
        cfg.reactor.idleSweepIntervalMs = 1000;
        cfg.proactor.sqEntries = 2048;
        cfg.proactor.cqEntries = 2048;
        cfg.proactor.maxAcceptEvents = 256;
        cfg.proactor.bufEntries = 1024;
        cfg.proactor.bufSize = 4096;
        cfg.proactor.udpBufSize = 64 * 1024;
        cfg.proactor.bufRingAlignment = 4096;
        cfg.proactor.cqeWaitMs = 1000;
        cfg.connection.responseCapacity = 64;
        cfg.connection.readChunkSize = 4096;
        cfg.connection.maxRequestBytes = 4 * 1024 * 1024;
        cfg.connection.writeHighWaterMark = 4 * 1024 * 1024;
        cfg.connection.writeHardCapFactor = 2;
        cfg.connection.spliceChunkSize = 64 * 1024;
        cfg.connection.maxWriteIov = 16;
        cfg.connection.readHighWaterMark = 64 * 1024;
        cfg.connection.maxDrainRounds = 64;
        cfg.datagram.maxDatagramBytes = (64 * 1024) - 1;
        cfg.datagram.maxPendingOutgoing = 1024;
        cfg.security.minVersion = 0x0303;
        cfg.security.maxVersion = 0;
        cfg.security.sessionTimeout = 3600;
        cfg.security.enableSessionTickets = true;
        cfg.security.numTickets = 2;
        cfg.security.sessionIdContext = "mynet";
        cfg.http1.maxUrlLength = 8192;
        cfg.http1.maxHeadersCount = 100;
        cfg.http1.maxHeaderFieldLength = 4096;
        cfg.http1.maxHeaderValueLength = 16 * 1024;
        cfg.http1.maxTotalHeadersLength = 64 * 1024;
        cfg.http1.maxBodyLength = 16 * 1024 * 1024;
        cfg.http2.maxConcurrentStreams = 100;
        cfg.http2.initialWindowSize = 65535;
        cfg.http2.maxFrameSize = 16384;
        cfg.http2.maxHeaderListSize = 64 * 1024;
        cfg.http2.headerTableSize = 4096;
        cfg.http3.maxRequestBodyBytes = 16 * 1024 * 1024;
        cfg.http3.maxStreamBufferBytes = 16 * 1024 * 1024;
        cfg.http3.maxHeaderBlockBytes = 64 * 1024;
        cfg.http3.maxHeaderEntries = 256;
        cfg.http3.port = 4433;
        cfg.proxy.autoReplyConnectSuccess = true;
        cfg.forwarder.enableSplice = true;
        cfg.forwarder.propagateClose = true;
        cfg.forwarder.spliceChunkSize = 1024 * 1024;
        cfg.forwarder.splicePipeSize = 1024 * 1024;
        cfg.forwarder.spliceBatchSize = 4 * 1024 * 1024;
        cfg.forwarder.spliceMaxRounds = 16;
        cfg.forwarder.pumpReadMaxRounds = 64;
        cfg.forwarder.bufferChunkSize = 16 * 1024;
        cfg.forwarder.sessionIdleTimeoutSecs = 300;
        cfg.forwarder.udpSessionTimeoutSecs = 60;
        cfg.router.defaultOutbound = "direct";
        cfg.dns.port = 53;
        cfg.dns.ttlSecs = 300;
        cfg.dns.enableCache = true;
        cfg.controller.enabled = false;
        cfg.controller.host = "127.0.0.1";
        cfg.controller.port = 9090;
        cfg.agent.enabled = true;
        cfg.agent.workspace = ".";
        cfg.agent.model = "mynet-agent";
        cfg.agent.maxTurns = 24;
        cfg.agent.maxParallelToolCalls = 8;
        cfg.agent.maxContextTokens = 64000;
        cfg.agent.compactThresholdRatio = 0.80;
        cfg.agent.keepRecentMessages = 8;
        cfg.agent.toolSpilloverLimit = 32768;
        cfg.agent.bashTimeoutMs = 30000;
        cfg.agent.modelTimeoutMs = 120000;
        cfg.agent.effort = "auto";
        cfg.agent.autoApprove = true;
        cfg.agent.enableStreaming = true;
        cfg.agent.enableCompaction = true;
        cfg.agent.enableRepeatGuard = true;
        cfg.agent.enablePrefixStability = true;
        cfg.agent.maxContinuations = 2;
        cfg.agent.maxEmptyRetries = 2;
        return cfg;
    }

    class RuntimeTestConfigEnvironment final : public ::testing::Environment
    {
    public:
        void SetUp() override { publishMynetConfig(makeRuntimeTestConfig()); }
    };

    inline const bool runtimeTestConfigRegistered = []()
    {
        ::testing::AddGlobalTestEnvironment(new RuntimeTestConfigEnvironment());
        return true;
    }();
} // namespace mynet::test
