#pragma once

/**
 * @file config/lua.hpp
 * @brief 沙箱化 Lua 配置加载与热重载引擎（loadServerSection / reloadConfig）。
 *
 * 把 config.lua 中的 server / reactor / connection / datagram / proactor /
 * http2 / security 各段解析进 configHolder.hpp 定义的配置结构体，并提供
 * reloadConfig() 在信号或 mylog 热重载时重新装载。
 */

#include "config/log.hpp"
#include "configHolder.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <format>
#include <string>
#include <utility>

// 第三方 mylog 子模块的 Lua 配置头。探测成功时把 mylog 自身的日志/文件管理
// 热重载钩子一并联入，失败则退化为只重载 mynet 配置（MYNET_HAS_MYLOG_LUA=0）。
//
// 路径必须与子模块当前的布局保持一致：mylog 曾把它命名为 configer_lua.hpp，
// 后重命名为 lua_config.hpp。探测的是被包含文件而非本文件，因此与本库的
// src/config/lua.hpp 不冲突——包含解析先看各自目录，两个文件互不遮蔽。
#if __has_include("thirdparty/mylog/src/lua_config.hpp")
#include "thirdparty/mylog/src/lua_config.hpp"
#define MYNET_HAS_MYLOG_LUA 1
#else
#define MYNET_HAS_MYLOG_LUA 0
#endif

extern "C"
{
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

namespace mynet
{

    namespace detail
    {

        template <typename... Args>
        inline void printError(std::format_string<Args...> fmt, Args &&...args)
        {
            std::fprintf(stderr, "[mynet] config error: %s\n", std::format(fmt, std::forward<Args>(args)...).c_str());
        }

        inline void printError(std::format_string<> fmt)
        {
            std::fprintf(stderr, "[mynet] config error: %s\n", std::format(fmt).c_str());
        }

        /// 用于"已被自动修正、配置仍然生效"的情形，避免把纠偏写成拒绝。
        template <typename... Args>
        inline void printWarning(std::format_string<Args...> fmt, Args &&...args)
        {
            std::fprintf(stderr, "[mynet] config warning: %s\n", std::format(fmt, std::forward<Args>(args)...).c_str());
        }

        template <typename T>
        constexpr T clampValue(T val, T minVal, T maxVal) noexcept
        {
            return std::clamp(val, minVal, maxVal);
        }

        inline size_t tableLength(lua_State *L, int idx) noexcept
        {
#if LUA_VERSION_NUM >= 502
            return lua_rawlen(L, idx);
#else
            return lua_objlen(L, idx);
#endif
        }

        inline bool readNumberField(lua_State *L, int tableIdx, const char *key, lua_Integer &out, bool &valid)
        {
            lua_getfield(L, tableIdx, key);
            const int type = lua_type(L, -1);
            if (type == LUA_TNIL)
            {
                lua_pop(L, 1);
                return false;
            }
            if (type != LUA_TNUMBER)
            {
                printError("field '{}' expected number, got {}", key, lua_typename(L, type));
                valid = false;
                lua_pop(L, 1);
                return false;
            }
            out = lua_tointeger(L, -1);
            lua_pop(L, 1);
            return true;
        }

        inline bool readDoubleField(lua_State *L, int tableIdx, const char *key, double &out, bool &valid)
        {
            lua_getfield(L, tableIdx, key);
            const int type = lua_type(L, -1);
            if (type == LUA_TNIL)
            {
                lua_pop(L, 1);
                return false;
            }
            if (type != LUA_TNUMBER)
            {
                printError("field '{}' expected number, got {}", key, lua_typename(L, type));
                valid = false;
                lua_pop(L, 1);
                return false;
            }
            out = static_cast<double>(lua_tonumber(L, -1));
            lua_pop(L, 1);
            return true;
        }

        inline bool readBoolField(lua_State *L, int tableIdx, const char *key, bool &out, bool &valid)
        {
            lua_getfield(L, tableIdx, key);
            const int type = lua_type(L, -1);
            if (type == LUA_TNIL)
            {
                lua_pop(L, 1);
                return false;
            }
            if (type != LUA_TBOOLEAN)
            {
                printError("field '{}' expected boolean, got {}", key, lua_typename(L, type));
                valid = false;
                lua_pop(L, 1);
                return false;
            }
            out = lua_toboolean(L, -1) != 0;
            lua_pop(L, 1);
            return true;
        }

        inline bool readStringField(lua_State *L, int tableIdx, const char *key, std::string &out, bool &valid)
        {
            lua_getfield(L, tableIdx, key);
            const int type = lua_type(L, -1);
            if (type == LUA_TNIL)
            {
                lua_pop(L, 1);
                return false;
            }
            if (type != LUA_TSTRING)
            {
                printError("field '{}' expected string, got {}", key, lua_typename(L, type));
                valid = false;
                lua_pop(L, 1);
                return false;
            }
            size_t len = 0;
            const char *str = lua_tolstring(L, -1, &len);
            if (str != nullptr)
            {
                out.assign(str, len);
            }
            lua_pop(L, 1);
            return true;
        }

        inline bool requireField(lua_State *L, int tableIdx, const char *key)
        {
            lua_getfield(L, tableIdx, key);
            const bool present = lua_type(L, -1) != LUA_TNIL;
            lua_pop(L, 1);
            return present;
        }

        inline bool validateRequiredConfigFields(lua_State *L)
        {
            bool valid = true;
            std::vector<std::string> missingSections;
            for (const ConfigFieldReload &entry : kConfigReloadMap)
            {
                // These values are runtime values derived from the explicitly configured
                // agent.channel outbound. They are intentionally not Lua fields.
                if (entry.path == "agent.upstreamUrl" || entry.path == "agent.upstreamApiKey" ||
                    entry.path == "agent.upstreamModel" || entry.path == "agent.upstreamHttpVersion")
                {
                    continue;
                }

                const size_t dot = entry.path.find('.');
                if (dot == std::string_view::npos)
                {
                    continue;
                }
                const std::string section(entry.path.substr(0, dot));
                const std::string key(entry.path.substr(dot + 1));
                lua_getglobal(L, section.c_str());
                if (!lua_istable(L, -1))
                {
                    if (std::ranges::find(missingSections, section) == missingSections.end())
                    {
                        printError("required config section '{}' is missing", section);
                        missingSections.push_back(section);
                    }
                    valid = false;
                    lua_pop(L, 1);
                    continue;
                }
                if (!requireField(L, -1, key.c_str()))
                {
                    printError("required config field '{}.{}' is missing", section, key);
                    valid = false;
                }
                lua_pop(L, 1);
            }

            for (const char *name : {"inbounds", "outbounds"})
            {
                lua_getglobal(L, name);
                if (!lua_istable(L, -1))
                {
                    printError("required config table '{}' is missing", name);
                    valid = false;
                }
                lua_pop(L, 1);
            }
            return valid;
        }

        inline bool readStringList(lua_State *L, int tableIdx, const char *key, std::vector<std::string> &out,
                                   bool &valid)
        {
            lua_getfield(L, tableIdx, key);
            const int type = lua_type(L, -1);
            if (type == LUA_TNIL)
            {
                lua_pop(L, 1);
                return false;
            }
            if (type == LUA_TSTRING)
            {
                size_t len = 0;
                const char *str = lua_tolstring(L, -1, &len);
                if (str != nullptr)
                {
                    out.clear();
                    out.emplace_back(str, len);
                }
                lua_pop(L, 1);
                return true;
            }
            if (type != LUA_TTABLE)
            {
                printError("field '{}' expected table or string, got {}", key, lua_typename(L, type));
                valid = false;
                lua_pop(L, 1);
                return false;
            }
            const int listIdx = lua_gettop(L);
            const size_t len = tableLength(L, listIdx);
            out.clear();
            out.reserve(len);
            for (size_t i = 1; i <= len; ++i)
            {
                lua_rawgeti(L, listIdx, i);
                if (lua_type(L, -1) == LUA_TSTRING)
                {
                    size_t slen = 0;
                    const char *s = lua_tolstring(L, -1, &slen);
                    if (s != nullptr)
                    {
                        out.emplace_back(s, slen);
                    }
                }
                lua_pop(L, 1);
            }
            lua_pop(L, 1);
            return true;
        }

        inline bool loadServerSection(lua_State *L, int idx, ServerConfig &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;
            std::string text;

            if (readNumberField(L, idx, "maxConnections", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 1'000'000);
                cfg.maxConnections = static_cast<size_t>(v);
            }

            if (readStringField(L, idx, "engine", text, valid))
            {
                if (text == "reactor" || text == "proactor")
                {
                    cfg.engine = std::move(text);
                }
                else
                {
                    printError("server.engine must be 'reactor' or 'proactor'");
                    valid = false;
                }
            }

            return valid;
        }

        inline bool loadReactorSection(lua_State *L, int idx, ReactorConfig &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "maxEvents", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 16, 65536);
                cfg.maxEvents = static_cast<int>(v);
            }

            if (readNumberField(L, idx, "idleSweepIntervalMs", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 10, 60'000);
                cfg.idleSweepIntervalMs = static_cast<int>(v);
            }

            return valid;
        }

        inline bool loadProactorSection(lua_State *L, int idx, ProactorConfig &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "sqEntries", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 64, 32768);
                cfg.sqEntries = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "cqEntries", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 64, 32768);
                cfg.cqEntries = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxAcceptEvents", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 4096);
                cfg.maxAcceptEvents = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "bufEntries", num, valid) || readNumberField(L, idx, "maxBufEntrs", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 16, 65536);
                cfg.bufEntries = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "bufSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 512, 1 << 20);
                cfg.bufSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "udpBufSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 512, 1 << 20);
                cfg.udpBufSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "bufRingAlignment", num, valid))
            {
                // posix_memalign 要求对齐为 2 的幂；非法值收敛到页大小而不是让引擎启动失败。
                const lua_Integer raw = clampValue<lua_Integer>(num, 8, 1 << 20);
                if (raw != 0 && (raw & (raw - 1)) == 0)
                {
                    cfg.bufRingAlignment = static_cast<size_t>(raw);
                }
                else
                {
                    printWarning("proactor.bufRingAlignment ({}) is not a power of two; using {})", raw,
                                 cfg.bufRingAlignment);
                }
            }

            if (readNumberField(L, idx, "cqeWaitMs", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 60'000);
                cfg.cqeWaitMs = static_cast<int>(v);
            }

            // 跨字段一致性：内核在 IORING_SETUP_CQSIZE 下要求 cq_entries >= sq_entries，
            // 否则 io_uring_queue_init_params() 直接返回 -EINVAL。这类约束必须在这里
            // 收敛，否则配置合法的两个数字凑在一起会让引擎启动失败。
            if (cfg.cqEntries < cfg.sqEntries)
            {
                printWarning("proactor.cqEntries ({}) was below sqEntries ({}); raised to sqEntries "
                             "so io_uring can initialise (configuration still applied)",
                             cfg.cqEntries, cfg.sqEntries);
                cfg.cqEntries = cfg.sqEntries;
            }

            return valid;
        }

        inline bool loadConnectionSection(lua_State *L, int idx, ConnectionConfig &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "responseCapacity", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 65536);
                cfg.responseCapacity = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "readChunkSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 256, 16 << 20);
                cfg.readChunkSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxRequestBytes", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.maxRequestBytes = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "writeHighWaterMark", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.writeHighWaterMark = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "writeHardCapFactor", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 64);
                cfg.writeHardCapFactor = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "spliceChunkSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 16 << 20);
                cfg.spliceChunkSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxWriteIov", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 64);
                cfg.maxWriteIov = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "readHighWaterMark", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.readHighWaterMark = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxDrainRounds", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 1024);
                cfg.maxDrainRounds = static_cast<size_t>(v);
            }

            return valid;
        }

        inline bool loadDatagramSection(lua_State *L, int idx, DatagramConfig &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "maxDatagramBytes", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 512, 65535);
                cfg.maxDatagramBytes = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxPendingOutgoing", num, valid) ||
                readNumberField(L, idx, "maxPendingReplies", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 16, 65536);
                cfg.maxPendingOutgoing = static_cast<size_t>(v);
            }

            return valid;
        }

        inline bool loadHttp1Section(lua_State *L, int idx, Http1Config &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "maxUrlLength", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 256, 1 << 20);
                cfg.maxUrlLength = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeadersCount", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 10000);
                cfg.maxHeadersCount = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeaderFieldLength", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 64, 1 << 20);
                cfg.maxHeaderFieldLength = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeaderValueLength", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 64, 1 << 20);
                cfg.maxHeaderValueLength = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxTotalHeadersLength", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 256, 16 << 20);
                cfg.maxTotalHeadersLength = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxBodyLength", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.maxBodyLength = static_cast<size_t>(v);
            }

            return valid;
        }

        inline bool loadHttp2Section(lua_State *L, int idx, Http2Config &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "maxConcurrentStreams", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 10000);
                cfg.maxConcurrentStreams = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "initialWindowSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 2147483647);
                cfg.initialWindowSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxFrameSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 16384, 16777215);
                cfg.maxFrameSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeaderListSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 16 << 20);
                cfg.maxHeaderListSize = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "headerTableSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 0, 1 << 20);
                cfg.headerTableSize = static_cast<size_t>(v);
            }

            return valid;
        }

        inline bool loadHttp3Section(lua_State *L, int idx, Http3Config &cfg)
        {
            bool valid = true;
            lua_Integer num = 0;

            if (readNumberField(L, idx, "maxRequestBodyBytes", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.maxRequestBodyBytes = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxStreamBufferBytes", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 1024 << 20);
                cfg.maxStreamBufferBytes = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeaderBlockBytes", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 16 << 20);
                cfg.maxHeaderBlockBytes = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "maxHeaderEntries", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 10000);
                cfg.maxHeaderEntries = static_cast<size_t>(v);
            }

            if (readNumberField(L, idx, "port", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 65535);
                cfg.port = static_cast<uint16_t>(v);
            }

            return valid;
        }

        inline bool loadForwarderSection(lua_State *L, int idx, ForwarderConfig &cfg)
        {
            bool valid = true;
            bool flag = false;
            lua_Integer num = 0;

            if (readBoolField(L, idx, "enableSplice", flag, valid))
            {
                cfg.enableSplice = flag;
            }
            if (readBoolField(L, idx, "propagateClose", flag, valid))
            {
                cfg.propagateClose = flag;
            }
            if (readNumberField(L, idx, "spliceChunkSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1024, 16 << 20);
                cfg.spliceChunkSize = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "splicePipeSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 4096, 16 << 20);
                cfg.splicePipeSize = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "spliceBatchSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 4096, 64 << 20);
                cfg.spliceBatchSize = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "spliceMaxRounds", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 1024);
                cfg.spliceMaxRounds = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "pumpReadMaxRounds", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 1024);
                cfg.pumpReadMaxRounds = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "bufferChunkSize", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 512, 16 << 20);
                cfg.bufferChunkSize = static_cast<size_t>(v);
            }
            if (readNumberField(L, idx, "sessionIdleTimeoutSecs", num, valid) ||
                readNumberField(L, idx, "idleTimeoutSecs", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 0, 86400 * 7);
                cfg.sessionIdleTimeoutSecs = static_cast<int>(v);
            }
            if (readNumberField(L, idx, "udpSessionTimeoutSecs", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 0, 86400);
                cfg.udpSessionTimeoutSecs = static_cast<int>(v);
            }

            return valid;
        }

        inline bool loadDnsSection(lua_State *L, int idx, DnsConfig &cfg)
        {
            bool valid = true;
            bool flag = false;
            lua_Integer num = 0;
            std::vector<std::string> serverList;

            if (readStringList(L, idx, "servers", serverList, valid))
            {
                cfg.servers = std::move(serverList);
            }
            if (readNumberField(L, idx, "port", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 65535);
                cfg.port = static_cast<uint16_t>(v);
            }
            if (readNumberField(L, idx, "ttlSecs", num, valid) || readNumberField(L, idx, "ttl", num, valid))
            {
                const lua_Integer v = clampValue<lua_Integer>(num, 1, 86400 * 30);
                cfg.ttlSecs = static_cast<uint32_t>(v);
            }
            if (readBoolField(L, idx, "enableCache", flag, valid))
            {
                cfg.enableCache = flag;
            }

            return valid;
        }

        inline bool loadRouterSection(lua_State *L, int idx, RouterConfig &cfg)
        {
            bool valid = true;
            lua_getfield(L, idx, "rules");
            if (lua_istable(L, -1))
            {
                const int rulesIdx = lua_gettop(L);
                const size_t rulesLen = tableLength(L, rulesIdx);
                cfg.rules.clear();
                cfg.rules.reserve(rulesLen);

                for (size_t i = 1; i <= rulesLen; ++i)
                {
                    lua_rawgeti(L, rulesIdx, i);
                    if (lua_istable(L, -1))
                    {
                        const int rIdx = lua_gettop(L);
                        RouteRuleConfig rule{};
                        std::string s;
                        bool b = false;

                        if (readStringField(L, rIdx, "outbound", s, valid) || readStringField(L, rIdx, "tag", s, valid))
                        {
                            rule.outbound = std::move(s);
                        }
                        readStringList(L, rIdx, "domains", rule.domains, valid);
                        readStringList(L, rIdx, "domainSuffixes", rule.domainSuffixes, valid);
                        readStringList(L, rIdx, "domainKeywords", rule.domainKeywords, valid);
                        readStringList(L, rIdx, "ipCidrs", rule.ipCidrs, valid);
                        readStringList(L, rIdx, "portRanges", rule.portRanges, valid);
                        readStringList(L, rIdx, "protocols", rule.protocols, valid);
                        if (readStringField(L, rIdx, "network", s, valid))
                        {
                            rule.network = std::move(s);
                        }
                        readStringList(L, rIdx, "inboundTags", rule.inboundTags, valid);
                        readStringList(L, rIdx, "geoIps", rule.geoIps, valid);
                        readStringList(L, rIdx, "geoSites", rule.geoSites, valid);
                        if (readStringField(L, rIdx, "processName", s, valid) ||
                            readStringField(L, rIdx, "process", s, valid))
                        {
                            rule.processName = std::move(s);
                        }
                        if (readBoolField(L, rIdx, "invert", b, valid))
                        {
                            rule.invert = b;
                        }

                        cfg.rules.push_back(std::move(rule));
                    }
                    lua_pop(L, 1);
                }
            }
            else if (lua_type(L, -1) != LUA_TNIL)
            {
                printError("router.rules must be a table");
                valid = false;
            }
            lua_pop(L, 1);

            return valid;
        }

        inline void loadTransportSection(lua_State *L, int itemIdx, transport::TransportConfig &cfg, bool &valid)
        {
            std::string s;
            lua_Integer num = 0;
            bool flag = false;

            auto applyType = [&](std::string_view trType)
            {
                if (trType == "ws" || trType == "websocket")
                    cfg.type = transport::TransportType::WEBSOCKET;
                else if (trType == "grpc")
                    cfg.type = transport::TransportType::GRPC;
                else if (trType == "tls")
                {
                    cfg.type = transport::TransportType::TLS;
                    cfg.enableTls = true;
                }
                else if (trType == "tcp")
                    cfg.type = transport::TransportType::TCP;
            };

            lua_getfield(L, itemIdx, "transport");
            if (lua_istable(L, -1))
            {
                const int trIdx = lua_gettop(L);
                if (readStringField(L, trIdx, "type", s, valid))
                    applyType(s);
                if (readStringField(L, trIdx, "path", s, valid))
                    cfg.path = std::move(s);
                if (readStringField(L, trIdx, "host", s, valid))
                    cfg.host = std::move(s);
                if (readStringField(L, trIdx, "serviceName", s, valid))
                    cfg.serviceName = std::move(s);
                if (readNumberField(L, trIdx, "maxEarlyData", num, valid) && num >= 0)
                    cfg.maxEarlyData = static_cast<uint32_t>(num);
                if (readStringField(L, trIdx, "earlyDataHeaderName", s, valid))
                    cfg.earlyDataHeaderName = std::move(s);
                if (readBoolField(L, trIdx, "enableTls", flag, valid))
                    cfg.enableTls = flag;
                if (readStringField(L, trIdx, "sni", s, valid))
                    cfg.sni = std::move(s);
                if (readStringField(L, trIdx, "utlsFingerprint", s, valid))
                    cfg.utlsFingerprint = std::move(s);
                if (readBoolField(L, trIdx, "enableReality", flag, valid))
                    cfg.enableReality = flag;
                if (readStringField(L, trIdx, "realityPublicKey", s, valid))
                    cfg.realityPublicKey = std::move(s);
                if (readStringField(L, trIdx, "realityPrivateKey", s, valid))
                    cfg.realityPrivateKey = std::move(s);
                if (readStringField(L, trIdx, "realityShortId", s, valid))
                    cfg.realityShortId = std::move(s);
                if (readStringField(L, trIdx, "realityServerName", s, valid))
                    cfg.realityServerName = std::move(s);
                if (readBoolField(L, trIdx, "acmeEnabled", flag, valid))
                    cfg.acmeEnabled = flag;
                readStringList(L, trIdx, "acmeDomains", cfg.acmeDomains, valid);
                if (readStringField(L, trIdx, "acmeEmail", s, valid))
                    cfg.acmeEmail = std::move(s);

                lua_getfield(L, trIdx, "tls");
                if (lua_istable(L, -1))
                {
                    cfg.enableTls = true;
                    cfg.tlsConfigured = true;
                    const int tlsIdx = lua_gettop(L);
                    constexpr std::array requiredTlsFields{
                        "certFile", "keyFile", "caFile", "ciphers", "tls13CipherSuites", "alpnProtocols",
                        "minVersion", "maxVersion", "sessionTimeout", "enableSessionTickets", "numTickets",
                        "sessionIdContext"};
                    for (const char *field : requiredTlsFields)
                    {
                        if (!requireField(L, tlsIdx, field))
                        {
                            printError("transport.tls.{} must be explicitly configured", field);
                            valid = false;
                        }
                    }
                    if (readStringField(L, tlsIdx, "certFile", s, valid)) cfg.tls.certFile = std::move(s);
                    if (readStringField(L, tlsIdx, "keyFile", s, valid)) cfg.tls.keyFile = std::move(s);
                    if (readStringField(L, tlsIdx, "caFile", s, valid)) cfg.tls.caFile = std::move(s);
                    if (readStringField(L, tlsIdx, "ciphers", s, valid)) cfg.tls.ciphers = std::move(s);
                    if (readStringField(L, tlsIdx, "tls13CipherSuites", s, valid)) cfg.tls.tls13CipherSuites = std::move(s);
                    if (readStringField(L, tlsIdx, "alpnProtocols", s, valid)) cfg.tls.alpnProtocols = std::move(s);
                    if (readNumberField(L, tlsIdx, "minVersion", num, valid)) cfg.tls.minVersion = static_cast<int>(num);
                    if (readNumberField(L, tlsIdx, "maxVersion", num, valid)) cfg.tls.maxVersion = static_cast<int>(num);
                    if (readNumberField(L, tlsIdx, "sessionTimeout", num, valid)) cfg.tls.sessionTimeout = static_cast<long>(num);
                    if (readBoolField(L, tlsIdx, "enableSessionTickets", flag, valid)) cfg.tls.enableSessionTickets = flag;
                    if (readNumberField(L, tlsIdx, "numTickets", num, valid)) cfg.tls.numTickets = static_cast<size_t>(num);
                    if (readStringField(L, tlsIdx, "sessionIdContext", s, valid)) cfg.tls.sessionIdContext = std::move(s);
                }
                else if (cfg.type == transport::TransportType::TLS || cfg.enableTls)
                {
                    printError("transport.tls must be explicitly configured when TLS is enabled");
                    valid = false;
                }
                lua_pop(L, 1);
            }
            else if (lua_isstring(L, -1))
            {
                applyType(lua_tostring(L, -1));
            }
            lua_pop(L, 1);

            if (cfg.enableTls && cfg.type == transport::TransportType::TCP)
                cfg.type = transport::TransportType::TLS;
        }

        inline bool loadInboundsSection(lua_State *L, int idx, std::vector<InboundConfig> &inbounds)
        {
            bool valid = true;
            if (!lua_istable(L, idx))
            {
                printError("global 'inbounds' must be a table");
                return false;
            }

            const size_t len = tableLength(L, idx);
            inbounds.clear();
            inbounds.reserve(len);

            for (size_t i = 1; i <= len; ++i)
            {
                lua_rawgeti(L, idx, i);
                if (lua_istable(L, -1))
                {
                    const int itemIdx = lua_gettop(L);
                    InboundConfig inCfg{};
                    std::string s;
                    lua_Integer num = 0;
                    bool flag = false;

                    if (readStringField(L, itemIdx, "tag", s, valid))
                    {
                        inCfg.tag = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "protocol", s, valid) ||
                        readStringField(L, itemIdx, "type", s, valid))
                    {
                        inCfg.protocol = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "host", s, valid) ||
                        readStringField(L, itemIdx, "listen", s, valid))
                    {
                        inCfg.host = std::move(s);
                    }
                    if (readNumberField(L, itemIdx, "port", num, valid))
                    {
                        if (num < 1 || num > 65535)
                        {
                            printError("inbounds[{}].port must be in range [1, 65535]", i);
                            valid = false;
                        }
                        else
                        {
                            inCfg.port = static_cast<uint16_t>(num);
                        }
                    }
                    if (readNumberField(L, itemIdx, "backlog", num, valid))
                    {
                        inCfg.backlog = static_cast<int>(clampValue<lua_Integer>(num, 1, 65535));
                    }
                    if (readNumberField(L, itemIdx, "idleTimeoutSecs", num, valid) ||
                        readNumberField(L, itemIdx, "idleTimeout", num, valid))
                    {
                        inCfg.idleTimeoutSecs = static_cast<int>(clampValue<lua_Integer>(num, 0, 86'400));
                    }
                    if (readBoolField(L, itemIdx, "tcpNoDelay", flag, valid))
                    {
                        inCfg.tcpNoDelay = flag;
                    }
                    if (readBoolField(L, itemIdx, "tcpQuickAck", flag, valid))
                    {
                        inCfg.tcpQuickAck = flag;
                    }
                    if (readBoolField(L, itemIdx, "reuseAddr", flag, valid))
                    {
                        inCfg.reuseAddr = flag;
                    }
                    if (readBoolField(L, itemIdx, "reusePort", flag, valid))
                    {
                        inCfg.reusePort = flag;
                    }
                    if (readStringField(L, itemIdx, "username", s, valid) ||
                        readStringField(L, itemIdx, "model", s, valid))
                    {
                        inCfg.username = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "password", s, valid) ||
                        readStringField(L, itemIdx, "apiKey", s, valid) ||
                        readStringField(L, itemIdx, "api_key", s, valid))
                    {
                        inCfg.password = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "uuid", s, valid))
                    {
                        inCfg.uuid = std::move(s);
                    }
                    if (readBoolField(L, itemIdx, "enabled", flag, valid))
                     {
                         inCfg.enabled = flag;
                     }
                     if (readStringField(L, itemIdx, "ifName", s, valid))
                    {
                        inCfg.ifName = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "inetIp", s, valid))
                    {
                        inCfg.inetIp = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "inetMask", s, valid))
                    {
                        inCfg.inetMask = std::move(s);
                    }
                    if (readNumberField(L, itemIdx, "mtu", num, valid))
                    {
                        inCfg.mtu = static_cast<uint32_t>(clampValue<lua_Integer>(num, 576, 65535));
                    }
                    if (readBoolField(L, itemIdx, "sniffing", flag, valid) ||
                        readBoolField(L, itemIdx, "enableSniffing", flag, valid))
                    {
                        inCfg.enableSniffing = flag;
                    }

                    if (inCfg.protocol == "tun")
                    {
                        constexpr std::array requiredTunFields{"ifName", "inetIp", "inetMask", "mtu"};
                        for (const char *field : requiredTunFields)
                        {
                            if (!requireField(L, itemIdx, field))
                            {
                                printError("inbounds[{}].{} must be explicitly configured for tun", i, field);
                                valid = false;
                            }
                        }
                        if (inCfg.ifName.empty() || inCfg.inetIp.empty() || inCfg.inetMask.empty() || inCfg.mtu == 0)
                        {
                            printError("inbounds[{}] tun requires non-empty ifName/inetIp/inetMask and mtu", i);
                            valid = false;
                        }
                    }

                    bool httpVersionSpecified = false;
                    if (readStringField(L, itemIdx, "httpVersion", s, valid))
                    {
                        httpVersionSpecified = true;
                        if (s == "http1" || s == "http/1" || s == "http/1.1" || s == "1")
                        {
                            inCfg.httpVersion = http::HTTP_VERSION::HTTP1;
                        }
                        else if (s == "http2" || s == "http/2" || s == "h2" || s == "2")
                        {
                            inCfg.httpVersion = http::HTTP_VERSION::HTTP2;
                        }
                        else
                        {
                            printError("inbounds[{}].httpVersion expected 'http1' or 'http2', got '{}'", i, s);
                            valid = false;
                        }
                    }

                    loadTransportSection(L, itemIdx, inCfg.transport, valid);
                    if (!httpVersionSpecified && inCfg.protocol == "openai" &&
                        inCfg.transport.tls.alpnProtocols.find("h2") != std::string::npos)
                    {
                        inCfg.httpVersion = http::HTTP_VERSION::HTTP2;
                    }
                    if (readStringField(L, itemIdx, "basePath", s, valid) ||
                        readStringField(L, itemIdx, "base_path", s, valid))
                    {
                        inCfg.transport.path = std::move(s);
                    }
                    inbounds.push_back(std::move(inCfg));
                }
                lua_pop(L, 1);
            }
            return valid;
        }

        inline bool loadOutboundsSection(lua_State *L, int idx, std::vector<OutboundConfig> &outbounds)
        {
            bool valid = true;
            if (!lua_istable(L, idx))
            {
                printError("global 'outbounds' must be a table");
                return false;
            }

            const size_t len = tableLength(L, idx);
            outbounds.clear();
            outbounds.reserve(len);

            for (size_t i = 1; i <= len; ++i)
            {
                lua_rawgeti(L, idx, i);
                if (lua_istable(L, -1))
                {
                    const int itemIdx = lua_gettop(L);
                    OutboundConfig outCfg{};
                    std::string s;
                    lua_Integer num = 0;

                    if (readStringField(L, itemIdx, "tag", s, valid))
                    {
                        outCfg.tag = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "type", s, valid) ||
                        readStringField(L, itemIdx, "protocol", s, valid))
                    {
                        outCfg.type = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "host", s, valid) ||
                        readStringField(L, itemIdx, "server", s, valid))
                    {
                        outCfg.host = std::move(s);
                    }
                    if (readNumberField(L, itemIdx, "port", num, valid))
                    {
                        const lua_Integer v = clampValue<lua_Integer>(num, 0, 65535);
                        outCfg.port = static_cast<uint16_t>(v);
                    }
                    if (readStringField(L, itemIdx, "username", s, valid))
                    {
                        outCfg.username = std::move(s);
                    }
                    readStringField(L, itemIdx, "model", outCfg.defaultModel, valid);
                    lua_Integer contextTokens = 0;
                    if (readNumberField(L, itemIdx, "maxContextTokens", contextTokens, valid))
                    {
                        outCfg.maxContextTokens =
                            static_cast<size_t>(clampValue<lua_Integer>(contextTokens, 0, 2000000));
                    }
                    if (readStringField(L, itemIdx, "password", s, valid) ||
                        readStringField(L, itemIdx, "apiKey", s, valid) ||
                        readStringField(L, itemIdx, "api_key", s, valid))
                    {
                        outCfg.password = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "method", s, valid) ||
                        readStringField(L, itemIdx, "cipher", s, valid))
                    {
                        outCfg.method = std::move(s);
                    }
                    readStringList(L, itemIdx, "outbounds", outCfg.outbounds, valid);
                    if (readStringField(L, itemIdx, "defaultTag", s, valid) ||
                        readStringField(L, itemIdx, "default", s, valid))
                    {
                        outCfg.defaultTag = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "uuid", s, valid))
                    {
                        outCfg.uuid = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "flow", s, valid))
                    {
                        outCfg.flow = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "security", s, valid))
                    {
                        outCfg.security = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "privateKey", s, valid) ||
                        readStringField(L, itemIdx, "private_key", s, valid))
                    {
                        outCfg.privateKey = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "peerPublicKey", s, valid) ||
                        readStringField(L, itemIdx, "peer_public_key", s, valid))
                    {
                        outCfg.peerPublicKey = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "preSharedKey", s, valid) ||
                        readStringField(L, itemIdx, "pre_shared_key", s, valid))
                    {
                        outCfg.preSharedKey = std::move(s);
                    }
                    if (readStringField(L, itemIdx, "serverName", s, valid) ||
                        readStringField(L, itemIdx, "server_name", s, valid))
                    {
                        outCfg.serverName = std::move(s);
                    }
                    if (readBoolField(L, itemIdx, "multiplexEnabled", outCfg.multiplexEnabled, valid))
                    {
                    }
                    readStringField(L, itemIdx, "multiplexProtocol", outCfg.multiplexProtocol, valid);
                    readBoolField(L, itemIdx, "multiplexPadding", outCfg.multiplexPadding, valid);
                    readStringList(L, itemIdx, "localAddresses", outCfg.localAddresses, valid);
                    if (readStringField(L, itemIdx, "tcpPrefix", s, valid))
                    {
                        outCfg.dialer.tcpPrefix.clear();
                        std::string_view hex = s;
                        if (hex.size() % 2 != 0)
                        {
                            printError("outbounds[{}].tcpPrefix must contain an even number of hexadecimal digits", i);
                            valid = false;
                        }
                        else
                        {
                            for (size_t p = 0; p < hex.size(); p += 2)
                            {
                                unsigned value = 0;
                                if (std::sscanf(std::string(hex.substr(p, 2)).c_str(), "%02x", &value) != 1)
                                {
                                    printError("outbounds[{}].tcpPrefix must be hexadecimal", i);
                                    valid = false;
                                    break;
                                }
                                outCfg.dialer.tcpPrefix.push_back(static_cast<uint8_t>(value));
                            }
                        }
                    }
                    if (readStringField(L, itemIdx, "url", s, valid))
                    {
                        outCfg.url = std::move(s);
                    }
                    readStringField(L, itemIdx, "defaultModel", outCfg.defaultModel, valid);
                    lua_getfield(L, itemIdx, "httpVersion");
                    if (lua_isstring(L, -1))
                    {
                        const std::string_view v = lua_tostring(L, -1);
                        if (v == "http1" || v == "http/1" || v == "http/1.1" || v == "1")
                            outCfg.httpVersion = http::HTTP_VERSION::HTTP1;
                        else if (v == "http2" || v == "http/2" || v == "h2" || v == "2")
                            outCfg.httpVersion = http::HTTP_VERSION::HTTP2;
                        else if (v == "http3" || v == "http/3" || v == "h3" || v == "3")
                            outCfg.httpVersion = http::HTTP_VERSION::HTTP3;
                        else
                        {
                            printError("outbounds[{}].httpVersion expected 'http1', 'http2', or 'http3'", i);
                            valid = false;
                        }
                    }
                    lua_pop(L, 1);
                    if (readNumberField(L, itemIdx, "interval", num, valid) ||
                        readNumberField(L, itemIdx, "intervalSecs", num, valid))
                    {
                        outCfg.intervalSecs = static_cast<uint32_t>(clampValue<lua_Integer>(num, 1, 86400));
                    }
                    if (readNumberField(L, itemIdx, "tolerance", num, valid) ||
                        readNumberField(L, itemIdx, "toleranceMs", num, valid))
                    {
                        outCfg.toleranceMs = static_cast<uint32_t>(clampValue<lua_Integer>(num, 0, 10000));
                    }

                    loadTransportSection(L, itemIdx, outCfg.transport, valid);
                    if (outCfg.url.starts_with("https://") && !outCfg.transport.tlsConfigured)
                    {
                        printError("outbounds[{}].url uses HTTPS but transport.tls is not explicitly configured", i);
                        valid = false;
                    }

                    auto readDialerFields = [&](int tblIdx)
                    {
                        lua_Integer dNum = 0;
                        if (readNumberField(L, tblIdx, "fwmark", dNum, valid) ||
                            readNumberField(L, tblIdx, "routing_mark", dNum, valid))
                        {
                            outCfg.dialer.fwmark = static_cast<uint32_t>(dNum);
                        }
                        if (!readStringField(L, tblIdx, "bindInterface", outCfg.dialer.bindInterface, valid))
                        {
                            readStringField(L, tblIdx, "bind_interface", outCfg.dialer.bindInterface, valid);
                        }
                        if (!readStringField(L, tblIdx, "bindAddress", outCfg.dialer.bindAddress, valid))
                        {
                            readStringField(L, tblIdx, "bind_address", outCfg.dialer.bindAddress, valid);
                        }
                        if (!readBoolField(L, tblIdx, "tcpFastOpen", outCfg.dialer.tcpFastOpen, valid))
                        {
                            readBoolField(L, tblIdx, "tcp_fast_open", outCfg.dialer.tcpFastOpen, valid);
                        }
                        readBoolField(L, tblIdx, "transparent", outCfg.dialer.transparent, valid);
                        if (readNumberField(L, tblIdx, "dscp", dNum, valid))
                        {
                            outCfg.dialer.dscp = static_cast<uint8_t>(clampValue<lua_Integer>(dNum, 0, 63));
                        }
                        if (!readBoolField(L, tblIdx, "enableMptcp", outCfg.dialer.enableMptcp, valid))
                        {
                            readBoolField(L, tblIdx, "mptcp", outCfg.dialer.enableMptcp, valid);
                        }
                        if (readNumberField(L, tblIdx, "timeoutMs", dNum, valid) ||
                            readNumberField(L, tblIdx, "timeout_ms", dNum, valid))
                        {
                            outCfg.dialer.timeout =
                                std::chrono::milliseconds(clampValue<lua_Integer>(dNum, 100, 60000));
                        }
                    };
                    readDialerFields(itemIdx);
                    lua_getfield(L, itemIdx, "dialer");
                    if (lua_istable(L, -1))
                    {
                        readDialerFields(lua_gettop(L));
                    }
                    lua_pop(L, 1);

                    if (readStringField(L, itemIdx, "basePath", s, valid) ||
                        readStringField(L, itemIdx, "base_path", s, valid))
                    {
                        outCfg.transport.path = std::move(s);
                    }
                    outbounds.push_back(std::move(outCfg));
                }
                lua_pop(L, 1);
            }
            return valid;
        }

        inline bool loadEbpfSection(lua_State *L, int idx, EbpfConfig &cfg)
        {
            bool valid = true;
            readBoolField(L, idx, "enabled", cfg.enabled, valid);
            readStringField(L, idx, "wanInterface", cfg.wanInterface, valid);
            readStringField(L, idx, "lanInterface", cfg.lanInterface, valid);
            lua_Integer tproxyPort = 0;
            if (readNumberField(L, idx, "tproxyPort", tproxyPort, valid))
            {
                cfg.tproxyPort = static_cast<uint16_t>(clampValue<lua_Integer>(tproxyPort, 1, 65535));
            }
            lua_Integer fwmark = 0;
            if (readNumberField(L, idx, "fwmark", fwmark, valid))
            {
                cfg.fwmark = static_cast<uint32_t>(fwmark);
            }
            readBoolField(L, idx, "enableDirectBypass", cfg.enableDirectBypass, valid);
            readBoolField(L, idx, "enableLpmGeoIp", cfg.enableLpmGeoIp, valid);
            readBoolField(L, idx, "dropQuic", cfg.dropQuic, valid);
            readStringField(L, idx, "bpfObjectPath", cfg.bpfObjectPath, valid);
            readStringField(L, idx, "cgroupPath", cfg.cgroupPath, valid);
            readBoolField(L, idx, "enableDoubleEpoch", cfg.enableDoubleEpoch, valid);
            readBoolField(L, idx, "enableMapPinning", cfg.enableMapPinning, valid);
            readStringField(L, idx, "bpffsDir", cfg.bpffsDir, valid);
            readBoolField(L, idx, "asymmetricGateway", cfg.asymmetricGateway, valid);
            readStringField(L, idx, "gatewayMac", cfg.gatewayMac, valid);
            readStringField(L, idx, "wanMac", cfg.wanMac, valid);
            readBoolField(L, idx, "enableConnStateJanitor", cfg.enableConnStateJanitor, valid);
            readBoolField(L, idx, "enableSkAssign", cfg.enableSkAssign, valid);
            readBoolField(L, idx, "enableUnconnectedUdpAttribution", cfg.enableUnconnectedUdpAttribution, valid);
            readStringField(L, idx, "virtualInterface", cfg.virtualInterface, valid);
            lua_Integer rateLimitMs = 0;
            if (readNumberField(L, idx, "rateLimitWindowMs", rateLimitMs, valid))
            {
                cfg.rateLimitWindowMs = static_cast<uint16_t>(clampValue<lua_Integer>(rateLimitMs, 10, 60000));
            }
            return valid;
        }

        inline bool loadFakeIPSection(lua_State *L, int idx, FakeIPConfig &cfg)
        {
            bool valid = true;
            readBoolField(L, idx, "enabled", cfg.enabled, valid);
            readStringField(L, idx, "inetRange", cfg.inetRange, valid);
            lua_Integer maxCap = 0;
            if (readNumberField(L, idx, "maxCapacity", maxCap, valid))
            {
                cfg.maxCapacity = static_cast<size_t>(clampValue<lua_Integer>(maxCap, 1, 1000000));
            }
            return valid;
        }

        inline bool loadGeoSection(lua_State *L, int idx, GeoConfig &cfg)
        {
            bool valid = true;
            readStringField(L, idx, "geoIpPath", cfg.geoIpPath, valid);
            readStringField(L, idx, "geoSitePath", cfg.geoSitePath, valid);
            readBoolField(L, idx, "autoReload", cfg.autoReload, valid);
            return valid;
        }

        inline bool loadAgentSection(lua_State *L, int idx, AgentConfig &cfg)
        {
            bool valid = true;
            readStringField(L, idx, "workspace", cfg.workspace, valid);
            readStringField(L, idx, "inbound", cfg.inbound, valid);
            readStringField(L, idx, "channel", cfg.channel, valid);
            readStringField(L, idx, "upstreamUrl", cfg.upstreamUrl, valid);
            readStringField(L, idx, "upstreamApiKey", cfg.upstreamApiKey, valid);
            readStringField(L, idx, "upstreamModel", cfg.upstreamModel, valid);
            {
                lua_getfield(L, idx, "upstreamHttpVersion");
                if (lua_isstring(L, -1))
                {
                    const std::string_view v = lua_tostring(L, -1);
                    if (v == "http1" || v == "http/1" || v == "http/1.1" || v == "1")
                        cfg.upstreamHttpVersion = http::HTTP_VERSION::HTTP1;
                    else if (v == "http2" || v == "http/2" || v == "h2" || v == "2")
                        cfg.upstreamHttpVersion = http::HTTP_VERSION::HTTP2;
                    else if (v == "http3" || v == "http/3" || v == "h3" || v == "3")
                        cfg.upstreamHttpVersion = http::HTTP_VERSION::HTTP3;
                    else
                    {
                        printError("field 'upstreamHttpVersion' expected 'http1', 'http2', or 'http3', got '{}'", v);
                        valid = false;
                    }
                }
                else if (!lua_isnil(L, -1))
                {
                    printError("field 'upstreamHttpVersion' expected string ('http1'|'http2'|'http3'), got {}",
                               lua_typename(L, lua_type(L, -1)));
                    valid = false;
                }
                lua_pop(L, 1);
            }
            readStringField(L, idx, "outbound", cfg.outbound, valid);
            readStringField(L, idx, "toolOutbound", cfg.toolOutbound, valid);
            readStringField(L, idx, "systemPrompt", cfg.systemPrompt, valid);

            lua_Integer v = 0;
            if (readNumberField(L, idx, "maxParallelToolCalls", v, valid))
                cfg.maxParallelToolCalls = static_cast<size_t>(clampValue<lua_Integer>(v, 1, 64));
            double d = 0.0;
            if (readDoubleField(L, idx, "compactThresholdRatio", d, valid))
                cfg.compactThresholdRatio = std::clamp(d, 0.1, 0.99);
            if (readNumberField(L, idx, "keepRecentMessages", v, valid))
                cfg.keepRecentMessages = static_cast<size_t>(clampValue<lua_Integer>(v, 1, 128));
            if (readNumberField(L, idx, "toolSpilloverLimit", v, valid))
                cfg.toolSpilloverLimit = static_cast<size_t>(clampValue<lua_Integer>(v, 1024, 1048576));

            readStringField(L, idx, "effort", cfg.effort, valid);
            readBoolField(L, idx, "autoApprove", cfg.autoApprove, valid);
            readBoolField(L, idx, "enableStreaming", cfg.enableStreaming, valid);
            readBoolField(L, idx, "enableCompaction", cfg.enableCompaction, valid);
            readBoolField(L, idx, "enableRepeatGuard", cfg.enableRepeatGuard, valid);
            readBoolField(L, idx, "enablePrefixStability", cfg.enablePrefixStability, valid);
            if (readNumberField(L, idx, "maxContinuations", v, valid))
                cfg.maxContinuations = static_cast<size_t>(clampValue<lua_Integer>(v, 0, 32));
            if (readNumberField(L, idx, "maxEmptyRetries", v, valid))
                cfg.maxEmptyRetries = static_cast<size_t>(clampValue<lua_Integer>(v, 0, 16));

            lua_getfield(L, idx, "members");
            if (lua_istable(L, -1))
            {
                cfg.members.clear();
                const int arrIdx = lua_gettop(L);
                const size_t n = tableLength(L, arrIdx);
                for (size_t i = 1; i <= n; ++i)
                {
                    lua_rawgeti(L, arrIdx, static_cast<int>(i));
                    if (lua_istable(L, -1))
                    {
                        const int mIdx = lua_gettop(L);
                        AgentMemberConfig m{};
                        readStringField(L, mIdx, "id", m.id, valid);
                        readStringField(L, mIdx, "role", m.role, valid);
                        readBoolField(L, mIdx, "enabled", m.enabled, valid);
                        readStringField(L, mIdx, "workspace", m.workspace, valid);
                        readStringField(L, mIdx, "upstreamUrl", m.upstreamUrl, valid);
                        readStringField(L, mIdx, "upstreamApiKey", m.upstreamApiKey, valid);
                        readStringField(L, mIdx, "upstreamModel", m.upstreamModel, valid);
                        lua_getfield(L, mIdx, "upstreamHttpVersion");
                        if (lua_isstring(L, -1))
                        {
                            const std::string_view v = lua_tostring(L, -1);
                            if (v == "http1" || v == "http/1" || v == "http/1.1" || v == "1")
                                m.upstreamHttpVersion = http::HTTP_VERSION::HTTP1;
                            else if (v == "http2" || v == "http/2" || v == "h2" || v == "2")
                                m.upstreamHttpVersion = http::HTTP_VERSION::HTTP2;
                            else if (v == "http3" || v == "http/3" || v == "h3" || v == "3")
                                m.upstreamHttpVersion = http::HTTP_VERSION::HTTP3;
                            else
                            {
                                printError(
                                    "field 'upstreamHttpVersion' expected 'http1', 'http2', or 'http3', got '{}'", v);
                                valid = false;
                            }
                        }
                        else if (!lua_isnil(L, -1))
                        {
                            printError("field 'upstreamHttpVersion' expected string ('http1'|'http2'|'http3'), got {}",
                                       lua_typename(L, lua_type(L, -1)));
                            valid = false;
                        }
                        lua_pop(L, 1);
                        readStringField(L, mIdx, "outbound", m.outbound, valid);
                        readStringField(L, mIdx, "toolOutbound", m.toolOutbound, valid);
                        readStringField(L, mIdx, "systemPrompt", m.systemPrompt, valid);
                        readStringField(L, mIdx, "effort", m.effort, valid);
                        readStringList(L, mIdx, "inboundTags", m.inboundTags, valid);
                        readStringList(L, mIdx, "modelAliases", m.modelAliases, valid);
                        if (!m.id.empty())
                        {
                            cfg.members.push_back(std::move(m));
                        }
                    }
                    else
                    {
                        printError("agent.members[{}] must be a table", i);
                        valid = false;
                    }
                    lua_pop(L, 1);
                }
            }
            else if (!lua_isnil(L, -1))
            {
                printError("field 'members' expected table, got {}", lua_typename(L, lua_type(L, -1)));
                valid = false;
            }
            lua_pop(L, 1);
            return valid;
        }

    } // namespace detail

    /**
     * @brief 从 Lua 脚本文件重新加载网络库配置与日志子系统配置
     *
     * 执行全量沙箱化原子配置加载：
     * 1. 创建沙箱化隔离 Lua 虚拟机（luaL_newstate() 零加载标准库，杜绝 os、io、package 等任何系统级库与任意代码执行）；
     * 2. 设置单次执行指令配额（50,000,000 条指令）以防死循环拒绝服务；
     * 3. 强制使用 "t" 模式加载文本脚本，杜绝恶意二进制字节码；
     * 4. 解析校验 server、reactor、connection、datagram、proactor、http2、security 等各配置节；
     * 5. 若配置脚本包含 logger 或 fileManager 配置节，自动联合重新加载 mylog 日志配置；
     * 6. 校验全部通过后，原子发布到 MynetConfigHolder；若失败则保持运行中配置不发生任何部分修改（All-or-Nothing）。
     *
     * @param config Lua 配置文件所在路径
     * @param syncMylog 是否同步重新加载同文件中的 mylog 日志配置（默认 true）
     * @return true 配置文件加载且校验成功，新配置已原子生效
     * @return false 配置文件不存在、语法错误或包含无法解析的非法项，已沿用原配置
     */
    inline bool reloadConfig(const std::filesystem::path &config, bool syncMylog = true)
    {
        lua_State *L = luaL_newstate();
        if (L == nullptr)
        {
            detail::printError("cannot create lua state");
            return false;
        }

        // 5000 万指令预算上限，防范恶意或误写的死循环脚本
        lua_sethook(
            L, [](lua_State *LS, lua_Debug * /*ar*/)
            { luaL_error(LS, "config script aborted: instruction budget exceeded"); }, LUA_MASKCOUNT, 50'000'000);

        // 仅允许加载文本脚本（"t" 模式），拒绝预编译字节码以规避潜在字节码逃逸漏洞
        if (luaL_loadfilex(L, config.c_str(), "t") != LUA_OK || lua_pcall(L, 0, 0, 0) != LUA_OK)
        {
            const char *err = lua_tostring(L, -1);
            detail::printError("{}", err != nullptr ? err : "lua load failed");
            lua_close(L);
            return false;
        }

        // Every reload is a complete configuration transaction. Start from an empty
        // value so an omitted field can never inherit a previous generation.
        MynetConfig newCfg{};
        newCfg.agent.maxContextTokens = 0;
        newCfg.agent.maxTokens = 0;
        bool valid = true;
        bool hasMylogSection = false;

        lua_getglobal(L, "server");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadServerSection(L, idx, newCfg.server))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'server' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "reactor");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadReactorSection(L, idx, newCfg.reactor))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'reactor' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "proactor");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadProactorSection(L, idx, newCfg.proactor))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'proactor' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "connection");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadConnectionSection(L, idx, newCfg.connection))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'connection' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "datagram");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadDatagramSection(L, idx, newCfg.datagram))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'datagram' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "http1");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadHttp1Section(L, idx, newCfg.http1))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'http1' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "http2");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadHttp2Section(L, idx, newCfg.http2))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'http2' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "http3");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadHttp3Section(L, idx, newCfg.http3))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'http3' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "forwarder");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadForwarderSection(L, idx, newCfg.forwarder))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'forwarder' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "dns");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadDnsSection(L, idx, newCfg.dns))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'dns' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "router");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadRouterSection(L, idx, newCfg.router))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'router' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "inbounds");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadInboundsSection(L, idx, newCfg.inbounds))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'inbounds' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "outbounds");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadOutboundsSection(L, idx, newCfg.outbounds))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'outbounds' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "ebpf");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadEbpfSection(L, idx, newCfg.ebpf))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'ebpf' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "fakeip");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadFakeIPSection(L, idx, newCfg.fakeip))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'fakeip' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "geo");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadGeoSection(L, idx, newCfg.geo))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'geo' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "agent");
        if (lua_istable(L, -1))
        {
            const int idx = lua_gettop(L);
            if (!detail::loadAgentSection(L, idx, newCfg.agent))
            {
                valid = false;
            }
        }
        else if (lua_type(L, -1) != LUA_TNIL)
        {
            detail::printError("global 'agent' must be a table");
            valid = false;
        }
        lua_pop(L, 1);

        // agent.inbound 只有显式指定时才绑定对外 OpenAI API；空值表示不提供 Agent API。
        if (!newCfg.agent.inbound.empty())
        {
            const auto it = std::ranges::find_if(
                newCfg.inbounds,
                [&newCfg](const InboundConfig &inbound)
                {
                    return inbound.tag == newCfg.agent.inbound;
                });
            if (it == newCfg.inbounds.end())
            {
                detail::printError("agent.inbound '{}' must name an existing inbound",
                                   newCfg.agent.inbound);
                valid = false;
            }
            else if (it->protocol != "openai")
            {
                detail::printError("agent.inbound '{}' must reference an openai inbound",
                                   newCfg.agent.inbound);
                valid = false;
            }
        }

        // 显式指定 agent.channel 时使用指定的 OpenAI outbound；未指定时才按配置顺序选择第一个。
        const std::string requestedChannel = newCfg.agent.channel;
        newCfg.agent.upstreamUrl.clear();
        newCfg.agent.upstreamApiKey.clear();
        newCfg.agent.upstreamModel.clear();
        newCfg.agent.maxContextTokens = 0;
        newCfg.agent.maxTokens = 0;
        const OutboundConfig *activeOpenAi = nullptr;
        for (const OutboundConfig &outbound : newCfg.outbounds)
        {
            if (outbound.type != "openai" || outbound.defaultModel.empty())
            {
                continue;
            }
            if (requestedChannel.empty() || outbound.tag == requestedChannel)
            {
                activeOpenAi = &outbound;
                break;
            }
        }
        if (!requestedChannel.empty() && activeOpenAi == nullptr)
        {
            detail::printError("agent.channel '{}' must name an OpenAI outbound with a model",
                               requestedChannel);
            valid = false;
        }
        if (activeOpenAi != nullptr)
        {
            newCfg.agent.channel = activeOpenAi->tag;
            newCfg.agent.upstreamUrl = activeOpenAi->url;
            newCfg.agent.upstreamApiKey = activeOpenAi->password;
            newCfg.agent.upstreamModel = activeOpenAi->defaultModel;
            newCfg.agent.maxContextTokens = activeOpenAi->maxContextTokens;
            newCfg.agent.maxTokens = static_cast<uint32_t>(activeOpenAi->maxContextTokens);
            newCfg.agent.upstreamHttpVersion = activeOpenAi->httpVersion;
        }

        // 探测是否包含 mylog 日志配置节
        lua_getglobal(L, "logger");
        if (lua_istable(L, -1))
        {
            hasMylogSection = true;
        }
        lua_pop(L, 1);

        lua_getglobal(L, "fileManager");
        if (lua_istable(L, -1))
        {
            hasMylogSection = true;
        }
        lua_pop(L, 1);

        if (!detail::validateRequiredConfigFields(L))
        {
            valid = false;
        }

        lua_close(L);

        if (!valid)
        {
            return false;
        }

#if MYNET_HAS_MYLOG_LUA
        if (syncMylog && hasMylogSection)
        {
            if (!mylog::reloadConfig(config))
            {
                detail::printError("failed to reload integrated mylog section");
                return false;
            }
        }
#else
        (void)hasMylogSection;
        (void)syncMylog;
#endif

        // 全量校验通过，原子发布生效
        publishMynetConfig(std::move(newCfg));
        return true;
    }

} // namespace mynet
