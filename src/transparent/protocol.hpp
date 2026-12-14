#pragma once

/**
 * @file transparent.hpp
 * @brief Linux Netfilter 透明代理入站状态机处理器、UDP TProxy 报文流水线与 TProxy 接收器 (AcceptorTransparent)
 *
 * 借鉴 dae 与 sing-box 设计：
 * 1. HandlerInboundRedirect: iptables -j REDIRECT (SO_ORIGINAL_DST 提取 + L7 零拷贝域名嗅探 + DNS 反向还原)
 * 2. HandlerInboundTProxy: iptables -j TPROXY (getsockname 原始目的提取 + 域名嗅探)
 * 3. HandlerInboundDatagramTProxy: UDP TProxy 数据报透明代理 (IP_RECVORIGDSTADDR + QUIC/DNS 嗅探)
 * 4. AcceptorTransparent: Linux TProxy 透明代理入站端点 (setsockopt IP_TRANSPARENT)
 */

#include "../acceptor.hpp"
#include "../address.hpp"
#include "../connection.hpp"
#include "../dns/cache.hpp"
#include "../sniffer.hpp"
#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <linux/netfilter_ipv4.h>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef IP6T_SO_ORIGINAL_DST
#define IP6T_SO_ORIGINAL_DST 80
#endif
#include <sys/socket.h>
#include <utility>

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef IP6T_SO_ORIGINAL_DST
#define IP6T_SO_ORIGINAL_DST 80
#endif
#ifndef IP_ORIGDSTADDR
#define IP_ORIGDSTADDR 20
#endif
#ifndef IP_RECVORIGDSTADDR
#define IP_RECVORIGDSTADDR 20
#endif

namespace mynet::handler
{

    /**
     * @brief 从已连接套接字提取透明代理原始目的地址 (Linux Netfilter SO_ORIGINAL_DST)
     */
    [[nodiscard]] inline std::optional<Address> extractOriginalDst(int fd) noexcept
    {
        if (fd < 0)
        {
            return std::nullopt;
        }

        sockaddr_in sin{};
        socklen_t slen = sizeof(sin);
        if (::getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &sin, &slen) == 0 && sin.sin_family == AF_INET)
        {
            return Address::fromIPv4(sin.sin_addr.s_addr, ntohs(sin.sin_port));
        }

        sockaddr_in6 sin6{};
        socklen_t slen6 = sizeof(sin6);
        if (::getsockopt(fd, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &sin6, &slen6) == 0 && sin6.sin6_family == AF_INET6)
        {
            return Address::fromIPv6(reinterpret_cast<const uint8_t *>(&sin6.sin6_addr), ntohs(sin6.sin6_port));
        }

        return std::nullopt;
    }

    /**
     * @brief 从已连接套接字提取 Linux TProxy 原始目的地址 (getsockname 或 SO_ORIGINAL_DST 回落)
     */
    [[nodiscard]] inline std::optional<Address> extractTProxyDst(int fd) noexcept
    {
        if (fd < 0)
        {
            return std::nullopt;
        }

        sockaddr_storage ss{};
        socklen_t slen = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr *>(&ss), &slen) == 0)
        {
            if (ss.ss_family == AF_INET)
            {
                const auto *sin = reinterpret_cast<const sockaddr_in *>(&ss);
                if (sin->sin_addr.s_addr != INADDR_ANY)
                {
                    return Address::fromIPv4(sin->sin_addr.s_addr, ntohs(sin->sin_port));
                }
            }
            else if (ss.ss_family == AF_INET6)
            {
                const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(&ss);
                if (!IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr))
                {
                    return Address::fromIPv6(reinterpret_cast<const uint8_t *>(&sin6->sin6_addr), ntohs(sin6->sin6_port));
                }
            }
        }

        return extractOriginalDst(fd);
    }

    enum class TransparentStage : uint8_t
    {
        RESOLVING, ///< 正在从套接字提取原始目的地址
        SNIFFING,  ///< 正在零拷贝嗅探首包应用层域名 (TLS SNI / HTTP Host)
        STREAMING, ///< 目标已确定，处于直接透明转发中
        ERROR      ///< 无法提取原始目的地址或严重协议错误
    };







} // namespace mynet::handler

namespace mynet
{



} // namespace mynet
