#pragma once

/**
 * @file tor/tor.hpp
 * @brief Tor 出站/入站适配器 (复用 SOCKS5 隔离凭据通道)
 */

#include "../socks/socks5.hpp"
#include <string>

namespace mynet::handler
{
    using HandlerInboundTor = HandlerInboundSocks5;
    using HandlerOutboundTor = HandlerOutboundSocks5;
} // namespace mynet::handler
