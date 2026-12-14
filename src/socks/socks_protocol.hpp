#pragma once

/**
 * @file handler/socks/socks.hpp
 * @brief 统一 SOCKS 代理协议入站状态机处理器 (HandlerInboundSocks)（同时支持 SOCKS4/SOCKS4a 与 SOCKS5 自适应嗅探）。
 */


namespace mynet::handler
{

    enum class SocksProtocolVersion : uint8_t
    {
        UNKNOWN,
        SOCKS4,
        SOCKS5
    };



} // namespace mynet::handler
