#pragma once

/**
 * @file handler/dns/handler.hpp
 * @brief DNS 协议处理器（TCP 流式 HandlerConnection 与 UDP 数据报 HandlerDatagram）
 *
 * 满足零异常 (-fno-exceptions)、HandlerConstraint 与 DatagramConstraint 静态约束。
 * 支持自建高性能 DNS 服务器、DNS 转发代理及客户端异步解析驱动。
 */

#include "../connection.hpp"
#include "cache.hpp"
#include "dns.hpp"
#include <functional>
#include <optional>
#include <span>

namespace mynet::handler
{








} // namespace mynet::handler
