#pragma once

/**
 * @file handler/proxy/direct.hpp
 * @brief 广义代理协议：直连直通代理协议 (Direct Pass-through Proxy Protocol)。
 *
 * 在广义代理协议体系中，direct 是一种透明穿透型协议：
 * 无需任何封装包装，直接与目标服务器建立原始 TCP/UDP 会话，并通过 Linux splice 零拷贝高速桥接。
 */

#include "../connection.hpp"
#include <functional>
#include <utility>

namespace mynet::handler
{





} // namespace mynet::handler
