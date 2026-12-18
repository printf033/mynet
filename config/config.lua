-- mynet 网络与日志统一配置文件（由 mynet::reloadConfig("config.lua") 动态热加载）
--
-- 安全机制说明：
-- 1. 脚本在严格沙箱化的裸 lua_State 中执行，io / os / package / debug 等标准库完全被禁用，
--    杜绝恶意脚本调用外部命令或进行未授权文件系统篡改；
-- 2. 设置单次执行最多 50,000,000 条指令配额，阻断由于死循环带来的拒绝服务 (DoS) 风险；
-- 3. 事务性全量校验 (All-or-Nothing)：仅当所有配置项与字段语法完全合法时才原子发布更新，
--    解析中途发生任何错误将自动回滚，保留当前在线运行参数不变；
-- 4. 字段值超出安全运行边界时会自动进行边界安全钳位 (Clamping)。

-- -----------------------------------------------------------------------------
-- 生效时机说明（与 src/configHolder.hpp 的 kConfigReloadMap 一一对应）
--
--   [热]   运行中 reloadConfig() 后立即生效：每个新连接或每次 I/O 都会重新读取。
--   [启动] 引擎/监听器启动时读取一次；reload 后必须重启该服务才生效。
--
-- 判断标准是"读它的代码在哪"：被 Connection/Datagram/Handler 在每连接路径上读的
-- 就是 [热]；只在 listen()/serve()/runSsl() 里读一次的就是 [启动]。
-- 没有任何字段是"配了但不读"的——tests/test_config_lua.cpp 会核对这一点。
-- -----------------------------------------------------------------------------

-- -----------------------------------------------------------------------------
-- 1. 服务端传输与连接层配置
-- -----------------------------------------------------------------------------
server = {
    -- 监听绑定的 IP 地址 [启动]
    host = "0.0.0.0",

    -- 监听端口号（合法区间 [1, 65535]）[启动]
    port = 4221,

    -- TCP 监听队列最大等待握手连接数（合法区间 [1, 65535]）[启动]
    backlog = 128,

    -- 连接上限，同时也是引擎的池容量（合法区间 [1, 1000000]）[启动]
    -- Reactor 用它做连接池槽位数，Proactor 用它做会话池槽位数——唯一真源。
    --
    -- 这是启动时**预分配**的槽位数量，不是按需增长的上限。每个槽位连同其请求/
    -- 响应缓冲区实测约 3 KiB，因此：8192 ≈ 24 MiB，65536 ≈ 190 MiB。
    -- 按实际并发量设置，而不是照抄一个"看起来很大"的数字。
    maxConnections = 8192,

    -- 引擎侧空闲连接回收超时（秒，合法区间 [0, 86400]，0 表示禁用）[启动]
    idleTimeoutSecs = 0,

    -- 扫描节拍见 reactor.idleSweepIntervalMs / proactor.cqeWaitMs。

    -- 是否开启 TCP_NODELAY 禁用 Nagle 算法（减少小包延迟）[热]
    tcpNoDelay = true,

    -- 是否开启 TCP_QUICKACK 快速确认 [热]
    tcpQuickAck = false,

    -- 是否启用 Linux splice 内核零拷贝通道（明文 TCP Echo 自动环回）[热]
    enableSplice = true,

    -- 是否开启 SO_REUSEADDR 允许快速复用处于 TIME_WAIT 状态的端口 [启动]
    reuseAddr = true,

    -- 是否开启 SO_REUSEPORT 允许多线程/多进程监听同一端口负载均衡 [启动]
    reusePort = true,

    -- 运行引擎底层实现选择（"reactor" 基于 epoll，"proactor" 基于 Linux io_uring）[启动]
    engine = "reactor",
}

-- -----------------------------------------------------------------------------
-- 2. epoll Reactor 引擎运行参数
-- -----------------------------------------------------------------------------
reactor = {
    -- 单次 epoll_wait 最大返回事件数（个，合法区间 [16, 65536]）[启动]
    maxEvents = 1024,

    -- 空闲连接扫描节拍（毫秒，合法区间 [10, 60000]）[启动]
    -- 只影响"多久检查一次谁超时"，超时本身是 server.idleTimeoutSecs。
    -- 越小越精确、开销越大；设为超时值的 1/10 左右是常见选择。
    idleSweepIntervalMs = 1000,
}

-- -----------------------------------------------------------------------------
-- 3. io_uring Proactor 异步完成态引擎配置（全部 [启动]）
-- -----------------------------------------------------------------------------
proactor = {
    -- io_uring 提交队列深度 (Submission Queue Entries，合法区间 [64, 32768])
    sqEntries = 2048,

    -- io_uring 完成队列深度 (Completion Queue Entries，合法区间 [64, 32768])
    -- 硬性约束：cqEntries 必须 >= sqEntries（内核对 IORING_SETUP_CQSIZE 的要求，
    -- 违反会让 io_uring_queue_init_params() 返回 EINVAL）；小于时自动抬升到 sqEntries。
    cqEntries = 2048,

    -- 在途 multishot accept 并发上限（个，合法区间 [1, 4096]）
    maxAcceptEvents = 256,

    -- 内核缓冲环槽位数量 (Buffer Ring Entries，合法区间 [16, 65536])
    bufEntries = 1024,

    -- 内核缓冲环每个槽位内存大小（字节，推荐 4096 契合页面大小，合法区间 [512, 1048576]）
    bufSize = 4096,

    -- UDP 接收窗口下限（字节；实际窗口取它与处理器报文上界的较大者，合法区间 [512, 1048576]）
    udpBufSize = 64 * 1024,

    -- Buffer Ring 底层内存对齐粒度（字节，必须是 2 的幂，合法区间 [8, 1048576]）
    -- posix_memalign 的硬性要求；非 2 的幂会被拒绝并回退到当前值。
    bufRingAlignment = 4096,

    -- 等待完成事件的超时上限（毫秒，合法区间 [1, 60000]）
    -- 超时后才会扫描空闲会话、投递取消批次并重新提交，属于事件循环轮转节拍。
    cqeWaitMs = 1000,
}

-- -----------------------------------------------------------------------------
-- 4. 流式连接与请求响应管道配置（全部 [热]）
-- -----------------------------------------------------------------------------
connection = {
    -- 默认响应队列初始槽位容量 (条，允许单连接并发流水线处理的响应数量，合法区间 [1, 65536])
    responseCapacity = 64,

    -- 单次直写请求接收读取分块大小 (字节，合法区间 [256, 16777216])
    readChunkSize = 4096, -- 4 KiB

    -- 单连接最大允许累积未消费的请求数据量 (字节，超额触发解析错误并关闭，合法区间 [1024, 1073741824])
    maxRequestBytes = 4 * 1024 * 1024, -- 4 MiB

    -- 单连接发送队列高水位线 (字节，超出触发背压暂停对端读取，合法区间 [1024, 1073741824])
    writeHighWaterMark = 4 * 1024 * 1024, -- 4 MiB

    -- 发送积压硬顶倍数（当 pendingBytes >= writeHardCapFactor * writeHighWaterMark 时触发发完即关保护，合法区间 [1, 64]）
    writeHardCapFactor = 2,

    -- Linux splice(2) 内核零拷贝单次管道搬移分块大小 (字节，合法区间 [1024, 16777216])
    spliceChunkSize = 64 * 1024, -- 64 KiB

    -- 向量化写操作 (writev/sendmsg) 单次系统调用最大聚合分片数 (合法区间 [1, 64])
    maxWriteIov = 16,

    -- 单连接请求缓冲区滑动窗口高水位线 (字节) [热]
    readHighWaterMark = 64 * 1024,

    -- 单次事件循环发送队列最大轮询清空轮次 (次) [热]
    maxDrainRounds = 64,
}

-- -----------------------------------------------------------------------------
-- 5. UDP 数据报会话与回复队列配置（全部 [热]）
-- -----------------------------------------------------------------------------
datagram = {
    -- 单个 UDP 数据报载荷上限 (字节，合法区间 [512, 65535])
    maxDatagramBytes = 65535,

    -- 单个处理器外发队列积压报文条数上限 (条，合法区间 [16, 65536])
    maxPendingOutgoing = 1024,
}

-- -----------------------------------------------------------------------------
-- 6. TLS 加密传输配置（全部 [启动]）
-- -----------------------------------------------------------------------------
security = {
    -- 服务端证书文件路径 (.crt / .pem)。
    -- runSsl(ip, port) 无路径重载从这两项读取；runSsl(ip, port, crt, key) 可显式覆盖。
    -- 默认留空：库的编译期基线不假设某个证书文件存在，部署时按实际路径填写。
    -- 仓库自带示例证书为 "../certs/ser.crt" / "../certs/ser.key"。
    certFile = "",

    -- 服务端私钥文件路径 (.key / .pem)，同上。
    keyFile = "",

    -- CA 根证书路径（双向认证时使用；留空表示不加载自定义 CA）
    caFile = "",

    -- 加密密码套件配置（TLS 1.2 及以下）。
    -- 留空 = 不调用 SSL_CTX_set_cipher_list，保留 OpenSSL 从 openssl.cnf 读到的
    -- system_default 策略（加固部署的套件限制因此继续生效）。
    -- 显式写 "DEFAULT" 会被归一为同样的"不调用"，不会覆盖系统策略。
    ciphers = "",

    -- ALPN 协议协商列表（逗号分隔）。
    -- 默认留空 = 不协商 ALPN，与引入配置驱动之前的行为一致：没实现 h2 的服务端
    -- 不应该对客户端宣告 h2。确实实现了对应协议时再填入，例如 "h2,http/1.1"。
    alpnProtocols = "",
    tls13CipherSuites = "",

    minVersion = 0x0303,
    maxVersion = 0,
    sessionTimeout = 3600,
    enableSessionTickets = true,
    numTickets = 2,

    -- TLS 会话缓存标识上下文 [启动]
    sessionIdContext = "mynet",
}

-- -----------------------------------------------------------------------------
-- 7. HTTP/1.x 协议解析边界与安全限额（全部 [热]）
-- -----------------------------------------------------------------------------
http1 = {
    -- URL 最大允许长度 (字节)
    maxUrlLength = 8192,

    -- 请求/响应允许包含的最大首部行数
    maxHeadersCount = 100,

    -- 单个首部字段名长度上限 (字节)
    maxHeaderFieldLength = 4096,

    -- 单个首部字段值长度上限 (字节)
    maxHeaderValueLength = 16384,

    -- 全部首部累计大小上限 (字节)
    maxTotalHeadersLength = 65536,

    -- 请求/响应 Body 允许的最大长度 (字节)
    maxBodyLength = 16 * 1024 * 1024,
}

-- -----------------------------------------------------------------------------
-- 8. HTTP/2 协议流并发与流控配置（全部 [热]）
-- -----------------------------------------------------------------------------
http2 = {
    -- 单连接最大并发多路复用活跃流数量（合法区间 [1, 10000]）
    maxConcurrentStreams = 100,

    -- 连接级与流级初始流控窗口大小（字节，HTTP/2 默认 65535，合法区间 [1024, 2147483647]）
    initialWindowSize = 65535,

    -- 本端接受的单帧 Payload 上限（合法区间 [16384, 16777215]）
    maxFrameSize = 16384,

    -- 本端接受的最大首部列表大小（字节，合法区间 [1024, 16777216]）
    maxHeaderListSize = 64 * 1024,

    -- HPACK 动态表初始容量上限（字节，合法区间 [0, 1048576]）
    headerTableSize = 4096,
}

-- -----------------------------------------------------------------------------
-- 9. HTTP/3 (QUIC) 传输与协议层安全限额
-- -----------------------------------------------------------------------------
http3 = {
    -- HTTP/3 请求 Body 上限 (字节) [热]
    maxRequestBodyBytes = 16 * 1024 * 1024,

    -- HTTP/3 单流缓冲接收上限 (字节) [热]
    maxStreamBufferBytes = 16 * 1024 * 1024,

    -- QPACK 编码首部块上限 (字节) [热]
    maxHeaderBlockBytes = 64 * 1024,

    -- QPACK 允许包含的最大首部条目数 [热]
    maxHeaderEntries = 256,

    -- HTTP/3 UDP 默认监听端口 [启动]
    port = 4433,
}

-- -----------------------------------------------------------------------------
-- 10. SOCKS5 代理处理器配置
-- -----------------------------------------------------------------------------
proxy = {
    -- CONNECT 握手成功时是否自动回送 0x00 响应报文 [热]
    autoReplyConnectSuccess = true,
}

-- -----------------------------------------------------------------------------
-- 11. 转发中继引擎配置 (Forwarder)
-- -----------------------------------------------------------------------------
forwarder = {
    -- 是否启用 Linux splice 内核管道双向零拷贝 [热]
    enableSplice = true,

    -- 单向关闭是否自动级联至对端 [热]
    propagateClose = true,

    -- splice(2) 单次管道移动分块上限 (字节，默认 64 KiB) [热]
    spliceChunkSize = 64 * 1024,

    splicePipeSize = 1024 * 1024,
    spliceBatchSize = 4 * 1024 * 1024,
    spliceMaxRounds = 16,
    pumpReadMaxRounds = 64,

    -- 用户态回退双向缓冲泵送分块大小 (字节，默认 16 KiB) [热]
    bufferChunkSize = 16 * 1024,

    -- TCP 流式中继会话空闲超时（秒）[热]
    sessionIdleTimeoutSecs = 300,

    -- UDP 数据报会话空闲超时（秒）[热]
    udpSessionTimeoutSecs = 60,
}

-- -----------------------------------------------------------------------------
-- 12. DNS 域名解析与缓存配置
-- -----------------------------------------------------------------------------
dns = {
    -- 上游 DNS 解析服务器列表 [热]
    servers = { "8.8.8.8", "1.1.1.1" },

    -- 默认 DNS 服务端口 [启动]
    port = 53,

    -- 默认 DNS 记录缓存存活期（秒）[热]
    ttlSecs = 300,

    -- 是否启用 DNS 内存缓存加速 [热]
    enableCache = true,
}

-- -----------------------------------------------------------------------------
-- 13. 策略路由分流配置 (Router)
-- -----------------------------------------------------------------------------
router = {
    -- 路由未命中任何规则时的默认出站节点标签 [热]
    defaultOutbound = "direct",

    -- 分流规则列表 [热]
    rules = {},
}

-- -----------------------------------------------------------------------------
-- 14. 入站监听节点列表 (Inbounds) [热]
-- -----------------------------------------------------------------------------
inbounds = {}

-- -----------------------------------------------------------------------------
-- 15. 出站落地节点列表 (Outbounds) [热]
-- -----------------------------------------------------------------------------
outbounds = {}

-- -----------------------------------------------------------------------------
-- 16. Linux TC eBPF 内核级透明代理与旁路加速 (ebpf)
-- -----------------------------------------------------------------------------
ebpf = {
    -- 是否启用 eBPF 透明代理与内核旁路 [启动]
    enabled = false,

    -- 外网流量拦截网卡 (WAN) [启动]
    wanInterface = "eth0",

    -- 内网回环网卡 (LAN) [启动]
    lanInterface = "lo",
    bpfObjectPath = "",

    -- 本地 TProxy 代理监听端口 [启动]
    tproxyPort = 12345,

    -- 代理报文防火墙标记 fwmark [热]
    fwmark = 1,

    -- 是否开启内核级直连旁路加速 (TC_ACT_OK 放行) [热]
    enableDirectBypass = true,

    -- 是否在内核挂载 LPM Trie GeoIP 规则 [热]
    enableLpmGeoIp = true,

    -- 是否拦截 QUIC (UDP 443) 迫使其降级至 TCP [热]
    dropQuic = false,

    cgroupPath = "/sys/fs/cgroup",
    enableDoubleEpoch = true,
    enableMapPinning = false,
    bpffsDir = "/sys/fs/bpf/mynet",
    asymmetricGateway = false,
    gatewayMac = "",
    wanMac = "",
    enableConnStateJanitor = true,
    enableSkAssign = false,
    enableUnconnectedUdpAttribution = true,
    virtualInterface = "",
    rateLimitWindowMs = 1000,
    tproxyPortProtect = false,
}

-- -----------------------------------------------------------------------------
-- 17. FakeIP 虚拟地址池与域名反解配置 (fakeip)
-- -----------------------------------------------------------------------------
fakeip = {
    -- 是否启用 FakeIP 虚拟地址池分流 [启动]
    enabled = true,

    -- FakeIP 保留虚拟地址段 (RFC 6333) [启动]
    inetRange = "198.18.0.0/15",

    -- FakeIP 内存池容量与 LRU 缓存上限 [启动]
    maxCapacity = 65534,
}

-- -----------------------------------------------------------------------------
-- 18. GeoIP 国家网段与 GeoSite 资产规则配置 (geo)
-- -----------------------------------------------------------------------------
geo = {
    -- 外部 GeoIP 规则文件路径 [启动]
    geoIpPath = "",

    -- 外部 GeoSite 资产文件路径 [启动]
    geoSitePath = "",

    -- 文件变更时是否自动重新加载 [启动]
    autoReload = false,
}

-- -----------------------------------------------------------------------------
-- 19. Clash / sing-box 兼容 RESTful 控制平面 API (controller)
-- -----------------------------------------------------------------------------
controller = {
    -- 是否启用 RESTful 控制 API 监听 [启动]
    enabled = true,

    -- API 绑定监听地址 [启动]
    host = "127.0.0.1",

    -- API 绑定监听端口 [启动]
    port = 9090,

    -- API Bearer Token 访问密钥 (为空表示无须鉴权) [启动]
    secret = "",
}

-- -----------------------------------------------------------------------------
-- 20. mylog 诊断日志子系统联合配置（热加载时自动同步生效）
-- -----------------------------------------------------------------------------
logger = {
    -- 最低日志输出级别："trace" | "debug" | "info" | "warn" | "error" | "fatal"
    suppressLevel = "info",

    -- 终端是否输出鲜艳 ANSI 彩色
    stdoutVivid = true,

    -- 是否转义控制字符以防日志注入伪造
    escapeControlChars = true,

    -- 时间戳采用 UTC 还是本地时间
    timestampUtc = false,

    -- 单条日志最大字符长度
    maxLogLength = 4096,

    -- 遇到 FATAL 日志后的动作："none" | "exit" | "abort"
    fatalAction = "none",
}

-- -----------------------------------------------------------------------------
-- 21. 核内 AI Agent 核心配置（支持 SIGHUP / API /reload 热更新）
-- -----------------------------------------------------------------------------
agent = {
    -- 是否启用核内 AI Agent [热]
    enabled = true,

    -- Agent 工作区根目录 [热]
    workspace = ".",

    -- Agent 自身鉴权密钥（留空不鉴权）[热]
    apiKey = "",

    -- 对外暴露的模型名 [热]
    model = "mynet",

    -- 系统提示词（留空则使用内核默认提示词）[热]
    systemPrompt = "",

    -- 最大并行工具调用数 [热]
    maxParallelToolCalls = 8,

    -- 上下文最大 Token 数 [热]
    maxContextTokens = 64000,

    -- 上下文压缩触发阈值比例 [热]
    compactThresholdRatio = 0.80,

    -- 压缩时保留的最近消息数 [热]
    keepRecentMessages = 8,

    -- 工具输出溢出落盘阈值（字节）[热]
    toolSpilloverLimit = 32768,

    -- Bash 工具超时时间（毫秒）[热]
    bashTimeoutMs = 30000,

    -- 模型请求超时时间（毫秒）[热]
    modelTimeoutMs = 120000,

    -- 最大生成 Token 数（0 表示由上游默认控制）[热]
    maxTokens = 0,

    -- 推理力度：auto / low / medium / high / xhigh [热]
    effort = "auto",

    -- 是否自动批准工具执行 [热]
    autoApprove = true,

    -- 是否启用流式输出 [热]
    enableStreaming = true,

    -- 是否启用上下文压缩 [热]
    enableCompaction = true,

    -- 是否启用重复调用保护 [热]
    enableRepeatGuard = true,

    -- 是否启用前缀稳定性优化 [热]
    enablePrefixStability = true,

    -- 最大续写次数 [热]
    maxContinuations = 2,

    -- 最大空响应重试次数 [热]
    maxEmptyRetries = 2,

    members = {},
}

--------------------------------------------------------------------------------
-- 17. LLM 渠道管理（mynet-tui 渠道配置）[热]
--------------------------------------------------------------------------------
channels = {
    {
        name = "9router-local",
        provider = "openai-compatible",
        baseUrl = "http://localhost:20128/v1",
        apiKey = "",
        model = "gemini/gemini-3.8-flash",
        enabled = true,
        priority = 1,
    },
    {
        name = "hiyo-luna",
        provider = "openai-compatible",
        baseUrl = "https://free.hiyo.top/v1",
        apiKey = "sk-dbf25394a2b00c521a04e0030e7bae73902a353bb181376d9d2178d6e3bc2d37",
        model = "gpt-6-luna",
        enabled = true,
        priority = 11,
    },
    {
        name = "3090",
        provider = "openai-compatible",
        baseUrl = "http://127.0.0.1:11434/v1",
        apiKey = "",
        model = "qwen3.8:27b-q4_K_M",
        enabled = true,
        priority = 12,
    },
}
