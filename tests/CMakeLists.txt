find_package(GTest REQUIRED)

function(mynet_unit_test name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE
        mynet::mynet
        mynet::mynet_sanitized
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME ${name} COMMAND ${name})
    # OOM 探针用例（如 Buffer 扩容失败路径）依赖分配器返回 null 而非直接 abort：
    # 对 ASan/UBSan 构建统一放宽 allocator_may_return_null，普通构建无影响。
    set_tests_properties(${name} PROPERTIES TIMEOUT 120
        ENVIRONMENT "ASAN_OPTIONS=allocator_may_return_null=1:abort_on_error=0")
endfunction()

mynet_unit_test(test_request_buffer)
mynet_unit_test(test_agent)
mynet_unit_test(test_constraints)
mynet_unit_test(test_error)
mynet_unit_test(test_frame)
mynet_unit_test(test_handler)
mynet_unit_test(test_hpack)
mynet_unit_test(test_http3)
mynet_unit_test(test_http3_outbound)
mynet_unit_test(test_http3_acceptor)
target_compile_definitions(test_http3_acceptor PRIVATE MYNET_TEST_CERT_DIR="${PROJECT_SOURCE_DIR}/certs")
mynet_unit_test(test_http3_client)
target_compile_definitions(test_http3_client PRIVATE MYNET_TEST_CERT_DIR="${PROJECT_SOURCE_DIR}/certs")
mynet_unit_test(test_http2)
mynet_unit_test(test_object_pool)
mynet_unit_test(test_timer)
mynet_unit_test(test_tls)
mynet_unit_test(test_socks5)
mynet_unit_test(test_proxy_protocols)
mynet_unit_test(test_dialer)
mynet_unit_test(test_log_config)
mynet_unit_test(test_sniffing)
mynet_unit_test(test_dns_cache)
mynet_unit_test(test_forwarder)
mynet_unit_test(test_router)
mynet_unit_test(test_inbound_manager)
mynet_unit_test(test_outbound_manager)
mynet_unit_test(test_core)
mynet_unit_test(test_fakeip)
mynet_unit_test(test_geo)
mynet_unit_test(test_advanced_proxy)
mynet_unit_test(test_controller)
mynet_unit_test(test_ebpf)
mynet_unit_test(test_ruleset_srs)
mynet_unit_test(test_transport)
mynet_unit_test(test_vless_reality)
mynet_unit_test(test_singbox_features)
mynet_unit_test(test_singbox_interop)
mynet_unit_test(test_acceptor_dialer)
mynet_unit_test(test_datagram)
mynet_unit_test(test_throne_ipc)
mynet_unit_test(test_tun)
mynet_unit_test(test_all_protocols)

if(MYNET_ENABLE_LUA)
    add_executable(test_config_lua test_config_lua.cpp)
    target_link_libraries(test_config_lua PRIVATE
        mynet::mynet_lua
        mynet::mynet_sanitized
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME test_config_lua COMMAND test_config_lua)
    set_tests_properties(test_config_lua PROPERTIES TIMEOUT 120
        ENVIRONMENT "ASAN_OPTIONS=allocator_may_return_null=1:abort_on_error=0")
endif()
