cmake_minimum_required(VERSION 3.20)

project(mynet
    VERSION 1.0.0
    DESCRIPTION "A modern, high-performance, asynchronous networking library in C++26"
    LANGUAGES CXX
)

# -----------------------------------------------------------------------------
# Detect if mynet is built as a top-level project or included as a subproject
# -----------------------------------------------------------------------------
set(MYNET_IS_TOP_LEVEL OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(MYNET_IS_TOP_LEVEL ON)
endif()

# Global C++ standard settings (primarily for top-level targets)
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Top-level defaults
if(MYNET_IS_TOP_LEVEL)
    if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
        set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
    endif()
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

    option(MYNET_USE_CCACHE "Use ccache compiler launcher when available" ON)
    if(MYNET_USE_CCACHE)
        find_program(MYNET_CCACHE_PROGRAM ccache)
        if(MYNET_CCACHE_PROGRAM)
            if(NOT CMAKE_C_COMPILER_LAUNCHER)
                set(CMAKE_C_COMPILER_LAUNCHER "${MYNET_CCACHE_PROGRAM}" CACHE STRING "C compiler launcher")
            endif()
            if(NOT CMAKE_CXX_COMPILER_LAUNCHER)
                set(CMAKE_CXX_COMPILER_LAUNCHER "${MYNET_CCACHE_PROGRAM}" CACHE STRING "CXX compiler launcher")
            endif()
            message(STATUS "mynet: ccache available (${MYNET_CCACHE_PROGRAM})")
        endif()
    endif()
endif()

# C++26 contracts and reflection flags for GCC
# 全库 no-exception 策略：错误处理统一走 Result<T>/std::expected 与 contract_assert，
# 源码不使用任何 try/catch/throw；-fno-exceptions 使编译器强制该约定，
# 遗漏的隐式异常路径（如 STL 扩容 OOM）在此模式下直接 abort，显式可预测。
include(CheckCXXCompilerFlag)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    check_cxx_compiler_flag(-fcontracts MYNET_HAVE_F_CONTRACTS)
    check_cxx_compiler_flag(-freflection MYNET_HAVE_F_REFLECTION)
    if(MYNET_HAVE_F_CONTRACTS)
        add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-fcontracts>)
        add_link_options($<$<LINK_LANGUAGE:CXX>:-fcontracts>)
    endif()
    if(MYNET_HAVE_F_REFLECTION)
        add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-freflection>)
    endif()
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>)
endif()
message(STATUS "mynet: -fcontracts=${MYNET_HAVE_F_CONTRACTS} -freflection=${MYNET_HAVE_F_REFLECTION}")

# -----------------------------------------------------------------------------
# Options: default to ON for standalone builds, OFF when consumed as a subproject
# -----------------------------------------------------------------------------
if(DEFINED MYNET_BUILD_SAMPLES AND NOT DEFINED MYNET_BUILD_EXAMPLES)
    set(MYNET_BUILD_EXAMPLES ${MYNET_BUILD_SAMPLES})
endif()
set(MYNET_BUILD_OPTIONAL_TARGETS_DEFAULT ${MYNET_IS_TOP_LEVEL})
if(ANDROID)
    set(MYNET_BUILD_OPTIONAL_TARGETS_DEFAULT OFF)
endif()
option(MYNET_BUILD_EXAMPLES "Build example applications" ${MYNET_BUILD_OPTIONAL_TARGETS_DEFAULT})
option(MYNET_BUILD_TESTS   "Build tests"                 ${MYNET_BUILD_OPTIONAL_TARGETS_DEFAULT})
option(MYNET_BUILD_BENCH   "Build benchmarks"            ${MYNET_BUILD_OPTIONAL_TARGETS_DEFAULT})
option(MYNET_ENABLE_LUA    "Enable sandboxed Lua hot-configuration support (requires LuaJIT)" ON)
if(NOT MYNET_ENABLE_LUA)
    message(FATAL_ERROR "The mynetd kernel requires Lua configuration support; configure with -DMYNET_ENABLE_LUA=ON")
endif()

# -----------------------------------------------------------------------------
# Subprojects & Dependencies
# -----------------------------------------------------------------------------
# Disable subproject examples/tests/benchmarks so building mynet stays focused
set(MYLOG_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(MYLOG_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(MYLOG_BUILD_BENCH OFF CACHE BOOL "" FORCE)
add_subdirectory(thirdparty/mylog)

# -----------------------------------------------------------------------------
# QUIC / HTTP/3 dependencies: vendored in thirdparty/ (tracked in-tree)
# ngtcp2's OpenSSL crypto backend requires QUIC-capable OpenSSL.
# -----------------------------------------------------------------------------
enable_language(C)

# Make OpenSSL's imported targets visible to all subdirectories. ngtcp2 also
# requires OpenSSL, and mynet links against the same targets on Linux/Android.
find_package(OpenSSL 1.1.1 REQUIRED)

# Build the pinned llhttp sources in-tree so Linux and Android use the same
# parser implementation without requiring a separately installed package.
add_library(mynet_llhttp STATIC
    thirdparty/llhttp/src/llhttp.c
    thirdparty/llhttp/src/http.c
    thirdparty/llhttp/src/api.c
)
set_target_properties(mynet_llhttp PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(mynet_llhttp PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/thirdparty/llhttp/include>
)

# Subproject options (static, library-only, OpenSSL backend)
set(ENABLE_LIB_ONLY ON)
set(ENABLE_STATIC_LIB ON)
set(ENABLE_SHARED_LIB OFF)
set(ENABLE_OPENSSL ON)
set(BUILD_TESTING OFF)

add_subdirectory(thirdparty/nghttp3)
add_subdirectory(thirdparty/ngtcp2)

# Static-only libraries expose *_static target names; accept either spelling.
if(TARGET ngtcp2_crypto_ossl)
    set(_mynet_ngtcp2_crypto ngtcp2_crypto_ossl)
elseif(TARGET ngtcp2_crypto_ossl_static)
    set(_mynet_ngtcp2_crypto ngtcp2_crypto_ossl_static)
else()
    message(FATAL_ERROR "ngtcp2 is missing its OpenSSL QUIC backend")
endif()
if(TARGET ngtcp2)
    set(_mynet_ngtcp2 ngtcp2)
elseif(TARGET ngtcp2_static)
    set(_mynet_ngtcp2 ngtcp2_static)
else()
    message(FATAL_ERROR "ngtcp2 target is missing")
endif()
if(TARGET nghttp3)
    set(_mynet_nghttp3 nghttp3)
elseif(TARGET nghttp3_static)
    set(_mynet_nghttp3 nghttp3_static)
else()
    message(FATAL_ERROR "nghttp3 target is missing")
endif()
# Upstream nghttp3 only exports $<INSTALL_INTERFACE:include> on its target
# (it relies on directory-level include_directories for its own sources), so
# consumers need the in-tree include directories added explicitly.
target_include_directories(${_mynet_nghttp3} INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/thirdparty/nghttp3/lib/includes>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/thirdparty/nghttp3/lib/includes>
)
set(MYNET_QUIC_LIBRARIES ${_mynet_ngtcp2_crypto} ${_mynet_ngtcp2} ${_mynet_nghttp3})

# -----------------------------------------------------------------------------
# Targets
# -----------------------------------------------------------------------------
add_subdirectory(src)

if(MYNET_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(MYNET_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(MYNET_BUILD_BENCH)
    add_subdirectory(bench bench_build)
endif()

# -----------------------------------------------------------------------------
# Developer Tooling (only active when building as top-level project)
# -----------------------------------------------------------------------------
if(MYNET_IS_TOP_LEVEL)
    find_program(CLANG_FORMAT_EXE clang-format)
    if(CLANG_FORMAT_EXE)
        file(GLOB_RECURSE MYNET_CXX_FILES
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/examples/*.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/examples/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/bench/*.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/bench/*.cpp"
        )

        add_custom_target(format
            COMMAND ${CLANG_FORMAT_EXE} -i ${MYNET_CXX_FILES}
            COMMENT "Auto-formatting all C++ files with clang-format"
        )

        add_custom_target(format-check
            COMMAND ${CLANG_FORMAT_EXE} --dry-run -Werror ${MYNET_CXX_FILES}
            COMMENT "Checking C++ files with clang-format"
        )
    endif()

    find_package(Git QUIET)
    if(GIT_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.githooks/pre-commit")
        if(UNIX)
            execute_process(
                COMMAND chmod +x "${CMAKE_CURRENT_SOURCE_DIR}/.githooks/pre-commit"
                OUTPUT_QUIET ERROR_QUIET
            )
        endif()
        execute_process(
            COMMAND ${GIT_EXECUTABLE} -C "${CMAKE_CURRENT_SOURCE_DIR}" rev-parse --is-inside-work-tree
            RESULT_VARIABLE _GIT_WORK_TREE_RES
            OUTPUT_QUIET ERROR_QUIET
        )
        if(_GIT_WORK_TREE_RES EQUAL 0)
            execute_process(
                COMMAND ${GIT_EXECUTABLE} config core.hooksPath .githooks
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                RESULT_VARIABLE _GIT_HOOK_RES
                OUTPUT_QUIET ERROR_QUIET
            )
            if(_GIT_HOOK_RES EQUAL 0)
                message(STATUS "Git pre-commit hook configured: core.hooksPath -> .githooks")
            endif()
        endif()
    endif()
endif()
