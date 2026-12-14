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
    if(MYNET_USE_CCACHE AND NOT CMAKE_CXX_COMPILER_LAUNCHER)
        find_program(MYNET_CCACHE_PROGRAM ccache)
        if(MYNET_CCACHE_PROGRAM)
            set(CMAKE_CXX_COMPILER_LAUNCHER "${MYNET_CCACHE_PROGRAM}" CACHE STRING "CXX compiler launcher" FORCE)
            message(STATUS "mynet: ccache enabled (${MYNET_CCACHE_PROGRAM})")
        endif()
    endif()
endif()

# C++26 contracts and reflection flags for GCC
# 全库 no-exception 策略：错误处理统一走 Result<T>/std::expected 与 contract_assert，
# 源码不使用任何 try/catch/throw；-fno-exceptions 使编译器强制该约定，
# 遗漏的隐式异常路径（如 STL 扩容 OOM）在此模式下直接 abort，显式可预测。
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    add_compile_options(-fcontracts -freflection -fno-exceptions)
    add_link_options(-fcontracts)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(-fno-exceptions)
endif()

# -----------------------------------------------------------------------------
# Options: default to ON for standalone builds, OFF when consumed as a subproject
# -----------------------------------------------------------------------------
if(DEFINED MYNET_BUILD_SAMPLES AND NOT DEFINED MYNET_BUILD_EXAMPLES)
    set(MYNET_BUILD_EXAMPLES ${MYNET_BUILD_SAMPLES})
endif()
option(MYNET_BUILD_EXAMPLES "Build example applications" ${MYNET_IS_TOP_LEVEL})
option(MYNET_BUILD_TESTS   "Build tests"               ${MYNET_IS_TOP_LEVEL})
option(MYNET_BUILD_BENCH   "Build benchmarks"          ${MYNET_IS_TOP_LEVEL})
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
# QUIC / HTTP/3 dependencies
# Prefer distro-provided libraries, and fetch pinned upstream releases when
# they are unavailable. ngtcp2's OpenSSL backend requires QUIC-capable OpenSSL.
# -----------------------------------------------------------------------------
option(MYNET_FETCH_QUIC_DEPS "Fetch ngtcp2 and nghttp3 when system packages are unavailable" ON)

find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(MYNET_NGTCP2 QUIET IMPORTED_TARGET libngtcp2>=1.26)
    pkg_check_modules(MYNET_NGTCP2_CRYPTO QUIET IMPORTED_TARGET libngtcp2_crypto_ossl>=1.26)
    pkg_check_modules(MYNET_NGHTTP3 QUIET IMPORTED_TARGET libnghttp3>=1.19)
endif()

if(MYNET_NGTCP2_FOUND AND MYNET_NGTCP2_CRYPTO_FOUND AND MYNET_NGHTTP3_FOUND)
    set(MYNET_QUIC_LIBRARIES
        PkgConfig::MYNET_NGTCP2_CRYPTO
        PkgConfig::MYNET_NGTCP2
        PkgConfig::MYNET_NGHTTP3
    )
elseif(MYNET_FETCH_QUIC_DEPS)
    enable_language(C)
    include(FetchContent)

    set(ENABLE_LIB_ONLY ON)
    set(ENABLE_STATIC_LIB ON)
    set(ENABLE_SHARED_LIB OFF)
    set(ENABLE_OPENSSL ON)
    set(BUILD_TESTING OFF)

    FetchContent_Declare(
        nghttp3
        GIT_REPOSITORY https://github.com/ngtcp2/nghttp3.git
        GIT_TAG v1.19.0
        GIT_SHALLOW TRUE
    )
    FetchContent_Declare(
        ngtcp2
        GIT_REPOSITORY https://github.com/ngtcp2/ngtcp2.git
        GIT_TAG v1.26.0
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(nghttp3 ngtcp2)

    if(NOT TARGET ngtcp2_crypto_ossl)
        message(FATAL_ERROR "ngtcp2 was fetched without its OpenSSL QUIC backend")
    endif()
    set(MYNET_QUIC_LIBRARIES ngtcp2_crypto_ossl ngtcp2 nghttp3)
else()
    message(FATAL_ERROR
        "ngtcp2 >= 1.26, ngtcp2_crypto_ossl >= 1.26 and nghttp3 >= 1.19 are required "
        "(or enable MYNET_FETCH_QUIC_DEPS)")
endif()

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
