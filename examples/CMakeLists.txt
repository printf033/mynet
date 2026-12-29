# examples/ 目前仅包含守护进程入口 mynetd.cpp（原 src/mynetd.cpp）。
# mynetd 以 src/ 相对路径引用头文件（"core.hpp"、"socks/inbound.hpp" 等），
# 因此需要把 src/ 加入包含路径。

add_executable(mynetd mynetd.cpp)
target_include_directories(mynetd PRIVATE ${CMAKE_SOURCE_DIR}/src)
if(MYNET_ENABLE_LUA)
    target_link_libraries(mynetd PRIVATE mynet::mynet_lua mynet::mynet_sanitized)
else()
    target_link_libraries(mynetd PRIVATE mynet::mynet mynet::mynet_sanitized)
endif()