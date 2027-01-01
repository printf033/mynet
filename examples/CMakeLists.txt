# mynetd 以 src/ 相对路径引用头文件，因此需要把 src/ 加入包含路径。

add_executable(mynetd mynetd.cpp)
target_include_directories(mynetd PRIVATE ${CMAKE_SOURCE_DIR}/src)
if(MYNET_ENABLE_LUA)
    target_link_libraries(mynetd PRIVATE mynet::mynet_lua mynet::mynet_sanitized)
else()
    target_link_libraries(mynetd PRIVATE mynet::mynet mynet::mynet_sanitized)
endif()