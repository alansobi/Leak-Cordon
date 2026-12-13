cmake_minimum_required(VERSION 3.22.1)
project(leakcordon_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(
    leakcordon_native
    SHARED
    leakcordon_epoll.cpp
)

target_compile_options(
    leakcordon_native
    PRIVATE
    -O3
    -Wall
    -Wextra
    -Wno-unused-parameter
    -fno-exceptions
    -fno-rtti
)

find_library(log-lib log)

target_link_libraries(
    leakcordon_native
    ${log-lib}
)
