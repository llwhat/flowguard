cmake_minimum_required(VERSION 3.16)
project(flowguard C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

add_executable(flowguard
    src/main.c
    src/capture_pcap.c
    src/packet.c
    src/protocol_http.c
    src/protocol_dns.c
    src/protocol_tls.c
    src/rules.c
    src/detector.c
    src/actions.c
    src/reset.c
)

target_include_directories(flowguard PRIVATE
    ${PCAP_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_options(flowguard PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    ${PCAP_CFLAGS_OTHER}
)

target_compile_definitions(flowguard PRIVATE _GNU_SOURCE)

target_link_libraries(flowguard PRIVATE ${PCAP_LIBRARIES})
