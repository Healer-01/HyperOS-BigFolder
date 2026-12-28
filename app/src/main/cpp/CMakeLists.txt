cmake_minimum_required(VERSION 3.22.1)
project(hyperos_bigfolder LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

set(XZ_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/xz")

add_library(xz_embedded STATIC
    "${XZ_DIR}/xz_crc32.c"
    "${XZ_DIR}/xz_crc64.c"
    "${XZ_DIR}/xz_dec_bcj.c"
    "${XZ_DIR}/xz_dec_lzma2.c"
    "${XZ_DIR}/xz_dec_stream.c"
)
target_include_directories(xz_embedded PUBLIC "${XZ_DIR}")
target_compile_definitions(xz_embedded PUBLIC
    XZ_USE_CRC64
    XZ_DEC_DYNALLOC
    XZ_DEC_SINGLE
    XZ_DEC_ARM64
    XZ_DEC_ANY_CHECK
)
target_compile_options(xz_embedded PRIVATE -O2 -fvisibility=hidden -Wno-unused-parameter)

add_library(hyperos_bigfolder SHARED
    bigfolder_config.cpp
    elf_debugdata.cpp
    libapp_analyzer.cpp
    tweak_analyzer.cpp
    bigfolder_patcher.cpp
    dart_stubs.S
    native_init.cpp
)
target_include_directories(hyperos_bigfolder PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(hyperos_bigfolder PRIVATE xz_embedded log)
target_link_options(hyperos_bigfolder PRIVATE "-Wl,-z,max-page-size=16384")
