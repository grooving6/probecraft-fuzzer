cmake_minimum_required(VERSION 3.19)

project(probecraft C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# protocolCraft always uses the static runtime, so everything else must too.
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

# Both lists come from Botcraft's CMakeLists.txt. Update them together with
# third_party/protocolCraft. "latest" has no protocol number of its own.
set(GameVersionValues "1.12.2;1.13;1.13.1;1.13.2;1.14;1.14.1;1.14.2;1.14.3;1.14.4;1.15;1.15.1;1.15.2;1.16;1.16.1;1.16.2;1.16.3;1.16.4;1.16.5;1.17;1.17.1;1.18;1.18.1;1.18.2;1.19;1.19.1;1.19.2;1.19.3;1.19.4;1.20;1.20.1;1.20.2;1.20.3;1.20.4;1.20.5;1.20.6;1.21;1.21.1;1.21.2;1.21.3;1.21.4;1.21.5;1.21.6;1.21.7;1.21.8;1.21.9;1.21.10;1.21.11;26.1;26.1.1;26.1.2;26.2;26.3;latest")
set(ProtocolVersionValues "340;393;401;404;477;480;485;490;498;573;575;578;735;736;751;753;754;754;755;756;757;757;758;759;760;760;761;762;763;763;764;765;765;766;766;767;767;768;768;769;770;771;772;772;773;773;774;775;775;775;776;777")

set(PROBECRAFT_GAME_VERSION "1.21.8" CACHE STRING "Target Minecraft game version")
set_property(CACHE PROBECRAFT_GAME_VERSION PROPERTY STRINGS ${GameVersionValues})

set(_pc_gv "${PROBECRAFT_GAME_VERSION}")
if(_pc_gv STREQUAL "latest")
    list(GET GameVersionValues -2 _pc_gv)
endif()

list(FIND GameVersionValues "${_pc_gv}" _pc_idx)
if(_pc_idx EQUAL -1)
    message(FATAL_ERROR "probecraft: unknown game version '${_pc_gv}'. See GameVersionValues in CMakeLists.txt.")
endif()

list(LENGTH ProtocolVersionValues _pc_proto_len)
if(_pc_idx GREATER_EQUAL _pc_proto_len)
    message(FATAL_ERROR "probecraft: game version '${_pc_gv}' has no protocol mapping.")
endif()

list(GET ProtocolVersionValues ${_pc_idx} PROTOCOL_VERSION)
set(PROBECRAFT_RESOLVED_GAME_VERSION "${_pc_gv}")
message(STATUS "probecraft target: Minecraft ${_pc_gv} (protocol ${PROTOCOL_VERSION})")

set(_zlib_dir "${CMAKE_SOURCE_DIR}/third_party/zlib")

add_library(probecraft_zlib STATIC
    ${_zlib_dir}/adler32.c
    ${_zlib_dir}/compress.c
    ${_zlib_dir}/crc32.c
    ${_zlib_dir}/deflate.c
    ${_zlib_dir}/gzclose.c
    ${_zlib_dir}/gzlib.c
    ${_zlib_dir}/gzread.c
    ${_zlib_dir}/gzwrite.c
    ${_zlib_dir}/infback.c
    ${_zlib_dir}/inffast.c
    ${_zlib_dir}/inflate.c
    ${_zlib_dir}/inftrees.c
    ${_zlib_dir}/trees.c
    ${_zlib_dir}/uncompr.c
    ${_zlib_dir}/zutil.c)
target_include_directories(probecraft_zlib PUBLIC "${_zlib_dir}")
set_target_properties(probecraft_zlib PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(UNIX)
    target_compile_definitions(probecraft_zlib PUBLIC HAVE_UNISTD_H=1)
endif()

add_library(ZLIB::ZLIB ALIAS probecraft_zlib)

set(BOTCRAFT_COMPRESSION ON CACHE BOOL "protocolCraft: link zlib / USE_COMPRESSION" FORCE)
set(PROTOCOLCRAFT_DETAILED_PARSING ON CACHE BOOL "protocolCraft: per-field byte offsets + CopyTypeOnly" FORCE)
set(PROTOCOLCRAFT_STATIC ON CACHE BOOL "protocolCraft: build as a static library" FORCE)

# Without this, protocolCraft writes its library to /lib at the drive root.
set(BOTCRAFT_OUTPUT_DIR "${CMAKE_BINARY_DIR}/protocolCraft-out")

add_subdirectory(third_party/protocolCraft)

add_executable(probecraft
    src/main.cpp
    src/registry.cpp
    src/wire.cpp
    src/connection.cpp
    src/supervisor.cpp
    src/oracle.cpp
    src/mutator.cpp
    src/pool.cpp
    src/coverage.cpp
    src/proxy.cpp
    src/nbt.cpp
    src/crypto.cpp
    src/clientparse.cpp
    src/httpclient.cpp
    src/auth.cpp)
target_link_libraries(probecraft PRIVATE protocolCraft ZLIB::ZLIB)
if(WIN32)
    target_link_libraries(probecraft PRIVATE ws2_32 psapi bcrypt)
else()
    find_package(Threads REQUIRED)
    find_package(OpenSSL REQUIRED)
    target_link_libraries(probecraft PRIVATE OpenSSL::Crypto Threads::Threads)
endif()
target_compile_features(probecraft PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(probecraft PRIVATE /bigobj /EHsc)
endif()
