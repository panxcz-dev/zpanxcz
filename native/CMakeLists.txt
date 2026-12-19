cmake_minimum_required(VERSION 3.22)
project(zpanxcz LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(ZP_INCLUDE ${CMAKE_CURRENT_SOURCE_DIR}/include)

# ---------------------------------------------------------------------------
# Common (compiled into both the daemon and the host test; payload gets the
# header-only parts and compiles its own freestanding copies).
# ---------------------------------------------------------------------------
add_library(zpanxcz_common STATIC
    src/common/policy.cpp
)
target_include_directories(zpanxcz_common PUBLIC ${ZP_INCLUDE})
target_compile_options(zpanxcz_common PRIVATE -Wall -Wextra -Werror=return-type)

# ---------------------------------------------------------------------------
# Host-side test of the policy core (g++/clang++, no NDK needed):
#   cmake -S native -B build-host -DZPANXCZ_HOST_ONLY=ON && cmake --build build-host
#   ./build-host/zpanxcz_policy_test
# ---------------------------------------------------------------------------
option(ZPANXCZ_HOST_ONLY "Build only the host-testable parts" OFF)

if(ZPANXCZ_HOST_ONLY)
    add_executable(zpanxcz_policy_test
        tests/policy_test.cpp
        src/common/policy.cpp
    )
    target_include_directories(zpanxcz_policy_test PRIVATE ${ZP_INCLUDE})
    target_compile_options(zpanxcz_policy_test PRIVATE -Wall -Wextra -Werror=return-type)
    return()
endif()

# ---------------------------------------------------------------------------
# Daemon (root, links libc/libstdc++ normally).
# ---------------------------------------------------------------------------
add_executable(zpanxczd
    src/loader/main.cpp
    src/loader/config_compile.cpp
    src/loader/inject.cpp
)
target_include_directories(zpanxczd PRIVATE ${ZP_INCLUDE} ${CMAKE_CURRENT_SOURCE_DIR}/src/loader)
target_compile_options(zpanxczd PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(zpanxczd PRIVATE zpanxcz_common)

# ---------------------------------------------------------------------------
# Payload blob.
#
# Requirements:
#   - clang ([[clang::musttail]] is used for the eviction path)
#   - -nostdlib: no imports, no PLT/GOT, no bionic TLS; raw syscalls only
#   - linked at vaddr 0 as ET_DYN so the injector maps it contiguously and the
#     payload self-relocates with R_*_RELATIVE only
#   - entry symbol exported via -e so ELF e_entry points at it
# ---------------------------------------------------------------------------
add_library(zpanxcz_payload SHARED
    src/payload/entry.cpp
    src/payload/jni_hooks.cpp
    src/payload/evict.cpp
    src/payload/module.cpp
    src/common/elf.cpp
    src/common/hook.cpp
    src/common/policy.cpp
    src/common/runtime.cpp
)
target_include_directories(zpanxcz_payload PRIVATE ${ZP_INCLUDE} ${CMAKE_CURRENT_SOURCE_DIR}/src/payload)
target_compile_definitions(zpanxcz_payload PRIVATE ZPANXCZ_PAYLOAD=1)

target_compile_options(zpanxcz_payload PRIVATE
    -Oz
    -fno-exceptions
    -fno-rtti
    -fno-stack-protector
    -fno-asynchronous-unwind-tables
    -fno-unwind-tables
    -fno-ident
    -ffunction-sections
    -fdata-sections
    -fvisibility=hidden
    -fno-builtin
    -Wall -Wextra -Wno-unused-parameter
)

target_link_options(zpanxcz_payload PRIVATE
    -nostdlib
    -Wl,-shared
    -Wl,--as-needed
    -Wl,-e,zpanxcz_payload_entry
    -Wl,--gc-sections
    -Wl,--build-id=none
    -Wl,-z,max-page-size=4096
    -Wl,-z,notext
    -Wl,--no-undefined
    -Wl,-s
)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "zpanxcz_payload requires clang (musttail is mandatory)")
endif()

# The test target is available in Android builds too if needed, but normally
# built on the host with -DZPANXCZ_HOST_ONLY=ON.
