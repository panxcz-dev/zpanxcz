// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - payload internal declarations.
//
// The payload (`libzpanxcz.so`, linked -nostdlib, manually mapped by the
// injector) lives in zygote and, transiently, in every zygote child. Its only
// job is to route process specialization:
//
//   zygote child ──► jni wrapper ──► policy ──► Keep: modules + call original
//                                              └► Evict: clean ns + call original
//                                                        + restore hooks + erase
//
// Nothing here allocates, spawns threads or logs in a non-target process.
#pragma once

#include <cstddef>
#include <cstdint>

#include <jni.h>

#include "zpanxcz/config.hpp"
#include "zpanxcz/hook.hpp"
#include "zpanxcz/zygisk_api.hpp"

// Guaranteed tail call: the wrapper frame must be gone before the payload is
// munmapped, otherwise the final trampoline would return into unmapped code.
#if defined(__clang__)
#define ZP_MUSTTAIL [[clang::musttail]]
#elif defined(ZPANXCZ_PAYLOAD)
#error "ZPanxcz payload must be built with clang (musttail is required)"
#else
// Host syntax-check only (the real payload target always defines
// ZPANXCZ_PAYLOAD and therefore requires clang).
#define ZP_MUSTTAIL
#endif

namespace zpanxcz::payload {

// JNI entry points we inline-hook in libandroid_runtime.so. All three are
// exported JNI symbols (stable names across Android 10..17), so symbol lookup
// needs no signature scanning:
//   com_android_internal_os_Zygote_nativeForkAndSpecialize
//   com_android_internal_os_Zygote_nativeForkSystemServer
//   com_android_internal_os_Zygote_nativeSpecializeAppProcess   (USAP)
enum class JniKind : uint32_t {
    ForkAndSpecialize = 0,
    ForkSystemServer = 1,
    SpecializeAppProcess = 2,
    Count = 3,
};

// All JNI arguments are forwarded untouched through a 24-slot argv. Android
// adds trailing parameters over releases; passing pointer-sized slots is ABI
// safe for every integral/pointer/reference argument and lets the wrapper stay
// stable. Slot meaning per kind is decoded in jni_hooks.cpp.
inline constexpr uint32_t kJniSlots = 24;

struct JniArgv {
    uint64_t v[kJniSlots];
};

#define ZP_JNI_PARAM_LIST                                                                      \
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, \
        uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11, uint64_t a12,       \
        uint64_t a13, uint64_t a14, uint64_t a15, uint64_t a16, uint64_t a17, uint64_t a18,    \
        uint64_t a19, uint64_t a20, uint64_t a21, uint64_t a22, uint64_t a23
#define ZP_JNI_ARG_INIT                                                                        \
    {                                                                                          \
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18,   \
            a19, a20, a21, a22, a23                                                            \
    }
#define ZP_JNI_ZEROS                                                                           \
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

using JniFn = uint64_t (*)(ZP_JNI_PARAM_LIST);

inline uint64_t call_jni(JniFn fn, const JniArgv& a) {
    return fn(a.v[0], a.v[1], a.v[2], a.v[3], a.v[4], a.v[5], a.v[6], a.v[7], a.v[8], a.v[9],
              a.v[10], a.v[11], a.v[12], a.v[13], a.v[14], a.v[15], a.v[16], a.v[17], a.v[18],
              a.v[19], a.v[20], a.v[21], a.v[22], a.v[23]);
}

// Everything the payload knows. Plain POD, no constructors, no pointers to
// vtables: keeps the image free of non-relative relocations.
struct State {
    uintptr_t base = 0;       // payload mapping [base, base+size)
    size_t size = 0;
    uintptr_t lib_runtime = 0; // load bias of libandroid_runtime.so
    uintptr_t lib_libc = 0;    // load bias of libc.so

    const ConfigImage* cfg = nullptr;
    uintptr_t cfg_map = 0;
    size_t cfg_map_size = 0;

    hook::InlineHook jni_hooks[static_cast<uint32_t>(JniKind::Count)] = {};
    JniFn orig[static_cast<uint32_t>(JniKind::Count)] = {};
    hook::GotHook fork_hook = {};
    bool fork_hooked = false;
    bool fork_bypass = false; // true: let `fork` through unhooked
    // Cached pre-fork result. kNoCachedFork means "not inside a wrapped
    // specialization, pass fork() through".
    int fork_result = -2147483647 - 1;

    int clean_mntns_fd = -1;

    uint8_t* stub_page = nullptr; // eviction trampoline, separate 4 KiB mapping
    bool initialized = false;
    bool evicting = false;
};

extern State g;

// libc entry points resolved through the in-memory ELF tables (no imports).
using ForkFn = int (*)();
using DlopenFn = void* (*)(const char*, int);
using DlsymFn = void* (*)(void*, const char*);
using DlcloseFn = int (*)(void*);

int real_fork_impl(); // calls libc's real fork() via the resolved pointer
DlopenFn libc_dlopen();
DlsymFn libc_dlsym();
DlcloseFn libc_dlclose();

// entry.cpp
void configure_config_mapping();

// evict.cpp
bool prepare_stub();
// Restores hooks in this process, drops the config mapping and returns. The
// compiler tail-calls `evict_stub`, which munmaps the payload and branches to
// the original JNI caller with `retval`.
uint64_t evict_and_return(ZP_JNI_PARAM_LIST) __attribute__((visibility("hidden")));
void restore_all_hooks();

// module.cpp
int load_modules_for_process(JNIEnv* env);
void dispatch_pre_app(JNIEnv* env, zapi::AppArgsView& args);
void dispatch_post_app(JNIEnv* env, zapi::AppArgsView& args);
void dispatch_pre_server(JNIEnv* env, zapi::ServerArgsView& args);
void dispatch_post_server(JNIEnv* env, zapi::ServerArgsView& args);
void unload_modules_marked();
int module_dir_fd_for(int id);

inline constexpr int kNoCachedFork = -2147483647 - 1;

// jni_hooks.cpp
struct HandleResult {
    uint64_t ret;
    bool evict;
};

} // namespace zpanxcz::payload
