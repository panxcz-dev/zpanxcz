// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - Zygisk module ABI (implementation side).
//
// Layout mirrors the public zygisk.hpp shipped with Magisk / Zygisk Next
// (ZYGISK_API_VERSION 5, 0BSD header by John Wu). Module authors compile
// against that header unchanged; the only connection between their .so and
// ZPanxcz is the `zygisk_module_entry(api_table*, JNIEnv*)` symbol and the
// api_table layout below. Do not reorder fields.
#pragma once

#include <cstdint>

#include <sys/types.h>

#include <jni.h>

namespace zpanxcz::zapi {

inline constexpr long kApiVersion = 5;

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

enum StateFlag : uint32_t {
    PROCESS_GRANTED_ROOT = 1u << 0,
    PROCESS_ON_DENYLIST = 1u << 1,
};

class ModuleBase;

struct AppSpecializeArgs {
    jint& uid;
    jint& gid;
    jintArray& gids;
    jint& runtime_flags;
    jobjectArray& rlimits;
    jint& mount_external;
    jstring& se_info;
    jstring& nice_name;
    jstring& instruction_set;
    jstring& app_data_dir;

    jintArray* const fds_to_ignore;
    jboolean* const is_child_zygote;
    jboolean* const is_top_app;
    jobjectArray* const pkg_data_info_list;
    jobjectArray* const whitelisted_data_info_list;
    jboolean* const mount_data_dirs;
    jboolean* const mount_storage_dirs;
    jboolean* const mount_sysprop_overrides;

    AppSpecializeArgs() = delete;
};

struct ServerSpecializeArgs {
    jint& uid;
    jint& gid;
    jintArray& gids;
    jint& runtime_flags;
    jlong& permitted_capabilities;
    jlong& effective_capabilities;
    ServerSpecializeArgs() = delete;
};

// Module-side callback table, built by the module's zygisk.hpp.
struct module_abi {
    long api_version;
    ModuleBase* impl;
    void (*preAppSpecialize)(ModuleBase*, AppSpecializeArgs*);
    void (*postAppSpecialize)(ModuleBase*, const AppSpecializeArgs*);
    void (*preServerSpecialize)(ModuleBase*, ServerSpecializeArgs*);
    void (*postServerSpecialize)(ModuleBase*, const ServerSpecializeArgs*);
};

// Function table handed to zygisk_module_entry(). Field order is the ABI.
struct api_table {
    void* impl; // per-module ApiContext*
    bool (*registerModule)(api_table*, module_abi*);
    void (*hookJniNativeMethods)(JNIEnv*, const char*, JNINativeMethod*, int);
    void (*pltHookRegister)(dev_t, ino_t, const char*, void*, void**);
    bool (*exemptFd)(int);
    bool (*pltHookCommit)();
    int (*connectCompanion)(void*);
    void (*setOption)(void*, Option);
    int (*getModuleDir)(void*);
    uint32_t (*getFlags)(void*);
};

// Synchronous bridge: the payload swaps our table pointer in while the module
// is being dispatched. We build an api_table per process, not per module,
// because every callback receives `impl` to find its own state.
struct ApiContext {
    api_table table;      // handed to the module's entry
    module_abi* abi;      // registered module
    void* handle;         // dlopen handle
    int module_id;
    const char* module_path;
    int module_dir_fd;    // -1 unless requested via getModuleDir()
    bool opt_dlclose;
    bool opt_force_unmount;
    bool post_done;
};

struct AppArgsStorage {
    jint uid;
    jint gid;
    jintArray gids;
    jint runtime_flags;
    jobjectArray rlimits;
    jint mount_external;
    jstring se_info;
    jstring nice_name;
    jstring instruction_set;
    jstring app_data_dir;
    jintArray fds_to_ignore;
    jboolean is_child_zygote;
    jboolean is_top_app;
    jobjectArray pkg_data_info_list;
    jobjectArray whitelisted_data_info_list;
    jboolean mount_data_dirs;
    jboolean mount_storage_dirs;
    jboolean mount_sysprop_overrides;
};

// Pointer view that is layout-compatible with zygisk::AppSpecializeArgs:
// C++ references are pointers in the Itanium ABI, and the optional members of
// the public struct are plain pointers (null when the Android version does not
// pass that argument). Built from AppArgsStorage; after the callback returns,
// the caller reads the possibly modified values back out of the storage.
struct AppArgsView {
    jint* uid;
    jint* gid;
    jintArray* gids;
    jint* runtime_flags;
    jobjectArray* rlimits;
    jint* mount_external;
    jstring* se_info;
    jstring* nice_name;
    jstring* instruction_set;
    jstring* app_data_dir;
    jintArray* fds_to_ignore;
    jboolean* is_child_zygote;
    jboolean* is_top_app;
    jobjectArray* pkg_data_info_list;
    jobjectArray* whitelisted_data_info_list;
    jboolean* mount_data_dirs;
    jboolean* mount_storage_dirs;
    jboolean* mount_sysprop_overrides;
};

inline AppSpecializeArgs* as_args(AppArgsView& v) {
    return reinterpret_cast<AppSpecializeArgs*>(&v);
}

// ServerSpecializeArgs is four jint/jlong references; same pointer lowering.
struct ServerArgsView {
    jint* uid;
    jint* gid;
    jintArray* gids;
    jint* runtime_flags;
    jlong* permitted_capabilities;
    jlong* effective_capabilities;
};

inline ServerSpecializeArgs* as_args(ServerArgsView& v) {
    return reinterpret_cast<ServerSpecializeArgs*>(&v);
}

} // namespace zpanxcz::zapi
