// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - the specialization interception path.
//
// The wrappers below replace the exported libandroid_runtime JNI entry points
// while a specialization is in flight. They receive every argument untouched
// in a 24-slot argv and forward them verbatim to the original function through
// the inline-hook trampoline, so ABI drift between Android releases only
// affects the slot indices used for *reading* uid / nice_name.
#include <cstddef>
#include <cstdint>

#include <jni.h>

#include "payload.hpp"

#include "zpanxcz/obfuscate.hpp"
#include "zpanxcz/policy.hpp"
#include "zpanxcz/syscall.hpp"

namespace zpanxcz::payload {
namespace {

constexpr size_t kNameCap = 160;

// Slot layout of the JNI arguments per entry point. Only uid/gid/se_info/
// nice_name and is_child_zygote are interpreted by ZPanxcz itself; the rest is
// forwarded to modules through AppSpecializeArgs. Android has kept the leading
// slots stable; -1 means "not present in this function".
struct AppLayout {
    int uid, gid, gids, runtime_flags, rlimits, mount_external, se_info, nice_name;
    int instruction_set, app_data_dir;
    int fds_to_ignore, is_child_zygote, is_top_app;
    int pkg_data_list, whitelisted_data_list;
    int mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides;
};

// com_android_internal_os_Zygote_nativeForkAndSpecialize (Android 10..16)
constexpr AppLayout kForkLayout = {
    2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 11, 12, 15, 16, 17, 18, 19, 20,
};
// ..._nativeSpecializeAppProcess (USAP workers, Android 10..16)
constexpr AppLayout kUspLayout = {
    2, 3, 4, 5, 6, -1, 8, 9, -1, -1, -1, 7, 10, 11, 12, 13, 14, 15,
};

const AppLayout& layout_for(JniKind kind) {
    return kind == JniKind::SpecializeAppProcess ? kUspLayout : kForkLayout;
}

constexpr int kServerUidSlot = 2;
constexpr int kServerGidSlot = 3;
constexpr int kServerGidsSlot = 4;
constexpr int kServerRuntimeFlagsSlot = 5;
constexpr int kServerRlimitsSlot = 6;
constexpr int kServerPermCapsSlot = 7;
constexpr int kServerEffCapsSlot = 8;

inline uint64_t slot(const JniArgv& a, int idx) {
    return idx >= 0 && idx < static_cast<int>(kJniSlots) ? a.v[idx] : 0;
}
inline void set_slot(JniArgv& a, int idx, uint64_t value) {
    if (idx >= 0 && idx < static_cast<int>(kJniSlots)) a.v[idx] = value;
}

JNIEnv* env_of(const JniArgv& a) { return reinterpret_cast<JNIEnv*>(a.v[0]); }

bool read_jstring(JNIEnv* env, jstring js, char* out, size_t cap) {
    out[0] = '\0';
    if (env == nullptr || js == nullptr) return false;
    const char* s = env->GetStringUTFChars(js, nullptr);
    if (s == nullptr) return false;
    size_t i = 0;
    for (; s[i] != '\0' && i + 1 < cap; i++) out[i] = s[i];
    out[i] = '\0';
    env->ReleaseStringUTFChars(js, s);
    return i > 0;
}

uint32_t uid_of(JniKind kind, const JniArgv& a) {
    if (kind == JniKind::ForkSystemServer) {
        return static_cast<uint32_t>(static_cast<int32_t>(a.v[kServerUidSlot]));
    }
    return static_cast<uint32_t>(static_cast<int32_t>(a.v[layout_for(kind).uid]));
}

void build_app_args(JniKind kind, JniArgv& a, zapi::AppArgsStorage& s, zapi::AppArgsView& v) {
    const AppLayout& L = layout_for(kind);
    s = {};
    s.uid = static_cast<jint>(slot(a, L.uid));
    s.gid = static_cast<jint>(slot(a, L.gid));
    s.gids = reinterpret_cast<jintArray>(slot(a, L.gids));
    s.runtime_flags = static_cast<jint>(slot(a, L.runtime_flags));
    s.rlimits = reinterpret_cast<jobjectArray>(slot(a, L.rlimits));
    s.mount_external = static_cast<jint>(slot(a, L.mount_external));
    s.se_info = reinterpret_cast<jstring>(slot(a, L.se_info));
    s.nice_name = reinterpret_cast<jstring>(slot(a, L.nice_name));
    s.instruction_set = reinterpret_cast<jstring>(slot(a, L.instruction_set));
    s.app_data_dir = reinterpret_cast<jstring>(slot(a, L.app_data_dir));
    s.fds_to_ignore = reinterpret_cast<jintArray>(slot(a, L.fds_to_ignore));
    s.is_child_zygote = static_cast<jboolean>(slot(a, L.is_child_zygote));
    s.is_top_app = static_cast<jboolean>(slot(a, L.is_top_app));
    s.pkg_data_info_list = reinterpret_cast<jobjectArray>(slot(a, L.pkg_data_list));
    s.whitelisted_data_info_list =
        reinterpret_cast<jobjectArray>(slot(a, L.whitelisted_data_list));
    s.mount_data_dirs = static_cast<jboolean>(slot(a, L.mount_data_dirs));
    s.mount_storage_dirs = static_cast<jboolean>(slot(a, L.mount_storage_dirs));
    s.mount_sysprop_overrides = static_cast<jboolean>(slot(a, L.mount_sysprop_overrides));

    v.uid = &s.uid;
    v.gid = &s.gid;
    v.gids = &s.gids;
    v.runtime_flags = &s.runtime_flags;
    v.rlimits = &s.rlimits;
    v.mount_external = &s.mount_external;
    v.se_info = &s.se_info;
    v.nice_name = &s.nice_name;
    v.instruction_set = &s.instruction_set;
    v.app_data_dir = &s.app_data_dir;
    v.fds_to_ignore = L.fds_to_ignore >= 0 ? &s.fds_to_ignore : nullptr;
    v.is_child_zygote = L.is_child_zygote >= 0 ? &s.is_child_zygote : nullptr;
    v.is_top_app = L.is_top_app >= 0 ? &s.is_top_app : nullptr;
    v.pkg_data_info_list = L.pkg_data_list >= 0 ? &s.pkg_data_info_list : nullptr;
    v.whitelisted_data_info_list =
        L.whitelisted_data_list >= 0 ? &s.whitelisted_data_info_list : nullptr;
    v.mount_data_dirs = L.mount_data_dirs >= 0 ? &s.mount_data_dirs : nullptr;
    v.mount_storage_dirs = L.mount_storage_dirs >= 0 ? &s.mount_storage_dirs : nullptr;
    v.mount_sysprop_overrides =
        L.mount_sysprop_overrides >= 0 ? &s.mount_sysprop_overrides : nullptr;
}

void writeback_app_args(JniKind kind, JniArgv& a, const zapi::AppArgsStorage& s) {
    const AppLayout& L = layout_for(kind);
    set_slot(a, L.uid, static_cast<uint64_t>(static_cast<uint32_t>(s.uid)));
    set_slot(a, L.gid, static_cast<uint64_t>(static_cast<uint32_t>(s.gid)));
    set_slot(a, L.gids, reinterpret_cast<uint64_t>(s.gids));
    set_slot(a, L.runtime_flags, static_cast<uint64_t>(static_cast<uint32_t>(s.runtime_flags)));
    set_slot(a, L.rlimits, reinterpret_cast<uint64_t>(s.rlimits));
    set_slot(a, L.mount_external, static_cast<uint64_t>(static_cast<uint32_t>(s.mount_external)));
    set_slot(a, L.se_info, reinterpret_cast<uint64_t>(s.se_info));
    set_slot(a, L.nice_name, reinterpret_cast<uint64_t>(s.nice_name));
    set_slot(a, L.instruction_set, reinterpret_cast<uint64_t>(s.instruction_set));
    set_slot(a, L.app_data_dir, reinterpret_cast<uint64_t>(s.app_data_dir));
}

uint64_t handle_keep_app(JniKind kind, JniArgv& a, bool is_child_zygote) {
    JNIEnv* env = env_of(a);
    zapi::AppArgsStorage s;
    zapi::AppArgsView v;
    build_app_args(kind, a, s, v);

    if (g.cfg->header.module_count > 0) {
        load_modules_for_process(env);
        dispatch_pre_app(env, v);
        writeback_app_args(kind, a, s);
    }

    // Original runs; its internal fork() observes the cached 0 via the GOT hook.
    uint64_t r = call_jni(g.orig[static_cast<uint32_t>(kind)], a);
    g.fork_result = kNoCachedFork;

    // The fork hook is only needed while the original function is on the stack
    // of a one-shot app process; child zygotes keep it because they will fork
    // again and their children must be routed through the same policy.
    if (g.fork_hooked && !is_child_zygote) g.fork_hook.restore();

    if (g.cfg->header.module_count > 0) {
        dispatch_post_app(env, v);
        unload_modules_marked();
    }
    return r;
}

uint64_t handle_keep_server(JniArgv& a) {
    JNIEnv* env = env_of(a);
    zapi::ServerArgsView v{};
    jint uid = static_cast<jint>(a.v[kServerUidSlot]);
    jint gid = static_cast<jint>(a.v[kServerGidSlot]);
    jintArray gids = reinterpret_cast<jintArray>(a.v[kServerGidsSlot]);
    jint runtime_flags = static_cast<jint>(a.v[kServerRuntimeFlagsSlot]);
    jlong permitted = static_cast<jlong>(a.v[kServerPermCapsSlot]);
    jlong effective = static_cast<jlong>(a.v[kServerEffCapsSlot]);
    v.uid = &uid;
    v.gid = &gid;
    v.gids = &gids;
    v.runtime_flags = &runtime_flags;
    v.permitted_capabilities = &permitted;
    v.effective_capabilities = &effective;

    if (g.cfg->header.module_count > 0) {
        load_modules_for_process(env);
        dispatch_pre_server(env, v);
    }
    uint64_t r = call_jni(g.orig[static_cast<uint32_t>(JniKind::ForkSystemServer)], a);
    g.fork_result = kNoCachedFork;
    if (g.fork_hooked) g.fork_hook.restore();
    if (g.cfg->header.module_count > 0) {
        dispatch_post_server(env, v);
        unload_modules_marked();
    }
    return r;
}

} // namespace

// Decides the fate of the calling process. Returns {retval, true} only in the
// specialization child of a non-target process; the wrapper then tail-calls
// evict_and_return().
HandleResult handle_jni(JniKind kind, JniArgv& a) {
    // Zygote-side sanity: only a process that came through our wrapper with a
    // valid payload may do anything.
    if (!g.initialized) {
        return {call_jni(g.orig[static_cast<uint32_t>(kind)], a), false};
    }

    const bool is_server = kind == JniKind::ForkSystemServer;
    JNIEnv* env = env_of(a);
    const uint32_t uid = uid_of(kind, a);

    char name[kNameCap];
    if (is_server) {
        ZP_OBF(kServerName, "system_server", 0x3B21u);
        ScopedString kServerS(kServerName);
        size_t i = 0;
        for (; i + 1 < kNameCap && kServerS.c_str()[i] != '\0'; i++) name[i] = kServerS.c_str()[i];
        name[i] = '\0';
    } else {
        jstring nice = reinterpret_cast<jstring>(slot(a, layout_for(kind).nice_name));
        if (!read_jstring(env, nice, name, sizeof(name))) name[0] = '\0';
    }

    // Policy decision. Default-deny: unknown config, unknown process and
    // malformed input all take the evict path.
    const Decision d = evaluate(g.cfg, uid, name, name, is_server);

    const bool needs_prefork = (kind != JniKind::SpecializeAppProcess);
    if (needs_prefork) {
        const int pid = real_fork_impl();
        if (pid > 0) {
            // Zygote after pre-fork. Let the original function run its parent
            // branch: its fork() returns the cached pid and it returns to ART.
            g.fork_bypass = false;
            g.fork_result = pid;
            uint64_t r = call_jni(g.orig[static_cast<uint32_t>(kind)], a);
            g.fork_result = kNoCachedFork;
            return {r, false};
        }
        // Pre-forked child: still root, still in the zygote domain, not yet
        // specialized. This is the only point where mount namespace changes
        // and module loading are allowed to happen.
        g.fork_bypass = false;
        g.fork_result = 0;
    }

    if (!d.keep) {
        // ---- Evict path -------------------------------------------------
        // Move into the clean mount namespace *before* the original unshares
        // and bind-mounts app dirs, so the final mountinfo contains none of
        // the ZPanxcz / module / root-manager mounts.
        if (g.clean_mntns_fd >= 0) raw::setns(g.clean_mntns_fd, 0 /* CLONE_NEWNS */);
        uint64_t r = call_jni(g.orig[static_cast<uint32_t>(kind)], a);
        g.fork_result = kNoCachedFork;
        return {r, true}; // wrapper: restore hooks, erase payload, return to ART
    }

    // ---- Keep path ------------------------------------------------------
    if (is_server) return {handle_keep_server(a), false};

    const bool is_child_zygote = slot(a, layout_for(kind).is_child_zygote) != 0;
    return {handle_keep_app(kind, a, is_child_zygote), false};
}

} // namespace zpanxcz::payload

// The original functions return 0 (app) or the child pid (zygote). Capture the
// real return value for the evict path by re-reading the JNI return slot in
// the wrappers below.
extern "C" uint64_t zp_wrap_fork_and_specialize(ZP_JNI_PARAM_LIST);
extern "C" uint64_t zp_wrap_fork_system_server(ZP_JNI_PARAM_LIST);
extern "C" uint64_t zp_wrap_specialize_app_process(ZP_JNI_PARAM_LIST);

// Evict path: the wrapper is still a 24-arg function, so the tail call to
// evict_and_return (also 24 args, same return type) is a proper musttail. The
// compiler tears the wrapper frame down and jumps; evict_and_return repeats
// the pattern into the trampoline page.
#define ZP_DEFINE_JNI_WRAPPER(symbol, kind_expr)                                                \
    extern "C" uint64_t symbol(ZP_JNI_PARAM_LIST) {                                             \
        zpanxcz::payload::JniArgv argv = ZP_JNI_ARG_INIT;                                       \
        uintptr_t caller_lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));         \
        zpanxcz::payload::HandleResult r =                                                      \
            zpanxcz::payload::handle_jni(kind_expr, argv);                                      \
        if (!r.evict) return r.ret;                                                             \
        ZP_MUSTTAIL return zpanxcz::payload::evict_and_return(                                  \
            zpanxcz::payload::g.base, zpanxcz::payload::g.size, r.ret, caller_lr, 0, 0, 0, 0,  \
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);                                   \
    }

ZP_DEFINE_JNI_WRAPPER(zp_wrap_fork_and_specialize, zpanxcz::payload::JniKind::ForkAndSpecialize)
ZP_DEFINE_JNI_WRAPPER(zp_wrap_fork_system_server, zpanxcz::payload::JniKind::ForkSystemServer)
ZP_DEFINE_JNI_WRAPPER(zp_wrap_specialize_app_process, zpanxcz::payload::JniKind::SpecializeAppProcess)
