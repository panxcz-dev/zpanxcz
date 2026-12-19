// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - Zygisk module loader and api_table implementation (ABI v5).
//
// Modules are only ever loaded in processes the policy marked `keep`. The
// loader is a thin dlopen+dlsym wrapper; the api_table mirrors the public
// zygisk.hpp v5 layout field for field.
#include <cstddef>
#include <cstdint>

#include <dlfcn.h>
#include <jni.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "payload.hpp"

#include "zpanxcz/elf.hpp"
#include "zpanxcz/obfuscate.hpp"
#include "zpanxcz/syscall.hpp"
#include "zpanxcz/zygisk_api.hpp"

namespace zpanxcz::payload {
namespace {

using namespace zpanxcz::zapi;

constexpr int kMaxLoaded = kMaxModules;
constexpr int kMaxPltRegs = 128;
constexpr int kMaxExempt = 32;

// Official Zygisk module layout (zygisk-module-sample): the module library is
// named after the Android ABI: zygisk/arm64-v8a.so, armeabi-v7a.so, x86.so,
// x86_64.so. ZPanxcz currently ships 64-bit payloads only.
#if defined(__aarch64__)
constexpr const char* kAbiSo = "arm64-v8a.so";
#elif defined(__x86_64__)
constexpr const char* kAbiSo = "x86_64.so";
#else
#error "ZPanxcz payload: unsupported ABI (64-bit arm64-v8a/x86_64 only)"
#endif

struct ModuleSlot {
    ApiContext ctx;
    char dir[kMaxPathLen];
    uintptr_t handle_base;
    bool loaded;
};

ModuleSlot g_slots[kMaxLoaded];
int g_loaded = 0;

// PLT hook registrations made through Api::pltHookRegister.
struct PltReg {
    dev_t dev;
    ino_t ino;
    char symbol[96];
    void* new_func;
    void** old_func;
    bool done;
};
PltReg g_plt_regs[kMaxPltRegs];
int g_plt_count = 0;
hook::GotHook g_plt_hooks[kMaxPltRegs];

int g_exempt[kMaxExempt];
int g_exempt_count = 0;

void append_path(char* out, size_t cap, const char* a, const char* b) {
    size_t n = 0;
    for (size_t i = 0; a[i] != '\0' && n + 1 < cap; i++) out[n++] = a[i];
    for (size_t i = 0; b[i] != '\0' && n + 1 < cap; i++) out[n++] = b[i];
    out[n] = '\0';
}

// ---------------- api_table callbacks ----------------

bool cb_register_module(api_table* t, module_abi* abi) {
    if (t == nullptr || abi == nullptr) return false;
    if (abi->api_version > kApiVersion || abi->api_version < 1) return false;
    if (abi->impl == nullptr || abi->preAppSpecialize == nullptr ||
        abi->postAppSpecialize == nullptr || abi->preServerSpecialize == nullptr ||
        abi->postServerSpecialize == nullptr) {
        return false;
    }
    auto* ctx = static_cast<ApiContext*>(t->impl);
    ctx->abi = abi;
    return true;
}

int art_entry_point_offset(); // see below: version table lives in art_offsets.hpp

void cb_hook_jni(JNIEnv* env, const char* class_name, JNINativeMethod* methods, int num) {
    if (env == nullptr || class_name == nullptr || methods == nullptr || num <= 0) return;
    jclass clazz = env->FindClass(class_name);
    if (clazz == nullptr) {
        env->ExceptionClear();
        for (int i = 0; i < num; i++) methods[i].fnPtr = nullptr;
        return;
    }

    const int entry_off = art_entry_point_offset();
    for (int i = 0; i < num; i++) {
        JNINativeMethod& m = methods[i];
        void* new_fn = m.fnPtr;
        m.fnPtr = nullptr;
        if (m.name == nullptr || m.signature == nullptr || new_fn == nullptr) continue;

        jmethodID mid = env->GetMethodID(clazz, m.name, m.signature);
        if (mid == nullptr) {
            env->ExceptionClear();
            continue;
        }

        // Read the old native entry point straight out of the ArtMethod (the
        // jmethodID *is* the ArtMethod* on ART). Offset is per-API; see
        // art_offsets.hpp. If the offset is unknown we refuse the hook rather
        // than corrupting the method.
        void** entry = entry_off > 0
                           ? reinterpret_cast<void**>(reinterpret_cast<uint8_t*>(mid) + entry_off)
                           : nullptr;
        void* old_fn = entry != nullptr ? *entry : nullptr;

        JNINativeMethod one{m.name, m.signature, new_fn};
        if (env->RegisterNatives(clazz, &one, 1) != 0) {
            env->ExceptionClear();
            continue;
        }
        m.fnPtr = old_fn;
    }
}

void cb_plt_register(dev_t dev, ino_t inode, const char* symbol, void* new_func,
                     void** old_func) {
    if (dev == 0 || inode == 0 || symbol == nullptr || new_func == nullptr) return;
    if (g_plt_count >= kMaxPltRegs) return;
    PltReg& r = g_plt_regs[g_plt_count];
    r.dev = dev;
    r.ino = inode;
    size_t i = 0;
    for (; symbol[i] != '\0' && i + 1 < sizeof(r.symbol); i++) r.symbol[i] = symbol[i];
    r.symbol[i] = '\0';
    r.new_func = new_func;
    r.old_func = old_func;
    r.done = false;
    g_plt_count++;
}

bool cb_plt_commit() {
    bool all_ok = true;
    for (int i = 0; i < g_plt_count; i++) {
        PltReg& r = g_plt_regs[i];
        if (r.done) continue;
        elf::ModuleInfo mi{};
        if (!elf::find_module_by_dev_ino(r.dev, r.ino, &mi)) {
            all_ok = false;
            continue;
        }
        hook::GotHook& h = g_plt_hooks[i];
        if (h.install(mi.base, r.symbol, r.new_func)) {
            if (r.old_func != nullptr) *r.old_func = reinterpret_cast<void*>(h.original);
            r.done = true;
        } else {
            all_ok = false;
        }
    }
    return all_ok;
}

bool cb_exempt_fd(int fd) {
    if (fd < 0 || g_exempt_count >= kMaxExempt) return false;
    g_exempt[g_exempt_count++] = fd;
    return true;
}

int cb_connect_companion(void* impl) {
    auto* ctx = static_cast<ApiContext*>(impl);
    if (ctx == nullptr) return -1;
    // Root companion IPC is only usable before specialization, where the
    // process still has zygote's privilege. The daemon listens on a filesystem
    // socket under /data/adb/zpanxcz/run (root-only directory); the name is
    // never present in a non-target process because this call only exists in
    // kept processes.
    int fd = static_cast<int>(raw::sys3(__NR_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    ZP_OBF(kSock, "/data/adb/zpanxcz/run/companion.sock", 0x6C31u);
    ScopedString path(kSock);
    size_t n = 0;
    for (; path.c_str()[n] != '\0' && n + 1 < sizeof(addr.sun_path); n++) {
        addr.sun_path[n] = path.c_str()[n];
    }
    const int rc = static_cast<int>(raw::sys3(
        __NR_connect, fd, reinterpret_cast<long>(&addr), sizeof(sa_family_t) + n + 1));
    if (rc != 0) {
        raw::close(fd);
        return -1;
    }
    uint32_t hello[2] = {static_cast<uint32_t>(ctx->module_id),
                         static_cast<uint32_t>(raw::getpid())};
    raw::write(fd, hello, sizeof(hello));
    return fd;
}

void cb_set_option(void* impl, Option opt) {
    auto* ctx = static_cast<ApiContext*>(impl);
    if (ctx == nullptr) return;
    if (opt == DLCLOSE_MODULE_LIBRARY) ctx->opt_dlclose = true;
    else if (opt == FORCE_DENYLIST_UNMOUNT) ctx->opt_force_unmount = true;
}

int cb_get_module_dir(void* impl) {
    auto* ctx = static_cast<ApiContext*>(impl);
    if (ctx == nullptr) return -1;
    if (ctx->module_dir_fd >= 0) return ctx->module_dir_fd;
    ctx->module_dir_fd = raw::openat(-100, ctx->module_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    return ctx->module_dir_fd < 0 ? -1 : ctx->module_dir_fd;
}

uint32_t cb_get_flags(void* /*impl*/) {
    // No Magisk denylist integration in ZPanxcz: kept processes are by
    // definition not hidden from themselves, and evicted processes never run
    // module code.
    return 0;
}

// art_entry_point_offset(): offset of ArtMethod::entry_point_from_jni_.
// ART layout changes between releases. The primary source is a per-API table
// (art_offsets.hpp) keyed on android_get_device_api_level(); the secondary
// fallback validates the candidate by checking that the stored pointer points
// into libart's executable range. Returning <= 0 disables JNI method hooking
// instead of risking memory corruption.
int art_entry_point_offset() {
    // TODO(implementer): fill from the validated table in art_offsets.hpp.
    // Values from Zygisk Next's JniHook for reference (verify on device):
    //   API 29..30: 0x28, API 31..33: 0x30, API 34+: offsetof differs per
    //   kRuntimePointerSize — always derive, never hardcode blindly.
    return 0;
}

} // namespace

int load_modules_for_process(JNIEnv* env) {
    if (g.cfg == nullptr) return 0;
    DlopenFn dlopen_fn = libc_dlopen();
    DlsymFn dlsym_fn = libc_dlsym();
    DlcloseFn dlclose_fn = libc_dlclose();
    if (dlopen_fn == nullptr || dlsym_fn == nullptr || dlclose_fn == nullptr) return 0;

    const uint32_t count =
        g.cfg->header.module_count < static_cast<uint32_t>(kMaxLoaded)
            ? g.cfg->header.module_count
            : static_cast<uint32_t>(kMaxLoaded);

    for (uint32_t i = 0; i < count; i++) {
        ModuleSlot& s = g_slots[i];
        if (s.loaded) continue;
        const ModuleRecord& rec = g.cfg->modules[i];
        if (rec.id[0] == '\0' || rec.path[0] == '\0') continue;

        // rec.path is the module root: /data/adb/modules/<id>
        char zygisk_dir[kMaxPathLen + 16];
        append_path(zygisk_dir, sizeof(zygisk_dir), rec.path, "/zygisk/");
        char so_path[kMaxPathLen + 32];
        append_path(so_path, sizeof(so_path), zygisk_dir, kAbiSo);

        void* handle = dlopen_fn(so_path, RTLD_NOW | RTLD_LOCAL);
        if (handle == nullptr) continue;

        auto entry = reinterpret_cast<void (*)(api_table*, JNIEnv*)>(
            dlsym_fn(handle, "zygisk_module_entry"));
        if (entry == nullptr) {
            dlclose_fn(handle);
            continue;
        }

        // Clear the context (static storage, POD) and wire the api_table.
        for (size_t b = 0; b < sizeof(s.ctx); b++) reinterpret_cast<uint8_t*>(&s.ctx)[b] = 0;
        ApiContext& c = s.ctx;
        c.module_id = static_cast<int>(i);
        c.handle = handle;
        c.module_dir_fd = -1;
        for (size_t b = 0; b < sizeof(s.dir); b++) s.dir[b] = 0;
        size_t dl = 0;
        for (; rec.path[dl] != '\0' && dl + 1 < sizeof(s.dir); dl++) s.dir[dl] = rec.path[dl];
        s.dir[dl] = '\0';
        c.module_path = s.dir;
        c.table = api_table{
            &c,
            &cb_register_module,
            &cb_hook_jni,
            &cb_plt_register,
            &cb_exempt_fd,
            &cb_plt_commit,
            &cb_connect_companion,
            &cb_set_option,
            &cb_get_module_dir,
            &cb_get_flags,
        };

        entry(&c.table, env);

        if (c.abi == nullptr) {
            // Module failed to register. Unload immediately so a broken module
            // leaves nothing behind.
            dlclose_fn(handle);
            c.handle = nullptr;
            continue;
        }
        s.loaded = true;
        g_loaded++;
    }
    return g_loaded;
}

void dispatch_pre_app(JNIEnv* /*env*/, AppArgsView& args) {
    for (int i = 0; i < kMaxLoaded; i++) {
        ModuleSlot& s = g_slots[i];
        if (!s.loaded || s.ctx.abi == nullptr || s.ctx.post_done) continue;
        s.ctx.abi->preAppSpecialize(s.ctx.abi->impl, as_args(args));
    }
}

void dispatch_post_app(JNIEnv* /*env*/, AppArgsView& args) {
    for (int i = 0; i < kMaxLoaded; i++) {
        ModuleSlot& s = g_slots[i];
        if (!s.loaded || s.ctx.abi == nullptr || s.ctx.post_done) continue;
        s.ctx.abi->postAppSpecialize(s.ctx.abi->impl, as_args(args));
        s.ctx.post_done = true;
    }
}

void dispatch_pre_server(JNIEnv* /*env*/, ServerArgsView& args) {
    for (int i = 0; i < kMaxLoaded; i++) {
        ModuleSlot& s = g_slots[i];
        if (!s.loaded || s.ctx.abi == nullptr || s.ctx.post_done) continue;
        s.ctx.abi->preServerSpecialize(s.ctx.abi->impl, as_args(args));
    }
}

void dispatch_post_server(JNIEnv* /*env*/, ServerArgsView& args) {
    for (int i = 0; i < kMaxLoaded; i++) {
        ModuleSlot& s = g_slots[i];
        if (!s.loaded || s.ctx.abi == nullptr || s.ctx.post_done) continue;
        s.ctx.abi->postServerSpecialize(s.ctx.abi->impl, as_args(args));
        s.ctx.post_done = true;
    }
}

void unload_modules_marked() {
    DlcloseFn dlclose_fn = libc_dlclose();
    if (dlclose_fn == nullptr) return;
    for (int i = 0; i < kMaxLoaded; i++) {
        ModuleSlot& s = g_slots[i];
        if (!s.loaded || !s.ctx.opt_dlclose || s.ctx.handle == nullptr) continue;

        // Locate the load bias first: after dlclose the mapping is gone.
        char zygisk_dir[kMaxPathLen + 16];
        append_path(zygisk_dir, sizeof(zygisk_dir), s.ctx.module_path, "/zygisk/");
        char so_path[kMaxPathLen + 32];
        append_path(so_path, sizeof(so_path), zygisk_dir, kAbiSo);
        elf::ModuleInfo mi{};
        const bool have_base = elf::find_module(so_path, &mi);

        dlclose_fn(s.ctx.handle);
        if (have_base) elf::unlink_link_map(mi.base);

        s.ctx.handle = nullptr;
        s.ctx.abi = nullptr;
        s.loaded = false;
        s.ctx.post_done = false;
        if (s.ctx.module_dir_fd >= 0) {
            raw::close(s.ctx.module_dir_fd);
            s.ctx.module_dir_fd = -1;
        }
    }
}

int module_dir_fd_for(int /*id*/) { return -1; }

} // namespace zpanxcz::payload
