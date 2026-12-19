// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - payload entry point, executed inside zygote right after injection.
//
// Invoked by the injector with x0 = payload mapping base, x1 = mapping length.
// The injector has already: stopped the main thread, reserved [base, base+size)
// at an arbitrary address, written the blob, made it RX, and redirected the
// thread to this symbol. No linker, no libc, no thread, no TLS.
#include <cstddef>
#include <cstdint>

#include "payload.hpp"

#include "zpanxcz/config.hpp"
#include "zpanxcz/elf.hpp"
#include "zpanxcz/obfuscate.hpp"
#include "zpanxcz/syscall.hpp"

extern "C" uint64_t zp_wrap_fork_and_specialize(ZP_JNI_PARAM_LIST);
extern "C" uint64_t zp_wrap_fork_system_server(ZP_JNI_PARAM_LIST);
extern "C" uint64_t zp_wrap_specialize_app_process(ZP_JNI_PARAM_LIST);
extern "C" int zp_fork_stub();

namespace zpanxcz::payload {

State g;

namespace {

constexpr int kAtFdcwd = -100;
constexpr uint32_t kNumKinds = static_cast<uint32_t>(JniKind::Count);

// "/proc/<pid>/ns/mnt"
int open_mntns(int pid) {
    char path[48];
    const char prefix[] = "/proc/";
    size_t n = 0;
    for (size_t i = 0; i < sizeof(prefix) - 1; i++) path[n++] = prefix[i];
    char digits[12];
    int d = 0;
    unsigned v = pid < 0 ? 0u : static_cast<unsigned>(pid);
    do {
        digits[d++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v != 0);
    while (d > 0) path[n++] = digits[--d];
    const char suffix[] = "/ns/mnt";
    for (size_t i = 0; i < sizeof(suffix); i++) path[n++] = suffix[i]; // includes '\0'
    return raw::openat(kAtFdcwd, path, O_RDONLY | O_CLOEXEC, 0);
}

void restore_partial() {
    for (uint32_t k = 0; k < kNumKinds; k++) {
        if (g.jni_hooks[k].installed) g.jni_hooks[k].restore();
    }
    if (g.fork_hooked) {
        g.fork_hook.restore();
        g.fork_hooked = false;
    }
    if (g.cfg_map != 0) {
        raw::munmap(reinterpret_cast<void*>(g.cfg_map), g.cfg_map_size);
        g.cfg_map = 0;
        g.cfg = nullptr;
    }
    if (g.stub_page != nullptr) {
        raw::munmap(g.stub_page, 4096);
        g.stub_page = nullptr;
    }
    if (g.clean_mntns_fd >= 0) {
        raw::close(g.clean_mntns_fd);
        g.clean_mntns_fd = -1;
    }
}

bool map_config() {
    ZP_OBF(kPath, "/data/adb/zpanxcz/run/config.bin", 0x51A1u);
    ScopedString path(kPath);
    int fd = raw::openat(kAtFdcwd, path.c_str(), O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return false;
    const size_t len = sizeof(ConfigImage);
    void* m = raw::mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
    raw::close(fd);
    if (m == MAP_FAILED) return false;
    g.cfg_map = reinterpret_cast<uintptr_t>(m);
    g.cfg_map_size = len;
    g.cfg = static_cast<const ConfigImage*>(m);
    if (!config_is_valid(g.cfg)) {
        raw::munmap(m, len);
        g.cfg_map = 0;
        g.cfg = nullptr;
        return false;
    }
    return true;
}

template <size_t N, uint32_t Seed>
bool lookup_rt_symbol(const ObfString<N, Seed>& obf, void** out) {
    ScopedString<N, Seed> sc(obf);
    void* t = elf::lookup_symbol(g.lib_runtime, sc.c_str());
    if (t == nullptr) return false;
    *out = t;
    return true;
}

} // namespace

// fn pointers used by module.cpp (resolved lazily through libc's dynsym)
int real_fork_impl() {
    static ForkFn fn = nullptr;
    if (fn == nullptr) {
        fn = reinterpret_cast<ForkFn>(elf::lookup_symbol(g.lib_libc, "fork"));
    }
    return fn != nullptr ? fn() : -1;
}
DlopenFn libc_dlopen() {
    static DlopenFn fn = nullptr;
    if (fn == nullptr) fn = reinterpret_cast<DlopenFn>(elf::lookup_symbol(g.lib_libc, "dlopen"));
    return fn;
}
DlsymFn libc_dlsym() {
    static DlsymFn fn = nullptr;
    if (fn == nullptr) fn = reinterpret_cast<DlsymFn>(elf::lookup_symbol(g.lib_libc, "dlsym"));
    return fn;
}
DlcloseFn libc_dlclose() {
    static DlcloseFn fn = nullptr;
    if (fn == nullptr) fn = reinterpret_cast<DlcloseFn>(elf::lookup_symbol(g.lib_libc, "dlclose"));
    return fn;
}

} // namespace zpanxcz::payload

using namespace zpanxcz;
using namespace zpanxcz::payload;

extern "C" int zp_fork_stub() {
    // Cached pre-fork: inside a wrapped specialization the original JNI
    // function's internal fork() must observe the already-forked result.
    if (g.fork_bypass || g.fork_result == kNoCachedFork) return real_fork_impl();
    return g.fork_result;
}

extern "C" [[gnu::visibility("default")]] void zpanxcz_payload_entry(uintptr_t base, size_t size) {
    if (g.initialized) return;
    g.base = base;
    g.size = size;

    // 1. Self-relocate. The image is linked at vaddr 0 with only
    //    R_*_RELATIVE relocations (no imports, no PLT/GOT).
    if (!elf::apply_relative_relocations(base)) return;

    // 2. Locate libandroid_runtime.so and libc.so through /proc/self/maps.
    elf::ModuleInfo rt{};
    elf::ModuleInfo libc{};
    if (!elf::find_module("libandroid_runtime.so", &rt)) return;
    if (!elf::find_module("libc.so", &libc)) return;
    g.lib_runtime = rt.base;
    g.lib_libc = libc.base;

    // 3. Configuration must be present and valid, otherwise fail closed:
    //    no hooks are installed, nothing is loaded, nothing is visible.
    if (!map_config()) return;

    // 4. Clean mount namespace fd (optional; -1 disables the setns step).
    if (g.cfg->header.mntns_pid != 0) {
        g.clean_mntns_fd = open_mntns(static_cast<int>(g.cfg->header.mntns_pid));
    }

    // 5. Eviction trampoline page. Separate 4 KiB RX mapping; this is the only
    //    mapping that survives eviction in a non-target process.
    if (!prepare_stub()) {
        restore_partial();
        return;
    }

    // 6. Inline-hook the three Zygote JNI entry points. Names are decoded on
    //    the stack so they do not appear in .rodata.
    ZP_OBF(kForkAndSpec, "com_android_internal_os_Zygote_nativeForkAndSpecialize", 0x77C1u);
    ZP_OBF(kForkServer, "com_android_internal_os_Zygote_nativeForkSystemServer", 0x77C2u);
    ZP_OBF(kSpecApp, "com_android_internal_os_Zygote_nativeSpecializeAppProcess", 0x77C3u);

    void* targets[kNumKinds] = {};
    if (!lookup_rt_symbol(kForkAndSpec, &targets[0]) ||
        !lookup_rt_symbol(kForkServer, &targets[1]) ||
        !lookup_rt_symbol(kSpecApp, &targets[2])) {
        restore_partial();
        return;
    }

    void* replacements[kNumKinds] = {
        reinterpret_cast<void*>(&zp_wrap_fork_and_specialize),
        reinterpret_cast<void*>(&zp_wrap_fork_system_server),
        reinterpret_cast<void*>(&zp_wrap_specialize_app_process),
    };

    for (uint32_t k = 0; k < kNumKinds; k++) {
        if (!g.jni_hooks[k].install(targets[k], replacements[k])) {
            restore_partial();
            return;
        }
        g.orig[k] = reinterpret_cast<JniFn>(g.jni_hooks[k].original());
    }

    // 7. fork() GOT hook inside libandroid_runtime. Used only while a wrapped
    //    specialization is in flight; restored in every child before returning
    //    to ART (the zygote copy keeps it).
    ZP_OBF(kFork, "fork", 0x3F11u);
    ScopedString kForkS(kFork);
    if (!g.fork_hook.install(g.lib_runtime, kForkS.c_str(), reinterpret_cast<void*>(&zp_fork_stub))) {
        restore_partial();
        return;
    }
    g.fork_hooked = true;
    g.fork_result = kNoCachedFork;
    g.fork_bypass = false;
    g.initialized = true;
}
