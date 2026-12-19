// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - eviction: undo every in-process change and unmap the payload.
//
// The one irreducible residue of in-process self-erasure is that the last
// instructions executing while the payload is munmapped must live somewhere
// else. ZPanxcz uses a single 4 KiB, string-free, anonymous RX page containing
// six instructions:
//
//   aarch64:  mov x9, x2 ; mov x10, x3 ; mov x8, #215 ; svc #0 ; mov x0, x9 ; br x10
//   x86_64:   mov r8, rdx ; mov r9, rcx ; mov eax, 215 ; syscall ; mov rax, r8 ; jmp r9
//
// i.e. munmap(payload, len); return retval to the original JNI caller.
// Everything else the process could observe is restored before that jump:
//   - libandroid_runtime text prologues (COW pages) are byte-identical again
//   - the fork GOT slot points back at libc's fork
//   - the config mapping is gone, the clean-mntns fd is closed
//   - no linker entry, no thread, no signal handler was ever created
#include <cstddef>
#include <cstdint>

#include "payload.hpp"

#include "zpanxcz/syscall.hpp"

namespace zpanxcz::payload {
namespace {

constexpr size_t kStubPage = 4096;

bool emit_stub(uint8_t* p) {
#if defined(__aarch64__)
    // x0 = base, x1 = len, x2 = retval, x3 = caller_lr
    const uint32_t code[] = {
        0xAA0203E9u, // mov x9, x2
        0xAA0303EAu, // mov x10, x3
        0xD2801AE8u, // mov x8, #215 (__NR_munmap)
        0xD4000001u, // svc #0
        0xAA0903E0u, // mov x0, x9
        0xD61F0140u, // br x10
    };
    raw::memcpy(p, code, sizeof(code));
    raw::flush_icache(p, sizeof(code));
    return true;
#elif defined(__x86_64__)
    // rdi = base, rsi = len, rdx = retval, rcx = caller_lr
    static const uint8_t code[] = {
        0x49, 0x89, 0xD0,             // mov r8, rdx
        0x49, 0x89, 0xC9,             // mov r9, rcx
        0xB8, 0xD7, 0x00, 0x00, 0x00, // mov eax, 215
        0x0F, 0x05,                   // syscall      (clobbers rcx, r11)
        0x4C, 0x89, 0xC0,             // mov rax, r8
        0x41, 0xFF, 0xE1,             // jmp r9
    };
    raw::memcpy(p, code, sizeof(code));
    raw::flush_icache(p, sizeof(code));
    return true;
#else
    (void)p;
    return false;
#endif
}

} // namespace

bool prepare_stub() {
    uint8_t* page = static_cast<uint8_t*>(raw::mmap(nullptr, kStubPage, PROT_READ | PROT_WRITE,
                                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (page == MAP_FAILED) return false;
    if (!emit_stub(page)) {
        raw::munmap(page, kStubPage);
        return false;
    }
    if (raw::mprotect(page, kStubPage, PROT_READ | PROT_EXEC) != 0) {
        raw::munmap(page, kStubPage);
        return false;
    }
    // Optional cosmetic step (off by default; see docs/DETECTION_VECTORS.md):
    //   raw::prctl(raw::kPrSetVma, raw::kPrSetVmaAnonName,
    //              reinterpret_cast<unsigned long>(page), kStubPage,
    //              reinterpret_cast<unsigned long>("jit-cache"));
    g.stub_page = page;
    return true;
}

void restore_all_hooks() {
    g.evicting = true;

    // 1. libandroid_runtime GOT: fork -> libc fork.
    if (g.fork_hooked) {
        g.fork_hook.restore();
        g.fork_hooked = false;
    }
    g.fork_result = kNoCachedFork;
    g.fork_bypass = false;

    // 2. libandroid_runtime text: restore displaced prologues in this
    //    process's COW text pages and free trampolines.
    for (uint32_t k = 0; k < static_cast<uint32_t>(JniKind::Count); k++) {
        if (g.jni_hooks[k].installed) g.jni_hooks[k].restore();
        g.orig[k] = nullptr;
    }

    // 3. Configuration and clean mount namespace fd.
    if (g.cfg_map != 0) {
        raw::munmap(reinterpret_cast<void*>(g.cfg_map), g.cfg_map_size);
        g.cfg_map = 0;
        g.cfg = nullptr;
    }
    if (g.clean_mntns_fd >= 0) {
        raw::close(g.clean_mntns_fd);
        g.clean_mntns_fd = -1;
    }
    g.initialized = false;
}

// Reached through a musttail call from the JNI wrapper (same 24-slot
// signature), so this function's own frame is gone before the trampoline runs.
// Slot meaning: a0 = payload base, a1 = payload length, a2 = return value for
// ART, a3 = return address into the original JNI caller.
uint64_t evict_and_return(ZP_JNI_PARAM_LIST) {
    const uintptr_t base = a0;
    const uintptr_t len = a1;
    const uint64_t retval = a2;
    const uintptr_t caller_lr = a3;
    const uintptr_t stub = reinterpret_cast<uintptr_t>(g.stub_page);

    restore_all_hooks();

#if defined(__aarch64__) || defined(__x86_64__)
    if (stub != 0 && base != 0 && len != 0) {
        using StubFn = uint64_t (*)(ZP_JNI_PARAM_LIST);
        StubFn trampoline = reinterpret_cast<StubFn>(stub);
        ZP_MUSTTAIL return trampoline(base, len, retval, caller_lr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                      0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
#endif
    // Unreachable in a correctly built payload; returning would execute
    // unmapped code. Exit instead of crashing in an unknown way.
    raw::exit_group(0);
}

} // namespace zpanxcz::payload
