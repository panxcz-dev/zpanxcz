// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - minimal hook primitives.
//
// Two mechanisms, both child-local and both restorable:
//
//   InlineHook - patches the first bytes of an exported JNI function in
//   libandroid_runtime.so. Used for the four Zygote entry points. On AArch64
//   the patch is always 16 bytes (4 whole instructions), so no disassembler is
//   needed. On x86_64 a small length decoder finds a >=14 byte patch window.
//   The text page is MAP_PRIVATE/COW: writing to it only affects this process.
//   Eviction restores the original bytes in the child, so the app's
//   libandroid_runtime text is byte-identical to the clean file afterwards.
//
//   GotHook - rewrites a GOT slot inside libandroid_runtime (fork, unshare,
//   ...). A data-page write, COW, trivially restorable.
//
// All patch pages are made RW during installation and returned to RX, never
// left W+X. Failure to install is fatal for the payload: it must not run
// half-hooked (see entry.cpp).
#pragma once

#include <cstddef>
#include <cstdint>

namespace zpanxcz::hook {

inline constexpr size_t kMaxPatch = 32;

// Size of the absolute-jump patch emitted at the target entry.
inline constexpr size_t kPatchSize =
#if defined(__aarch64__)
    16;
#elif defined(__x86_64__)
    14;
#else
    0;
#endif

// Builds an absolute jump to `to` at `at`. Returns false on unsupported arch.
bool write_abs_jump(void* at, const void* to);

struct InlineHook {
    void* target = nullptr;
    void* replacement = nullptr;
    uint8_t saved[kMaxPatch] = {};
    size_t patch_len = 0;
    uint8_t* trampoline = nullptr; // saved prologue + jump to target+patch_len
    size_t trampoline_len = 0;
    bool installed = false;

    // Installs the hook. On success `trampoline` can be called with the
    // original signature to invoke the unhooked function.
    bool install(void* target, void* replacement);
    // Restores the original prologue bytes in *this* process and frees the
    // trampoline page. Safe to call in a forked child (COW text page).
    bool restore();
    void* original() const { return trampoline; }
};

struct GotHook {
    uintptr_t* slot = nullptr;
    uintptr_t original = 0;
    bool installed = false;

    // `lib` is the load bias of the module owning the GOT slot.
    bool install(uintptr_t lib, const char* symbol, void* replacement);
    // Writes the original pointer back and flushes. Child-local (COW).
    bool restore();
};

// Makes [addr, addr+len) writable for the calling process only.
bool make_writable(void* addr, size_t len);

} // namespace zpanxcz::hook
