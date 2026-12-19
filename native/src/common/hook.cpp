// SPDX-License-Identifier: GPL-3.0-or-later
#include "zpanxcz/hook.hpp"

#include <cstdint>

#include "zpanxcz/elf.hpp"
#include "zpanxcz/syscall.hpp"

namespace zpanxcz::hook {
namespace {

inline size_t page_size() { return 4096; }
inline uintptr_t page_down(uintptr_t a) { return a & ~static_cast<uintptr_t>(4095); }
inline uintptr_t page_up(uintptr_t a) { return (a + 4095) & ~static_cast<uintptr_t>(4095); }

#if defined(__x86_64__)
// Minimal x86_64 instruction length decoder. Covers the instruction forms that
// appear in function prologues emitted by clang for libandroid_runtime
// (endbr64, push/pop, rex+mov/lea/test/cmp/add/sub, movabs, jmp/call rel32,
// nop, ret). Returns 0 for anything unknown so the caller fails closed instead
// of patching mid-instruction.
size_t x86_insn_len(const uint8_t* p, size_t max) {
    size_t i = 0;
    while (i < max) {
        uint8_t b = p[i];
        if (b == 0x66 || b == 0x67 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65) {
            i++;
            continue;
        }
        break;
    }
    if (i >= max) return 0;

    uint8_t rex = 0;
    if ((p[i] & 0xF0) == 0x40) rex = p[i++];
    if (i >= max) return 0;
    const uint8_t* q = p + i;
    const size_t avail = max - i;
    const uint8_t op = q[0];
    const bool rex_w = (rex & 0x08) != 0;

    auto modrm_len = [](const uint8_t* m, size_t n) -> size_t {
        if (n < 1) return 0;
        size_t used = 1;
        uint8_t mod = m[0] >> 6;
        uint8_t rm = m[0] & 7;
        if (mod != 3 && rm == 4) {
            if (n < 2) return 0;
            uint8_t sib = m[1];
            used++;
            if (mod == 0 && (sib & 7) == 5) used += 4;
        }
        if (mod == 0 && rm == 5) used += 4;
        else if (mod == 1) used += 1;
        else if (mod == 2) used += 4;
        return used;
    };

    // One-byte, no operand.
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0x98 || op == 0x99 || op == 0xC3 ||
        op == 0xCC || op == 0x9C || op == 0x9D) {
        return i + 1;
    }
    // endbr64: f3 0f 1e fa
    if (op == 0x0F) {
        if (avail < 2) return 0;
        uint8_t op2 = q[1];
        if (op2 == 0x1E) {
            if (avail < 3) return 0;
            return i + 3; // 0f 1e fa / fb
        }
        if (op2 == 0x1F || op2 == 0xAF || op2 == 0x0B) {
            if (op2 == 0x0B) return i + 2;
            size_t m = modrm_len(q + 2, avail - 2);
            return m == 0 ? 0 : i + 2 + m;
        }
        if (op2 == 0x05) return i + 2; // syscall
        return 0;
    }
    if (op == 0xE8 || op == 0xE9) return i + 5;
    if (op == 0xEB || (op >= 0xE0 && op <= 0xE3)) return i + 2;
    if (op >= 0xB8 && op <= 0xBF) return i + 1 + (rex_w ? 8 : 4);
    if (op == 0x68) return i + 5;
    if (op == 0x6A) return i + 2;

    // Opcodes with ModRM.
    switch (op) {
        case 0x89: case 0x8B: case 0x8D: case 0x85: case 0x39: case 0x3B:
        case 0x01: case 0x03: case 0x29: case 0x2B: case 0x31: case 0x33:
        case 0x21: case 0x23: case 0xFF: case 0xF7: case 0x87: case 0x0B: {
            size_t m = modrm_len(q + 1, avail - 1);
            return m == 0 ? 0 : i + 1 + m;
        }
        case 0x83: case 0xC0: case 0xC1: case 0xC6: case 0x6B: {
            size_t m = modrm_len(q + 1, avail - 1);
            return m == 0 ? 0 : i + 1 + m + 1;
        }
        case 0x81: case 0xC7: case 0x69: {
            size_t m = modrm_len(q + 1, avail - 1);
            return m == 0 ? 0 : i + 1 + m + 4;
        }
        default:
            return 0;
    }
}
#endif

} // namespace

bool make_writable(void* addr, size_t len) {
    uintptr_t start = page_down(reinterpret_cast<uintptr_t>(addr));
    uintptr_t end = page_up(reinterpret_cast<uintptr_t>(addr) + len);
    return raw::mprotect(reinterpret_cast<void*>(start), end - start,
                         PROT_READ | PROT_WRITE) == 0;
}

bool write_abs_jump(void* at, const void* to) {
    auto* p = static_cast<uint8_t*>(at);
#if defined(__aarch64__)
    uint64_t dst = reinterpret_cast<uint64_t>(to);
    uint32_t insn[2] = {0x58000050u /* ldr x16, #8 */, 0xD61F0200u /* br x16 */};
    raw::memcpy(p, insn, sizeof(insn));
    raw::memcpy(p + 8, &dst, sizeof(dst));
    raw::flush_icache(p, 16);
    return true;
#elif defined(__x86_64__)
    // ff 25 00 00 00 00   jmp qword ptr [rip + 0]
    // <8-byte absolute target>
    static constexpr uint8_t kJmpRip[] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t dst = reinterpret_cast<uint64_t>(to);
    raw::memcpy(p, kJmpRip, sizeof(kJmpRip));
    raw::memcpy(p + sizeof(kJmpRip), &dst, sizeof(dst));
    raw::flush_icache(p, 14);
    return true;
#else
    (void)p;
    (void)to;
    return false;
#endif
}

bool InlineHook::install(void* tgt, void* repl) {
#if defined(__aarch64__) || defined(__x86_64__)
    if (installed || tgt == nullptr || repl == nullptr) return false;
    target = tgt;
    replacement = repl;

#if defined(__aarch64__)
    patch_len = 16; // four 4-byte instructions; cannot split one
#else
    size_t n = 0;
    while (n < kPatchSize) {
        size_t l = x86_insn_len(static_cast<const uint8_t*>(tgt) + n, kMaxPatch - n);
        if (l == 0 || n + l > kMaxPatch) return false;
        n += l;
    }
    patch_len = n;
#endif
    raw::memcpy(saved, tgt, patch_len);

    // Trampoline page holds the displaced prologue followed by a jump back to
    // target + patch_len. Not registered with the linker anywhere.
    uint8_t* tr = static_cast<uint8_t*>(raw::mmap(nullptr, page_size(),
                                                  PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (tr == MAP_FAILED) return false;
    raw::memcpy(tr, saved, patch_len);
    if (!write_abs_jump(tr + patch_len, static_cast<uint8_t*>(tgt) + patch_len)) {
        raw::munmap(tr, page_size());
        return false;
    }
    if (raw::mprotect(tr, page_size(), PROT_READ | PROT_EXEC) != 0) {
        raw::munmap(tr, page_size());
        return false;
    }
    trampoline = tr;
    trampoline_len = page_size();

    // Patch the entry. The payload calls install() while the target process is
    // stopped (ptrace) or before any other thread runs; the RW window is not
    // observable by application code.
    if (!make_writable(tgt, kPatchSize)) {
        raw::munmap(tr, page_size());
        trampoline = nullptr;
        return false;
    }
    write_abs_jump(tgt, repl);
    raw::mprotect(reinterpret_cast<void*>(page_down(reinterpret_cast<uintptr_t>(tgt))),
                  page_up(reinterpret_cast<uintptr_t>(tgt) + kPatchSize) -
                      page_down(reinterpret_cast<uintptr_t>(tgt)),
                  PROT_READ | PROT_EXEC);
    installed = true;
    return true;
#else
    (void)tgt;
    (void)repl;
    return false;
#endif
}

bool InlineHook::restore() {
    if (!installed) return false;
    // COW text page: this only changes the calling process's view. After this
    // the bytes match the original libandroid_runtime.so again.
    if (!make_writable(target, patch_len)) return false;
    raw::memcpy(target, saved, patch_len);
    raw::flush_icache(target, patch_len);
    raw::mprotect(reinterpret_cast<void*>(page_down(reinterpret_cast<uintptr_t>(target))),
                  page_up(reinterpret_cast<uintptr_t>(target) + patch_len) -
                      page_down(reinterpret_cast<uintptr_t>(target)),
                  PROT_READ | PROT_EXEC);
    if (trampoline != nullptr) {
        raw::munmap(trampoline, trampoline_len);
        trampoline = nullptr;
    }
    installed = false;
    return true;
}

bool GotHook::install(uintptr_t lib, const char* symbol, void* replacement) {
    if (installed) return false;
    uintptr_t* s = elf::find_got_slot(lib, symbol);
    if (s == nullptr) return false;
    slot = s;
    original = *slot;
    if (original == reinterpret_cast<uintptr_t>(replacement)) {
        installed = true;
        return true; // already pointing at us (e.g. duplicate injection)
    }
    if (!make_writable(slot, sizeof(uintptr_t))) return false;
    *slot = reinterpret_cast<uintptr_t>(replacement);
    // GOT lives in a private data page (RELRO or RW); leave it writable only
    // for the duration of the store, then restore read-only where possible.
    raw::mprotect(reinterpret_cast<void*>(page_down(reinterpret_cast<uintptr_t>(slot))),
                  page_size(), PROT_READ);
    installed = true;
    return true;
}

bool GotHook::restore() {
    if (!installed || slot == nullptr) return false;
    // Restore write permission only for the store; this process's page table
    // only (COW).
    raw::mprotect(reinterpret_cast<void*>(page_down(reinterpret_cast<uintptr_t>(slot))),
                  page_size(), PROT_READ | PROT_WRITE);
    *slot = original;
    raw::mprotect(reinterpret_cast<void*>(page_down(reinterpret_cast<uintptr_t>(slot))),
                  page_size(), PROT_READ);
    installed = false;
    return true;
}

} // namespace zpanxcz::hook
