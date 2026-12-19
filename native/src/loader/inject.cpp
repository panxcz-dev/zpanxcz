// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - ptrace-based payload injection into zygote (daemon side, root).
//
// Why ptrace instead of the Magisk native-bridge trick:
//   - ro.dalvik.vm.native.bridge is a global property visible to every app;
//     pointing it at a Zygisk loader is a one-line detection.
//   - native bridge injection requires the payload to stay mapped as the
//     "bridge" in zygote and drags the real bridge into the picture.
// ZPanxcz attaches to zygote as soon as init spawns it, calls
// zpanxcz_payload_entry(base, size) via a remote call, and detaches. The
// zygote process itself is root and unreadable to apps, so the transient
// TracerPid is not observable by any unprivileged process.
//
// Constraints / notes:
//   - Attach early (before zygote's Java world starts forking); the daemon
//     polls /proc for app_process64/32 and attaches on first sight.
//   - Only the main thread is stopped. Patching is done before zygote has
//     spawned any app child; no allocator, no locks are touched in the target.
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include "inject.hpp"

namespace zpanxcz::loader {
namespace {

#if defined(__x86_64__)
struct Regs {
    user_regs_struct r;
    // ABI slots for a call: rdi, rsi, rdx, rcx, r8, r9
    static constexpr int kNrReg = 0; // rax
};
#elif defined(__aarch64__)
struct user_pt_regs_a64 {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};
struct Regs {
    user_pt_regs_a64 r;
};
#else
#error "unsupported host architecture for injector"
#endif

bool get_regs(pid_t pid, Regs* out) {
#if defined(__x86_64__)
    return ptrace(PTRACE_GETREGS, pid, nullptr, &out->r) == 0;
#else
    iovec iov{&out->r, sizeof(out->r)};
    return ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
#endif
}

bool set_regs(pid_t pid, const Regs* in) {
#if defined(__x86_64__)
    return ptrace(PTRACE_SETREGS, pid, nullptr, &in->r) == 0;
#else
    iovec iov{const_cast<user_pt_regs_a64*>(&in->r), sizeof(in->r)};
    return ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
#endif
}

#if defined(__x86_64__)
uint64_t reg_pc(const Regs& r) { return r.r.rip; }
uint64_t reg_sp(const Regs& r) { return r.r.rsp; }
void set_pc(Regs& r, uint64_t v) { r.r.rip = v; }
void set_sp(Regs& r, uint64_t v) { r.r.rsp = v; }
void set_retaddr(Regs& r, uint64_t v, uint64_t sp_pushed) {
    r.r.rsp = sp_pushed;
    r.r.rip = v;
}
uint64_t reg_ret(const Regs& r) { return r.r.rax; }
// libc syscall(number, a0..a5): rdi=nr, rsi,rdx,rcx,r8,r9 args.
// The 6th argument (a5) is passed on the stack at [rsp+8] on entry; handled
// in remote_syscall because it needs the pushed return address.
void set_syscall_args(Regs& r, uint64_t nr, const uint64_t* a, int n) {
    r.r.rdi = nr;
    uint64_t* slots[5] = {&r.r.rsi, &r.r.rdx, &r.r.rcx, &r.r.r8, &r.r.r9};
    for (int i = 0; i < 5; i++) *slots[i] = i < n ? a[i] : 0;
}
#else
uint64_t reg_pc(const Regs& r) { return r.r.pc; }
uint64_t reg_sp(const Regs& r) { return r.r.sp; }
void set_pc(Regs& r, uint64_t v) { r.r.pc = v; }
void set_sp(Regs& r, uint64_t v) { r.r.sp = v; }
void set_retaddr(Regs& r, uint64_t v, uint64_t /*sp*/) { r.r.regs[30] = v; }
uint64_t reg_ret(const Regs& r) { return r.r.regs[0]; }
// syscall(number, a0..a5): x0=nr, x1..x7 args.
void set_syscall_args(Regs& r, uint64_t nr, const uint64_t* a, int n) {
    r.r.regs[0] = nr;
    for (int i = 0; i < 6; i++) r.r.regs[1 + i] = i < n ? a[i] : 0;
}
#endif

// Breakpoint instruction at the return address. x86_64: int3 (0xcc) in place.
// aarch64: BRK #0 (0xd4200000) replacing a 4-byte word.
#if defined(__x86_64__)
constexpr size_t kBrkSize = 1;
bool write_brk(pid_t pid, uint64_t addr, uint64_t* saved) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(addr), nullptr);
    if (word == -1 && errno != 0) return false;
    *saved = static_cast<uint64_t>(word);
    uint64_t patched = (static_cast<uint64_t>(word) & ~0xffull) | 0xccull;
    return ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr),
                  reinterpret_cast<void*>(patched)) == 0;
}
bool restore_brk(pid_t pid, uint64_t addr, uint64_t saved) {
    return ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr),
                  reinterpret_cast<void*>(saved)) == 0;
}
#else
constexpr size_t kBrkSize = 4;
bool write_brk(pid_t pid, uint64_t addr, uint64_t* saved) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(addr), nullptr);
    if (word == -1 && errno != 0) return false;
    *saved = static_cast<uint64_t>(word);
    uint64_t patched = (static_cast<uint64_t>(word) & ~0xffffffffull) | 0xd4200000ull;
    return ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr),
                  reinterpret_cast<void*>(patched)) == 0;
}
bool restore_brk(pid_t pid, uint64_t addr, uint64_t saved) {
    return ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr),
                  reinterpret_cast<void*>(saved)) == 0;
}
#endif

bool write_remote(pid_t pid, uint64_t addr, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len > 0) {
        size_t chunk = len;
        iovec local{const_cast<uint8_t*>(p), chunk};
        iovec remote{reinterpret_cast<void*>(addr), chunk};
        ssize_t n = process_vm_writev(pid, &local, 1, &remote, 1, 0);
        if (n <= 0) {
            // fall back to PTRACE_POKEDATA word-wise
            size_t off = 0;
            while (off < len) {
                uint64_t word = 0;
                size_t take = len - off < 8 ? len - off : 8;
                std::memcpy(&word, p + off, take);
                if (ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr + off),
                           reinterpret_cast<void*>(word)) != 0) {
                    return false;
                }
                off += take;
            }
            return true;
        }
        p += n;
        addr += static_cast<uint64_t>(n);
        len -= static_cast<size_t>(n);
    }
    return true;
}

// Minimal ELF64 symbol lookup in a file on disk (daemon is root and can read
// /system/lib64/libc.so). Only needs .dynsym/.dynstr via section headers.
bool lookup_symbol_file(const std::string& path, const char* name, uint64_t* out_vaddr,
                        uint64_t* out_size) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    if (data.size() < sizeof(Elf64_Ehdr)) return false;
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(data.data());
    if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64)
        return false;
    if (eh->e_shoff == 0 || eh->e_shnum == 0) return false;
    const auto* sh = reinterpret_cast<const Elf64_Shdr*>(data.data() + eh->e_shoff);
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_DYNSYM) continue;
        const Elf64_Shdr& strsh = sh[sh[i].sh_link];
        const auto* syms = reinterpret_cast<const Elf64_Sym*>(data.data() + sh[i].sh_offset);
        const size_t count = sh[i].sh_size / sizeof(Elf64_Sym);
        const char* strs = reinterpret_cast<const char*>(data.data() + strsh.sh_offset);
        for (size_t k = 0; k < count; k++) {
            if (std::strcmp(strs + syms[k].st_name, name) == 0 && syms[k].st_value != 0) {
                *out_vaddr = syms[k].st_value;
                *out_size = syms[k].st_size;
                return true;
            }
        }
    }
    return false;
}

struct MapRegion {
    uint64_t start = 0, end = 0, offset = 0;
    std::string path;
};

bool find_lib_mapping(pid_t pid, const std::string& needle, MapRegion* out) {
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(f, line)) {
        unsigned long long s = 0, e = 0, off = 0, ino = 0;
        char perms[8] = {};
        char dev[16] = {};
        char path[512] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %15s %llu %511[^\n]", &s, &e, perms,
                        &off, dev, &ino, path) < 7) {
            continue;
        }
        if (std::strstr(path, needle.c_str()) == nullptr) continue;
        out->start = static_cast<uint64_t>(s);
        out->end = static_cast<uint64_t>(e);
        out->offset = static_cast<uint64_t>(off);
        out->path = path;
        return true;
    }
    return false;
}

struct Remote {
    pid_t pid;
    uint64_t syscall_fn = 0;
    Regs saved{};
    Regs work{};
    uint64_t trap = 0; // return address that carries the breakpoint
    uint64_t trap_saved = 0;
    bool ok = false;
};

// Runs libc syscall(number, a0..a5) in the target and returns its result.
uint64_t remote_syscall(Remote& r, uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0,
                        uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0) {
    Regs regs = r.saved;
    const uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
    uint64_t sp = reg_sp(regs) - 16; // keep 16-byte alignment
#if defined(__aarch64__)
    // The callee will return via x30; the actual stack pointer does not matter
    // for the syscall wrapper as long as it is aligned and mapped.
    set_sp(regs, sp);
    set_retaddr(regs, r.trap, sp);
#else
    // x86_64: push the trap address as the return address for `ret`, and the
    // 7th syscall() argument (a5) right above it on the stack.
    if (ptrace(PTRACE_POKEDATA, r.pid, reinterpret_cast<void*>(sp),
               reinterpret_cast<void*>(r.trap)) != 0) {
        return static_cast<uint64_t>(-1);
    }
    if (ptrace(PTRACE_POKEDATA, r.pid, reinterpret_cast<void*>(sp + 8),
               reinterpret_cast<void*>(a5)) != 0) {
        return static_cast<uint64_t>(-1);
    }
    set_sp(regs, sp);
    set_pc(regs, r.syscall_fn);
#endif
    set_syscall_args(regs, nr, args, 6);
#if defined(__aarch64__)
    set_pc(regs, r.syscall_fn);
#endif
    if (!set_regs(r.pid, &regs)) return static_cast<uint64_t>(-1);
    if (ptrace(PTRACE_CONT, r.pid, nullptr, nullptr) != 0) return static_cast<uint64_t>(-1);
    int status = 0;
    if (waitpid(r.pid, &status, 0) < 0) return static_cast<uint64_t>(-1);
    if (!WIFSTOPPED(status)) return static_cast<uint64_t>(-1);
    Regs after{};
    if (!get_regs(r.pid, &after)) return static_cast<uint64_t>(-1);
    if (reg_pc(after) != r.trap) {
        // Unexpected stop (signal). Fail the whole injection; the caller
        // restores the saved registers and detaches.
        return static_cast<uint64_t>(-1);
    }
    return reg_ret(after);
}

} // namespace

bool inject_payload(pid_t pid, const std::string& payload_path, std::string* err) {
    std::ifstream f(payload_path, std::ios::binary);
    if (!f) {
        *err = "cannot read payload " + payload_path;
        return false;
    }
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    if (blob.size() < sizeof(Elf64_Ehdr)) {
        *err = "payload too small";
        return false;
    }
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(blob.data());
    if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_entry == 0) {
        *err = "payload is not an ELF with an entry point";
        return false;
    }
    // Entry point vaddr is relative to the start of the contiguous mapping
    // (linked at vaddr 0); `eh->e_entry` is the offset from the mapping base.
    const uint64_t entry_off = eh->e_entry;

    if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) != 0) {
        *err = "PTRACE_ATTACH failed: " + std::string(std::strerror(errno));
        return false;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        *err = "waitpid after attach failed";
        ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
        return false;
    }

    Remote r{};
    r.pid = pid;
    bool ok = true;

    do {
        if (!get_regs(pid, &r.saved)) {
            *err = "PTRACE_GETREGS failed";
            ok = false;
            break;
        }
        r.work = r.saved;

        // 1. Resolve libc's syscall() in the target.
        MapRegion libc{};
        if (!find_lib_mapping(pid, "libc.so", &libc)) {
            *err = "libc.so not found in target maps";
            ok = false;
            break;
        }
        uint64_t sys_vaddr = 0, sys_size = 0;
        if (!lookup_symbol_file(libc.path, "syscall", &sys_vaddr, &sys_size)) {
            *err = "syscall symbol not found in " + libc.path;
            ok = false;
            break;
        }
        r.syscall_fn = libc.start - libc.offset + sys_vaddr;

        // 2. Put a breakpoint at the saved PC so remote calls can return there.
        r.trap = reg_pc(r.saved);
        if (!write_brk(pid, r.trap, &r.trap_saved)) {
            *err = "cannot write breakpoint";
            ok = false;
            break;
        }

        // 3. Reserve a RW mapping big enough for the payload.
        const uint64_t map_len = (blob.size() + 0xfff) & ~0xfffull;
        uint64_t base = remote_syscall(r, /*mmap*/ 9, 0, map_len,
                                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                                       static_cast<uint64_t>(-1), 0);
        if (base == static_cast<uint64_t>(-1) || base == 0 || (base & 0xfff) != 0) {
            *err = "remote mmap failed";
            ok = false;
            break;
        }
        if (!write_remote(pid, base, blob.data(), blob.size())) {
            *err = "remote write failed";
            ok = false;
            break;
        }
        if (remote_syscall(r, /*mprotect*/ 10, base, map_len, PROT_READ | PROT_EXEC) != 0) {
            *err = "remote mprotect failed";
            ok = false;
            break;
        }

        // 4. Call zpanxcz_payload_entry(base, map_len), returning to the trap.
        Regs call = r.saved;
        uint64_t sp = reg_sp(call) - 16;
#if defined(__aarch64__)
        set_sp(call, sp);
        set_retaddr(call, r.trap, sp);
        call.r.regs[0] = base;
        call.r.regs[1] = map_len;
#else
        if (ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(sp),
                   reinterpret_cast<void*>(r.trap)) != 0) {
            *err = "cannot push return address";
            ok = false;
            break;
        }
        set_sp(call, sp);
        call.r.rdi = base;
        call.r.rsi = map_len;
#endif
        set_pc(call, base + entry_off);
        if (!set_regs(pid, &call)) {
            *err = "PTRACE_SETREGS failed";
            ok = false;
            break;
        }
        if (ptrace(PTRACE_CONT, pid, nullptr, nullptr) != 0) {
            *err = "PTRACE_CONT failed";
            ok = false;
            break;
        }
        if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
            *err = "target died during payload entry";
            ok = false;
            break;
        }
        Regs after{};
        if (!get_regs(pid, &after) || reg_pc(after) != r.trap) {
            *err = "payload entry did not return to the trap";
            ok = false;
            break;
        }
    } while (false);

    // Always undo: breakpoint, registers, detach. The payload's own mappings
    // and hooks stay (that is the point of the injection).
    if (r.trap != 0) restore_brk(pid, r.trap, r.trap_saved);
    set_regs(pid, &r.saved);
    ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
    return ok;
}

} // namespace zpanxcz::loader
