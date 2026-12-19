// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - freestanding raw syscall layer.
//
// The payload is mapped manually and never linked against libc: it imports no
// symbols, has no PLT/GOT entries, no linker bookkeeping and no bionic TLS.
// That removes a whole class of detection (dlsym, dl_iterate_phdr, linker
// namespace inspection) and makes the image trivially relocatable.
//
// Only aarch64 and x86_64 are supported; arm32/x86 are handled by a thin
// compatibility payload built from the same sources (see build.sh).
#pragma once

#include <cstddef>
#include <cstdint>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace zpanxcz::raw {

inline long sys6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
#else
#error "ZPanxcz payload: unsupported architecture (add arm/x86 shims)"
#endif
}

inline long sys4(long n, long a0, long a1, long a2, long a3) {
    return sys6(n, a0, a1, a2, a3, 0, 0);
}
inline long sys3(long n, long a0, long a1, long a2) {
    return sys6(n, a0, a1, a2, 0, 0, 0);
}
inline long sys2(long n, long a0, long a1) {
    return sys6(n, a0, a1, 0, 0, 0, 0);
}
inline long sys1(long n, long a0) {
    return sys6(n, a0, 0, 0, 0, 0, 0);
}
inline long sys0(long n) {
    return sys6(n, 0, 0, 0, 0, 0, 0);
}

// Thin typed wrappers. Return -1 on error (errno is not maintained).
inline void* mmap(void* addr, size_t len, int prot, int flags, int fd, long off) {
    long r = sys6(__NR_mmap, reinterpret_cast<long>(addr), static_cast<long>(len), prot, flags,
                  fd, off);
    // Linux returns -errno in the range [-4095, -1].
    if (r < 0 && r > -4096) return MAP_FAILED;
    return reinterpret_cast<void*>(r);
}
inline int munmap(void* addr, size_t len) {
    return static_cast<int>(sys2(__NR_munmap, reinterpret_cast<long>(addr),
                                 static_cast<long>(len)));
}
inline int mprotect(void* addr, size_t len, int prot) {
    return static_cast<int>(sys3(__NR_mprotect, reinterpret_cast<long>(addr),
                                 static_cast<long>(len), prot));
}
inline int openat(int dirfd, const char* path, int flags, int mode) {
    return static_cast<int>(sys4(__NR_openat, dirfd, reinterpret_cast<long>(path), flags, mode));
}
inline long read(int fd, void* buf, size_t n) {
    return sys3(__NR_read, fd, reinterpret_cast<long>(buf), static_cast<long>(n));
}
inline long write(int fd, const void* buf, size_t n) {
    return sys3(__NR_write, fd, reinterpret_cast<long>(buf), static_cast<long>(n));
}
inline int close(int fd) { return static_cast<int>(sys1(__NR_close, fd)); }
inline long lseek(int fd, long off, int whence) {
    return sys3(__NR_lseek, fd, off, whence);
}
inline int prctl(int opt, unsigned long a2, unsigned long a3, unsigned long a4,
                 unsigned long a5) {
    return static_cast<int>(sys6(__NR_prctl, opt, static_cast<long>(a2), static_cast<long>(a3),
                                 static_cast<long>(a4), static_cast<long>(a5), 0));
}
inline int setns(int fd, int nstype) {
    return static_cast<int>(sys2(__NR_setns, fd, nstype));
}
inline int getpid() { return static_cast<int>(sys0(__NR_getpid)); }
inline int gettid() { return static_cast<int>(sys0(__NR_gettid)); }
inline void exit_thread(int code) {
    sys1(__NR_exit, code);
    __builtin_unreachable();
}
inline void exit_group(int code) {
    sys1(__NR_exit_group, code);
    __builtin_unreachable();
}
inline int memfd_create(const char* name, unsigned flags) {
    return static_cast<int>(sys2(__NR_memfd_create, reinterpret_cast<long>(name), flags));
}
inline int ftruncate(int fd, long len) { return static_cast<int>(sys2(__NR_ftruncate, fd, len)); }
inline long getdents64(int fd, void* buf, size_t n) {
    return sys3(__NR_getdents64, fd, reinterpret_cast<long>(buf), static_cast<long>(n));
}

// PR_SET_VMA_ANON_NAME et al. are <linux/prctl.h> constants; define locally so
// the payload does not depend on NDK header presence.
inline constexpr int kPrSetVma = 0x53564d41;      // PR_SET_VMA
inline constexpr int kPrSetVmaAnonName = 0;       // PR_SET_VMA_ANON_NAME
inline constexpr int kPrSetDumpable = 4;          // PR_SET_DUMPABLE

// Flush the instruction cache for [addr, addr+len) on the running core(s).
// Required after any text patch or prologue restore on AArch64.
inline void flush_icache(void* addr, size_t len) {
#if defined(__aarch64__)
    uintptr_t p = reinterpret_cast<uintptr_t>(addr);
    uintptr_t end = p + len;
    p &= ~static_cast<uintptr_t>(63);
    while (p < end) {
        __asm__ volatile("dc cvau, %0" ::"r"(p) : "memory");
        p += 64;
    }
    __asm__ volatile("dsb ish" ::: "memory");
    p = reinterpret_cast<uintptr_t>(addr) & ~static_cast<uintptr_t>(63);
    while (p < end) {
        __asm__ volatile("ic ivau, %0" ::"r"(p) : "memory");
        p += 64;
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("mfence" ::: "memory");
#else
    (void)addr;
    (void)len;
#endif
}

} // namespace zpanxcz::raw

// The compiler may emit calls to these even in freestanding code; define them
// once in src/common/runtime.cpp (payload is linked -nostdlib).
extern "C" {
void* memcpy(void* dst, const void* src, size_t n);
void* memset(void* dst, int c, size_t n);
} // extern "C"

namespace zpanxcz::raw {
using ::memcpy;
using ::memset;
} // namespace zpanxcz::raw
