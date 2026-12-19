// SPDX-License-Identifier: GPL-3.0-or-later
// Freestanding ELF helpers. Only raw syscalls + our own memcpy are used.
#include "zpanxcz/elf.hpp"

#include <cstdint>

namespace zpanxcz::elf {
namespace {

constexpr int kAtFdcwd = -100;

inline bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
inline bool is_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
inline uintptr_t parse_hex(const char*& p) {
    uintptr_t v = 0;
    while (is_hex(*p)) {
        char c = *p++;
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uintptr_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<uintptr_t>(c - 'a' + 10);
        else v |= static_cast<uintptr_t>(c - 'A' + 10);
    }
    return v;
}
inline bool contains(const char* hay, const char* needle) {
    for (; *hay != '\0'; hay++) {
        const char* h = hay;
        const char* n = needle;
        while (*n != '\0' && *h == *n) {
            h++;
            n++;
        }
        if (*n == '\0') return true;
    }
    return false;
}

// Reads /proc/self/maps line by line without allocating.
bool scan_maps(bool (*cb)(const char* line, void* ctx), void* ctx) {
    int fd = raw::openat(kAtFdcwd, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return false;
    char buf[4096];
    char line[1024];
    size_t line_len = 0;
    bool ok = false;
    for (;;) {
        long n = raw::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                if (!cb(line, ctx)) {
                    raw::close(fd);
                    return ok;
                }
                line_len = 0;
            } else if (line_len + 1 < sizeof(line)) {
                line[line_len++] = c;
            }
        }
    }
    raw::close(fd);
    return ok;
}

struct FindCtx {
    const char* needle;
    ModuleInfo* out;
    bool found;
};

// lines look like:
//   7f12340000-7f12345000 r-xp 00010000 fd:01 1234  /apex/.../libandroid_runtime.so
bool find_module_cb(const char* line, void* vctx) {
    auto* ctx = static_cast<FindCtx*>(vctx);
    const char* p = line;
    uintptr_t start = parse_hex(p);
    if (*p != '-') return true;
    p++;
    uintptr_t end = parse_hex(p);
    while (is_space(*p)) p++;
    // skip perms
    while (*p != '\0' && !is_space(*p)) p++;
    while (is_space(*p)) p++;
    uintptr_t offset = parse_hex(p);
    // skip dev and inode
    while (*p != '\0' && *p != '/') p++;
    if (*p != '/') return true;
    if (!contains(p, ctx->needle)) return true;

    ctx->out->base = start - offset;
    ctx->out->map_end = end;
    size_t i = 0;
    for (; p[i] != '\0' && p[i] != '\n' && i + 1 < sizeof(ctx->out->path); i++) {
        ctx->out->path[i] = p[i];
    }
    ctx->out->path[i] = '\0';
    ctx->found = true;
    return false; // stop at the first mapping of the module
}

inline uintptr_t bias_addr(uintptr_t base, uintptr_t value) {
    // bionic keeps d_ptr as link-time VA (needs + base); some linkers write the
    // relocated absolute address. Values inside the image are ambiguous, so we
    // use the module base as the cut-off: an address below base is link-time.
    return value < base ? base + value : value;
}

const ElfW(Dyn)* find_dynamic(uintptr_t base) {
    const auto* eh = reinterpret_cast<const Ehdr*>(base);
    if (eh->e_phoff == 0 || eh->e_phnum == 0) return nullptr;
    const auto* ph = reinterpret_cast<const Phdr*>(base + eh->e_phoff);
    for (ElfW(Half) i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_DYNAMIC) return reinterpret_cast<const Dyn*>(base + ph[i].p_vaddr);
    }
    return nullptr;
}

uintptr_t dyn_val(const Dyn* d, int64_t tag, bool* present) {
    for (; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == tag) {
            *present = true;
            return static_cast<uintptr_t>(d->d_un.d_val);
        }
    }
    *present = false;
    return 0;
}

uint64_t gnu_hash(const char* s) {
    uint32_t h = 5381;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p; p++) {
        h = (h << 5) + h + *p;
    }
    return h;
}

bool gnu_lookup(uintptr_t base, const Dyn* dyn, const char* name, uintptr_t* out) {
    bool has = false;
    uintptr_t ghash = dyn_val(dyn, DT_GNU_HASH, &has);
    if (!has) return false;
    uintptr_t symtab = dyn_val(dyn, DT_SYMTAB, &has);
    if (!has) return false;
    uintptr_t strtab = dyn_val(dyn, DT_STRTAB, &has);
    if (!has) return false;
    symtab = bias_addr(base, symtab);
    strtab = bias_addr(base, strtab);

    const auto* g = reinterpret_cast<const uint32_t*>(bias_addr(base, ghash));
    const uint32_t nbuckets = g[0];
    const uint32_t symoffset = g[1];
    const uint32_t bloom_size = g[2];
    const uint32_t bloom_shift = g[3];
    const auto* buckets = reinterpret_cast<const uint32_t*>(g + 4 + bloom_size * 2);
    const auto* chains = buckets + nbuckets;

    const uint64_t h = gnu_hash(name);
    uint32_t idx = buckets[h % nbuckets];
    if (idx < symoffset) return false;
    const auto* syms = reinterpret_cast<const Sym*>(symtab);
    for (;; idx++) {
        const uint32_t chain = chains[idx - symoffset];
        if ((chain | 1u) == ((static_cast<uint32_t>(h) & ~1u) | 1u)) {
            const char* sym_name = reinterpret_cast<const char*>(strtab + syms[idx].st_name);
            // strcmp inline
            const char* a = sym_name;
            const char* b = name;
            while (*a != '\0' && *a == *b) {
                a++;
                b++;
            }
            if (*a == '\0' && *b == '\0') {
                *out = base + syms[idx].st_value;
                return true;
            }
        }
        if ((chain & 1u) != 0) break;
    }
    (void)bloom_shift;
    return false;
}

bool sysv_lookup(uintptr_t base, const Dyn* dyn, const char* name, uintptr_t* out) {
    bool has = false;
    uintptr_t hashp = dyn_val(dyn, DT_HASH, &has);
    if (!has) return false;
    uintptr_t symtab = dyn_val(dyn, DT_SYMTAB, &has);
    if (!has) return false;
    uintptr_t strtab = dyn_val(dyn, DT_STRTAB, &has);
    if (!has) return false;
    symtab = bias_addr(base, symtab);
    strtab = bias_addr(base, strtab);
    // DT_HASH: nchain at [1]; on-disk hash buckets are not needed for a linear
    // scan of a small dynamic symbol table.
    const auto* hash = reinterpret_cast<const uint32_t*>(bias_addr(base, hashp));
    const uint32_t nchain = hash[1];
    const auto* syms = reinterpret_cast<const Sym*>(symtab);
    for (uint32_t i = 0; i < nchain; i++) {
        const char* sym_name = reinterpret_cast<const char*>(strtab + syms[i].st_name);
        const char* a = sym_name;
        const char* b = name;
        while (*a != '\0' && *a == *b) {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0' && syms[i].st_value != 0) {
            *out = base + syms[i].st_value;
            return true;
        }
    }
    return false;
}

struct DevFindCtx {
    dev_t dev;
    ino_t ino;
    ModuleInfo* out;
    bool found;
};

bool find_dev_cb(const char* line, void* vctx) {
    auto* ctx = static_cast<DevFindCtx*>(vctx);
    const char* p = line;
    uintptr_t start = parse_hex(p);
    if (*p != '-') return true;
    p++;
    parse_hex(p);
    while (is_space(*p)) p++;
    while (*p != '\0' && !is_space(*p)) p++; // perms
    while (is_space(*p)) p++;
    uintptr_t offset = parse_hex(p);
    while (is_space(*p)) p++;
    uint32_t maj = static_cast<uint32_t>(parse_hex(p));
    if (*p != ':') return true;
    p++;
    uint32_t min = static_cast<uint32_t>(parse_hex(p));
    while (is_space(*p)) p++;
    ino_t inode = static_cast<ino_t>(parse_hex(p));
    while (is_space(*p)) p++;
    if (*p != '/') return true;

    // Linux gnu_dev_makedev encoding.
    const uint64_t dev = ((static_cast<uint64_t>(maj) & 0xfffu) << 8) |
                         (static_cast<uint64_t>(min) & 0xffu) |
                         ((static_cast<uint64_t>(min) & ~0xffull) << 12) |
                         ((static_cast<uint64_t>(maj) & ~0xfffull) << 32);
    if (static_cast<dev_t>(dev) != ctx->dev || inode != ctx->ino) return true;

    ctx->out->base = start - offset;
    ctx->out->map_end = 0;
    size_t i = 0;
    for (; p[i] != '\0' && p[i] != '\n' && i + 1 < sizeof(ctx->out->path); i++) {
        ctx->out->path[i] = p[i];
    }
    ctx->out->path[i] = '\0';
    ctx->found = true;
    return false;
}

} // namespace

bool find_module(const char* needle, ModuleInfo* out) {
    FindCtx ctx{needle, out, false};
    scan_maps(find_module_cb, &ctx);
    return ctx.found;
}

bool find_module_by_dev_ino(dev_t dev, ino_t ino, ModuleInfo* out) {
    DevFindCtx ctx{dev, ino, out, false};
    scan_maps(find_dev_cb, &ctx);
    return ctx.found;
}

void* lookup_symbol(uintptr_t base, const char* name) {
    const Dyn* dyn = find_dynamic(base);
    if (dyn == nullptr) return nullptr;
    uintptr_t addr = 0;
    if (!gnu_lookup(base, dyn, name, &addr) && !sysv_lookup(base, dyn, name, &addr)) {
        return nullptr;
    }
    return reinterpret_cast<void*>(addr);
}

uintptr_t* find_got_slot(uintptr_t base, const char* symbol) {
    const Dyn* dyn = find_dynamic(base);
    if (dyn == nullptr) return nullptr;
    bool has = false;
    uintptr_t symtab = dyn_val(dyn, DT_SYMTAB, &has);
    if (!has) return nullptr;
    uintptr_t strtab = dyn_val(dyn, DT_STRTAB, &has);
    if (!has) return nullptr;
    symtab = bias_addr(base, symtab);
    strtab = bias_addr(base, strtab);
    const auto* syms = reinterpret_cast<const Sym*>(symtab);

    auto scan_table = [&](int64_t tag, int64_t sz_tag) -> uintptr_t* {
        bool ok = false;
        uintptr_t tab = dyn_val(dyn, tag, &ok);
        if (!ok) return nullptr;
        uintptr_t sz = dyn_val(dyn, sz_tag, &ok);
        if (!ok) return nullptr;
        tab = bias_addr(base, tab);
        for (uintptr_t off = 0; off + sizeof(Rela) <= sz; off += sizeof(Rela)) {
            const auto* r = reinterpret_cast<const Rela*>(tab + off);
            const uint32_t sym_idx = static_cast<uint32_t>(ELF64_R_SYM(r->r_info));
            if (sym_idx == 0) continue;
            const char* sname = reinterpret_cast<const char*>(strtab + syms[sym_idx].st_name);
            const char* a = sname;
            const char* b = symbol;
            while (*a != '\0' && *a == *b) {
                a++;
                b++;
            }
            if (*a == '\0' && *b == '\0') {
                return reinterpret_cast<uintptr_t*>(base + r->r_offset);
            }
        }
        return nullptr;
    };

    if (uintptr_t* slot = scan_table(DT_JMPREL, DT_PLTRELSZ)) return slot;
    return scan_table(DT_RELA, DT_RELASZ);
}

bool apply_relative_relocations(uintptr_t base) {
    const Dyn* dyn = find_dynamic(base);
    if (dyn == nullptr) return false;
    bool has = false;
    uintptr_t rela = dyn_val(dyn, DT_RELA, &has);
    if (!has) return true; // nothing to relocate
    uintptr_t relasz = dyn_val(dyn, DT_RELASZ, &has);
    if (!has) return false;
    uintptr_t relaent = dyn_val(dyn, DT_RELAENT, &has);
    if (!has || relaent == 0) relaent = sizeof(Rela);
    rela = bias_addr(base, rela);
    for (uintptr_t off = 0; off < relasz; off += relaent) {
        const auto* r = reinterpret_cast<const Rela*>(rela + off);
        if (static_cast<uint32_t>(r->r_info) == kRelativeReloc) {
            *reinterpret_cast<uintptr_t*>(base + r->r_offset) = base + r->r_addend;
        }
    }
    return true;
}

void unlink_link_map(uintptr_t base) {
    ModuleInfo libc;
    if (!find_module("libc.so", &libc)) return;
    // bionic exports `_r_debug` as an r_debug* variable; glibc exposes the
    // struct itself. The payload only runs on bionic.
    auto* dbg_var = reinterpret_cast<struct r_debug**>(lookup_symbol(libc.base, "_r_debug"));
    if (dbg_var == nullptr || *dbg_var == nullptr) return;
    struct r_debug* dbg = *dbg_var;
    for (struct link_map* lm = dbg->r_map; lm != nullptr; lm = lm->l_next) {
        if (reinterpret_cast<uintptr_t>(lm->l_addr) == base) {
            // link_map nodes for dlopen'ed libraries live in the heap and are
            // owned by the linker; only unlink, never free.
            if (lm->l_prev != nullptr) lm->l_prev->l_next = lm->l_next;
            else dbg->r_map = lm->l_next;
            if (lm->l_next != nullptr) lm->l_next->l_prev = lm->l_prev;
            dbg->r_state = static_cast<decltype(dbg->r_state)>(0); // RT_CONSISTENT
            return;
        }
    }
}

} // namespace zpanxcz::elf
