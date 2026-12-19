// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - freestanding ELF helpers for the payload.
//
// The payload never imports a symbol. It needs three ELF operations:
//   1. apply its own relative relocations after the injector mmaps the blob
//   2. find a loaded module (libandroid_runtime.so, libc.so) and look up a
//      symbol in its dynamic symbol table without calling dlsym
//   3. remove a link_map entry from the linker's r_debug list (defensive belt
//      for module libraries that bionic keeps in its namespace after dlclose)
#pragma once

#include <cstddef>
#include <cstdint>

#include <elf.h>
#include <link.h>

#include "zpanxcz/syscall.hpp"

namespace zpanxcz::elf {

#if defined(__LP64__)
using Ehdr = Elf64_Ehdr;
using Phdr = Elf64_Phdr;
using Dyn = Elf64_Dyn;
using Sym = Elf64_Sym;
using Rela = Elf64_Rela;
using Half = Elf64_Half;
using Word = Elf64_Word;
using Xword = Elf64_Xword;
using Addr = Elf64_Addr;
#else
using Ehdr = Elf32_Ehdr;
using Phdr = Elf32_Phdr;
using Dyn = Elf32_Dyn;
using Sym = Elf32_Sym;
using Rela = Elf32_Rela;
using Half = Elf32_Half;
using Word = Elf32_Word;
using Xword = Elf32_Xword;
using Addr = Elf32_Addr;
#endif

#if defined(__aarch64__) || defined(__arm__)
inline constexpr uint32_t kRelativeReloc = R_AARCH64_RELATIVE;
#elif defined(__x86_64__)
inline constexpr uint32_t kRelativeReloc = R_X86_64_RELATIVE;
#elif defined(__i386__)
inline constexpr uint32_t kRelativeReloc = R_386_RELATIVE;
#endif

// A mapped ELF module located through /proc/self/maps.
struct ModuleInfo {
    uintptr_t base = 0;   // lowest mapping address minus its file offset
    uintptr_t map_end = 0;
    char path[256] = {};
};

// Finds the first VMA whose path contains `needle` and computes the ELF load
// bias. Freestanding: parses /proc/self/maps with raw syscalls.
bool find_module(const char* needle, ModuleInfo* out);

// Same, but identifies the module by the (dev, inode) pair from its mapping.
// Used by Api::pltHookRegister / pltHookCommit, which receive stat() values.
bool find_module_by_dev_ino(dev_t dev, ino_t ino, ModuleInfo* out);

// Symbol lookup through DT_SYMTAB/DT_STRTAB using DT_GNU_HASH (fallback:
// DT_HASH). Returns nullptr when not found. Handles both biased and
// load-bias-relative d_ptr values (bionic differs from glibc here).
void* lookup_symbol(uintptr_t base, const char* name);

// Returns the GOT/PLT slot that resolves `symbol` inside the module at `base`
// (via DT_RELA / DT_JMPREL), or nullptr. Used by GotHook.
uintptr_t* find_got_slot(uintptr_t base, const char* symbol);

// Apply R_*_RELATIVE relocations to a freshly mapped image. `base` is the
// start of the lowest PT_LOAD segment as mapped (p_vaddr of that segment
// subtracted by the mapper, i.e. load bias is already folded in).
bool apply_relative_relocations(uintptr_t base);

// Defensive unlink of `base` from the dynamic linker's link_map list. bionic's
// dlclose normally removes the soinfo, but some vendors defer it; when the
// module requested DLCLOSE_MODULE_LIBRARY we want the maps and r_debug list
// clean immediately.
void unlink_link_map(uintptr_t base);

} // namespace zpanxcz::elf
