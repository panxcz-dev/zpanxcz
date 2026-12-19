// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - shared runtime configuration layout.
//
// The root daemon (zpanxczd) compiles /data/adb/zpanxcz/config.toml into a
// fixed-layout ConfigImage file (/data/adb/zpanxcz/run/config.bin, 0600 root).
// The payload mmaps that file read-only in zygote and inherits the mapping
// through fork(). Non-target children unmap it together with the payload.
//
// Everything here is POD and versioned: the daemon and the payload are built
// in lockstep, but the magic/version check makes a stale config fail closed
// (everything evicted) instead of misbehaving.
#pragma once

#include <cstddef>
#include <cstdint>

namespace zpanxcz {

inline constexpr uint32_t kConfigMagic = 0x5A504E58u;  // "ZPNX"
inline constexpr uint16_t kConfigVersion = 1;
inline constexpr uint32_t kNoUid = 0xFFFFFFFFu;

inline constexpr uint32_t kMaxEntries = 4096;
inline constexpr uint32_t kMaxModules = 64;
inline constexpr uint32_t kMaxNameLen = 128;
inline constexpr uint32_t kMaxPathLen = 256;

// ConfigHeader::flags
enum CfgFlags : uint32_t {
    kCfgReady = 1u << 0,             // daemon finished a consistent write
    kCfgAllowSystemServer = 1u << 1, // let system_server through
    kCfgAllowSystemUid = 1u << 2,    // allow explicitly listed system uids
};

// ConfigEntry::flags
enum EntryFlags : uint16_t {
    kEntryModules = 1u << 0, // load zygisk/<abi>.so modules in this process
    kEntryLsposed = 1u << 1, // allow LSPosed to attach
    kEntryApi = 1u << 2,     // expose the zygisk API at all
    kEntrySystem = 1u << 3,  // matched as system_server / system uid
    kEntryDeny = 1u << 7,    // explicit deny; wins over every other match
};

enum class MatchKind : uint8_t {
    Package = 0,  // nice_name / package name ("com.example", "com.example:svc")
    Process = 1,  // exact process name (nice_name)
    Uid = 2,      // numeric uid
    Wildcard = 3, // matches every non-system uid
};

struct ConfigEntry {
    uint64_t name_hash; // FNV-1a-64 of the name, unused for Uid/Wildcard
    uint32_t uid;       // kNoUid = any uid
    uint16_t flags;     // EntryFlags
    uint8_t kind;       // MatchKind
    uint8_t reserved;
};
static_assert(sizeof(ConfigEntry) == 16, "ABI");

struct ModuleRecord {
    char id[kMaxNameLen];
    char path[kMaxPathLen]; // absolute path to the module .so for the child ABI
    uint16_t flags;
    uint16_t reserved;
};

struct ConfigHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t entry_count;
    uint32_t module_count;
    uint32_t generation; // bumped on every reload
    uint32_t mntns_pid;  // helper process holding the clean mount namespace (0 = none)
    uint32_t reserved;
};
static_assert(sizeof(ConfigHeader) == 32, "ABI");

struct ConfigImage {
    ConfigHeader header;
    ConfigEntry entries[kMaxEntries];
    ModuleRecord modules[kMaxModules];
};

// Deterministic on both sides. Not a security boundary: config memory never
// exists in a non-target process after eviction.
inline constexpr uint64_t fnv1a64(const char* s, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= 1099511628211ull;
    }
    return h;
}

inline uint64_t fnv1a64_cstr(const char* s) {
    uint64_t h = 1469598103934665603ull;
    if (s == nullptr) return h;
    while (*s != '\0') {
        h ^= static_cast<uint8_t>(*s++);
        h *= 1099511628211ull;
    }
    return h;
}

inline bool config_is_valid(const ConfigImage* cfg) {
    if (cfg == nullptr) return false;
    if (cfg->header.magic != kConfigMagic) return false;
    if (cfg->header.version != kConfigVersion) return false;
    if (cfg->header.header_size != sizeof(ConfigHeader)) return false;
    if ((cfg->header.flags & kCfgReady) == 0) return false;
    if (cfg->header.entry_count > kMaxEntries) return false;
    if (cfg->header.module_count > kMaxModules) return false;
    return true;
}

} // namespace zpanxcz
