// SPDX-License-Identifier: GPL-3.0-or-later
#include "zpanxcz/policy.hpp"

namespace zpanxcz {
namespace {

inline bool entry_matches(const ConfigEntry& e,
                          uint32_t uid,
                          uint64_t pkg_hash,
                          uint64_t pkg_base_hash,
                          uint64_t proc_hash,
                          bool has_proc) {
    switch (static_cast<MatchKind>(e.kind)) {
        case MatchKind::Package:
            if (e.uid != kNoUid && e.uid != uid) return false;
            // Package entries also cover Android process names with a suffix:
            // "com.example" matches "com.example:push" / ":remote".
            return (pkg_hash != 0 && e.name_hash == pkg_hash) ||
                   (pkg_base_hash != 0 && e.name_hash == pkg_base_hash);
        case MatchKind::Process:
            if (e.uid != kNoUid && e.uid != uid) return false;
            return has_proc && proc_hash != 0 && e.name_hash == proc_hash;
        case MatchKind::Uid:
            return e.uid == uid;
        case MatchKind::Wildcard:
            return true;
        default:
            return false; // unknown kind: fail closed
    }
}

// Hash of the part of `name` before the first ':' (the package name of a
// process name), or 0 when there is no suffix.
uint64_t suffix_base_hash(const char* name, bool name_is_null) {
    if (name_is_null) return 0;
    size_t len = 0;
    while (name[len] != '\0' && name[len] != ':') len++;
    if (name[len] != ':') return 0;
    return fnv1a64(name, len);
}

} // namespace

Decision evaluate(const ConfigImage* cfg,
                  uint32_t uid,
                  const char* pkg,
                  const char* proc,
                  bool is_server) {
    Decision d{};
    if (!config_is_valid(cfg)) return d;

    // system_server: only the explicit config switch lets it through.
    if (is_server) {
        if ((cfg->header.flags & kCfgAllowSystemServer) != 0) {
            d.keep = true;
            d.modules = true;
            d.lsposed = true;
            d.system = true;
        }
        return d;
    }

    // System uids are never visible unless the operator opted in and listed
    // the process explicitly.
    if (uid < 10000 && (cfg->header.flags & kCfgAllowSystemUid) == 0) return d;

    const bool has_pkg = pkg != nullptr && pkg[0] != '\0';
    const bool has_proc = proc != nullptr && proc[0] != '\0';
    const uint64_t pkg_hash = has_pkg ? fnv1a64_cstr(pkg) : 0;
    const uint64_t pkg_base_hash = has_pkg ? suffix_base_hash(pkg, false) : 0;
    const uint64_t proc_hash = has_proc ? fnv1a64_cstr(proc) : 0;

    bool matched = false;
    uint16_t flags = 0;
    const uint32_t n = cfg->header.entry_count;
    for (uint32_t i = 0; i < n; i++) {
        const ConfigEntry& e = cfg->entries[i];
        if (!entry_matches(e, uid, pkg_hash, pkg_base_hash, proc_hash, has_proc)) continue;
        if ((e.flags & kEntryDeny) != 0) return d; // explicit deny wins
        matched = true;
        flags |= e.flags;
    }
    if (!matched) return d;

    d.keep = true;
    d.modules = (flags & kEntryModules) != 0;
    d.lsposed = (flags & kEntryLsposed) != 0;
    d.system = (flags & kEntrySystem) != 0;
    return d;
}

} // namespace zpanxcz
