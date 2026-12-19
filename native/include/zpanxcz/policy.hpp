// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - process specialization policy.
//
// Pure logic, no syscalls, no allocation. This is the single place that decides
// whether a freshly forked zygote child is allowed to see ZPanxcz at all.
// Default answer is "evict": if the config is missing, stale, or simply has no
// matching entry, the child is sanitized and the payload is erased before any
// application code runs.
#pragma once

#include <cstdint>

#include "zpanxcz/config.hpp"

namespace zpanxcz {

struct Decision {
    bool keep = false;    // false => evict payload, hooks and mounts
    bool modules = false; // may load zygisk/<abi>.so modules
    bool lsposed = false; // may attach LSPosed
    bool system = false;  // system_server / system uid path
};

// Inputs:
//   uid      - uid argument of nativeForkAndSpecialize / nativeForkSystemServer
//              (the *target* uid, not the current root uid of the zygote child)
//   pkg      - nice_name / package name argument (may be null or "")
//   proc     - process name as it will appear in /proc/self/cmdline (may be null)
//   is_server- true for nativeForkSystemServer / nativeSpecializeAppProcess
//              with system_server
//
// Matching:
//   1. every entry whose kind matches contributes; kEntryDeny on any match
//      forces evict.
//   2. no match at all => evict (default-deny).
//   3. any other match => keep, capabilities are the OR of matched flags.
Decision evaluate(const ConfigImage* cfg,
                  uint32_t uid,
                  const char* pkg,
                  const char* proc,
                  bool is_server);

// Convenience for callers that only have a boolean question.
inline bool should_keep(const ConfigImage* cfg,
                        uint32_t uid,
                        const char* pkg,
                        const char* proc,
                        bool is_server) {
    return evaluate(cfg, uid, pkg, proc, is_server).keep;
}

} // namespace zpanxcz
