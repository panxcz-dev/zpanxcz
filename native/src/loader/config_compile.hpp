// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - config compiler (root daemon side).
#pragma once

#include <string>

#include "zpanxcz/config.hpp"

namespace zpanxcz::loader {

struct CompileOptions {
    std::string config_path = "/data/adb/zpanxcz/config.toml";
    std::string out_path = "/data/adb/zpanxcz/run/config.bin";
    std::string modules_dir = "/data/adb/modules";
    uint32_t mntns_pid = 0; // clean mount-namespace helper, 0 = disabled
};

// Parses the TOML subset documented in docs/CONFIG.md, scans module dirs for
// zygisk modules and atomically replaces `out_path`. Returns false and fills
// `err` on malformed input; the old config.bin is left untouched in that case.
bool compile_config(const CompileOptions& opt, std::string* err);

} // namespace zpanxcz::loader
