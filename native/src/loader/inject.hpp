// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <sys/types.h>

namespace zpanxcz::loader {

// Attaches to `pid` (zygote), maps `payload_path` (a linked-at-0, -nostdlib
// ELF blob), calls its entry with (base, mapping_length) and detaches.
// Returns false and fills `err` on failure; the target is restored and
// detached in every case.
bool inject_payload(pid_t pid, const std::string& payload_path, std::string* err);

} // namespace zpanxcz::loader
