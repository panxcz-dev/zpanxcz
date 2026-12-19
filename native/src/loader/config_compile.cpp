// SPDX-License-Identifier: GPL-3.0-or-later
#include "config_compile.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>

namespace zpanxcz::loader {
namespace {

std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) a++;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) b--;
    return s.substr(a, b - a);
}

// Removes a trailing comment outside of quoted strings.
std::string strip_comment(const std::string& s) {
    bool in_str = false;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '"') in_str = !in_str;
        else if (s[i] == '#' && !in_str) return s.substr(0, i);
    }
    return s;
}

bool parse_quoted(const std::string& raw, std::string* out) {
    std::string v = trim(raw);
    if (v.size() < 2 || v.front() != '"' || v.back() != '"') return false;
    *out = v.substr(1, v.size() - 2);
    return true;
}

bool parse_bool(const std::string& raw, bool* out) {
    std::string v = trim(raw);
    if (v == "true") {
        *out = true;
        return true;
    }
    if (v == "false") {
        *out = false;
        return true;
    }
    return false;
}

bool parse_flags(const std::string& raw, uint16_t* out, std::string* err) {
    std::string v = trim(raw);
    if (v.empty()) return false;
    if (v.front() != '[' || v.back() != ']') {
        *err = "flags must be a [\"...\"] list";
        return false;
    }
    uint16_t flags = 0;
    size_t i = 1;
    const size_t end = v.size() - 1;
    while (i < end) {
        while (i < end && (std::isspace(static_cast<unsigned char>(v[i])) || v[i] == ',')) i++;
        if (i >= end) break;
        if (v[i] != '"') {
            *err = "flags list expects quoted strings";
            return false;
        }
        size_t j = v.find('"', i + 1);
        if (j == std::string::npos || j > end) {
            *err = "unterminated string in flags";
            return false;
        }
        std::string f = v.substr(i + 1, j - i - 1);
        if (f == "modules") flags |= kEntryModules;
        else if (f == "lsposed") flags |= kEntryLsposed;
        else if (f == "api") flags |= kEntryApi;
        else if (f == "system") flags |= kEntrySystem;
        else if (f == "deny") flags |= kEntryDeny;
        else {
            *err = "unknown flag: " + f;
            return false;
        }
        i = j + 1;
    }
    *out = flags;
    return true;
}

struct AllowBlock {
    bool active = false;
    std::string package, process;
    uint32_t uid = kNoUid;
    uint16_t flags = 0;
    bool has_flags = false;
};

bool has_so(const std::string& dir) {
    // Official Zygisk module naming: zygisk/<android-abi>.so. Only 64-bit
    // ABIs are supported by the current payload.
    static const char* kAbis[] = {"arm64-v8a.so", "x86_64.so"};
    for (const char* abi : kAbis) {
        std::string p = dir + "/" + abi;
        struct stat st {};
        if (::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode)) return true;
    }
    return false;
}

uint32_t scan_modules(const std::string& modules_dir, ModuleRecord* out, uint32_t max) {
    DIR* d = ::opendir(modules_dir.c_str());
    if (d == nullptr) return 0;
    uint32_t n = 0;
    while (dirent* e = ::readdir(d)) {
        if (e->d_name[0] == '.') continue;
        if (n >= max) break;
        std::string root = modules_dir + "/" + e->d_name;
        struct stat st {};
        if (::stat(root.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        // Disabled / pending-removal modules are not loaded.
        std::string disable = root + "/disable";
        std::string remove = root + "/remove";
        if (::access(disable.c_str(), F_OK) == 0) continue;
        if (::access(remove.c_str(), F_OK) == 0) continue;
        std::string zdir = root + "/zygisk";
        if (::stat(zdir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        if (!has_so(zdir)) continue;

        ModuleRecord& rec = out[n];
        std::memset(&rec, 0, sizeof(rec));
        std::snprintf(rec.id, sizeof(rec.id), "%s", e->d_name);
        std::snprintf(rec.path, sizeof(rec.path), "%s", root.c_str());
        rec.flags = 0;
        n++;
    }
    ::closedir(d);
    return n;
}

bool write_atomic(const std::string& path, const ConfigImage& img, std::string* err) {
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        *err = "cannot open " + tmp;
        return false;
    }
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&img);
    size_t left = sizeof(img);
    while (left > 0) {
        ssize_t w = ::write(fd, p, left);
        if (w <= 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            *err = "short write to " + tmp;
            return false;
        }
        p += w;
        left -= static_cast<size_t>(w);
    }
    ::fsync(fd);
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        *err = "rename failed for " + path;
        return false;
    }
    return true;
}

} // namespace

bool compile_config(const CompileOptions& opt, std::string* err) {
    std::ifstream in(opt.config_path);
    if (!in) {
        *err = "cannot read " + opt.config_path;
        return false;
    }

    struct {
        bool allow_system_server = false;
        bool allow_system_uid = false;
    } general;
    std::vector<AllowBlock> blocks;
    bool in_general = false;
    AllowBlock cur;

    auto flush_block = [&]() -> bool {
        if (!cur.active) return true;
        if (cur.package.empty() && cur.process.empty() && cur.uid == kNoUid) {
            *err = "[[allow]] block has no package/process/uid";
            return false;
        }
        if (!cur.has_flags) cur.flags = kEntryModules | kEntryLsposed | kEntryApi;
        blocks.push_back(cur);
        cur = AllowBlock{};
        return true;
    };

    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        lineno++;
        std::string s = trim(strip_comment(line));
        if (s.empty()) continue;
        if (s == "[general]") {
            if (!flush_block()) return false;
            in_general = true;
            continue;
        }
        if (s == "[[allow]]") {
            if (!flush_block()) return false;
            in_general = false;
            cur.active = true;
            continue;
        }
        size_t eq = s.find('=');
        if (eq == std::string::npos) {
            *err = "line " + std::to_string(lineno) + ": expected key = value";
            return false;
        }
        std::string key = trim(s.substr(0, eq));
        std::string val = trim(s.substr(eq + 1));

        if (in_general) {
            if (key == "allow_system_server") {
                if (!parse_bool(val, &general.allow_system_server)) {
                    *err = "line " + std::to_string(lineno) + ": bad boolean";
                    return false;
                }
            } else if (key == "allow_system_uid") {
                if (!parse_bool(val, &general.allow_system_uid)) {
                    *err = "line " + std::to_string(lineno) + ": bad boolean";
                    return false;
                }
            } else if (key == "hide_data_adb" || key == "mode") {
                // handled by the daemon / documented, accepted for forward compat
            } else {
                *err = "line " + std::to_string(lineno) + ": unknown key in [general]: " + key;
                return false;
            }
            continue;
        }
        if (!cur.active) {
            *err = "line " + std::to_string(lineno) + ": key outside of a section";
            return false;
        }
        if (key == "package") {
            if (!parse_quoted(val, &cur.package)) {
                *err = "line " + std::to_string(lineno) + ": bad package string";
                return false;
            }
        } else if (key == "process") {
            if (!parse_quoted(val, &cur.process)) {
                *err = "line " + std::to_string(lineno) + ": bad process string";
                return false;
            }
        } else if (key == "uid") {
            char* endp = nullptr;
            unsigned long v = std::strtoul(val.c_str(), &endp, 0);
            if (endp == val.c_str() || *endp != '\0') {
                *err = "line " + std::to_string(lineno) + ": bad uid";
                return false;
            }
            cur.uid = static_cast<uint32_t>(v);
        } else if (key == "flags") {
            if (!parse_flags(val, &cur.flags, err)) {
                *err = "line " + std::to_string(lineno) + ": " + *err;
                return false;
            }
            cur.has_flags = true;
        } else {
            *err = "line " + std::to_string(lineno) + ": unknown key in [[allow]]: " + key;
            return false;
        }
    }
    if (!flush_block()) return false;

    static ConfigImage img; // large; keep off the stack
    std::memset(&img, 0, sizeof(img));
    img.header.magic = kConfigMagic;
    img.header.version = kConfigVersion;
    img.header.header_size = sizeof(ConfigHeader);
    img.header.flags = kCfgReady;
    if (general.allow_system_server) img.header.flags |= kCfgAllowSystemServer;
    if (general.allow_system_uid) img.header.flags |= kCfgAllowSystemUid;
    img.header.generation = static_cast<uint32_t>(::time(nullptr));
    img.header.mntns_pid = opt.mntns_pid;

    if (blocks.size() > kMaxEntries) {
        *err = "too many [[allow]] entries";
        return false;
    }
    uint32_t n = 0;
    for (const AllowBlock& b : blocks) {
        auto add = [&](uint8_t kind, uint64_t hash, uint32_t uid) {
            ConfigEntry& e = img.entries[n++];
            e.name_hash = hash;
            e.uid = uid;
            e.flags = b.flags;
            e.kind = kind;
            e.reserved = 0;
        };
        if (!b.package.empty()) {
            if (b.package == "*") add(static_cast<uint8_t>(MatchKind::Wildcard), 0, b.uid);
            else add(static_cast<uint8_t>(MatchKind::Package), fnv1a64_cstr(b.package.c_str()), b.uid);
        }
        if (!b.process.empty()) {
            if (b.process == "*") add(static_cast<uint8_t>(MatchKind::Wildcard), 0, b.uid);
            else add(static_cast<uint8_t>(MatchKind::Process), fnv1a64_cstr(b.process.c_str()), b.uid);
        }
        if (b.uid != kNoUid && b.package.empty() && b.process.empty()) {
            add(static_cast<uint8_t>(MatchKind::Uid), 0, b.uid);
        }
    }
    img.header.entry_count = n;

    uint32_t m = scan_modules(opt.modules_dir, img.modules, kMaxModules);
    img.header.module_count = m;

    if (!write_atomic(opt.out_path, img, err)) return false;
    return true;
}

} // namespace zpanxcz::loader
