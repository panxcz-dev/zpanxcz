// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - root daemon (zpanxczd).
//
// Started by the module's service.sh as root. Responsibilities:
//   1. optional clean mount-namespace helper process
//   2. compile /data/adb/zpanxcz/config.toml -> run/config.bin
//   3. wait for zygote (64/32), ptrace-inject the payload into it
//   4. watch for zygote restarts and policy changes and re-apply
// It never exposes a world-accessible socket or file; everything under
// /data/adb/zpanxcz is root-owned 0700/0600.
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "config_compile.hpp"
#include "inject.hpp"

namespace {

constexpr const char* kBaseDir = "/data/adb/zpanxcz";
constexpr const char* kConfigToml = "/data/adb/zpanxcz/config.toml";
constexpr const char* kRunDir = "/data/adb/zpanxcz/run";
constexpr const char* kConfigBin = "/data/adb/zpanxcz/run/config.bin";
constexpr const char* kLogPath = "/data/adb/zpanxcz/logs/zpanxczd.log";

int g_log_fd = -1;

void log_line(const char* fmt, ...) {
    if (g_log_fd < 0) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > static_cast<int>(sizeof(buf) - 2)) n = sizeof(buf) - 2;
    buf[n++] = '\n';
    ssize_t ignored = ::write(g_log_fd, buf, static_cast<size_t>(n));
    (void)ignored;
}

bool read_file(const std::string& path, std::string* out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    *out = ss.str();
    return true;
}

uint64_t mtime_ns(const std::string& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return 0;
    return static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(st.st_mtim.tv_nsec);
}

std::string read_comm(pid_t pid) {
    std::string s;
    if (!read_file("/proc/" + std::to_string(pid) + "/comm", &s)) return {};
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

// Returns the payload ABI directory for a process, based on the ELF header of
// its exe link.
std::string abi_of(pid_t pid) {
    int fd = ::open(("/proc/" + std::to_string(pid) + "/exe").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    unsigned char eh[20] = {};
    ssize_t n = ::read(fd, eh, sizeof(eh));
    ::close(fd);
    if (n < 20) return {};
    uint16_t machine = static_cast<uint16_t>(eh[18] | (eh[19] << 8));
    switch (machine) {
        case 183: return "arm64";  // EM_AARCH64
        case 40: return "arm";     // EM_ARM
        case 62: return "x86_64";  // EM_X86_64
        case 3: return "x86";      // EM_386
        default: return {};
    }
}

std::vector<pid_t> find_zygotes() {
    std::vector<pid_t> out;
    DIR* d = ::opendir("/proc");
    if (d == nullptr) return out;
    while (dirent* e = ::readdir(d)) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        pid_t pid = static_cast<pid_t>(std::atoi(e->d_name));
        if (pid <= 1) continue;
        std::string comm = read_comm(pid);
        if (comm != "zygote64" && comm != "zygote" && comm != "zygote64_secondary" &&
            comm != "zygote_secondary") {
            continue;
        }
        out.push_back(pid);
    }
    ::closedir(d);
    return out;
}

// ---- clean mount namespace helper -----------------------------------------
// Runs forever in its own mount namespace. Evicted children setns() into it
// before specialization, so their final mountinfo contains none of the
// root-manager / module mounts that exist in init's namespace.
[[noreturn]] void run_mntns_helper(bool hide_data_adb) {
    ::prctl(PR_SET_NAME, "zpanxcz-mnt", 0, 0, 0);
    if (::unshare(CLONE_NEWNS) != 0) {
        log_line("mntns helper: unshare failed: %s", std::strerror(errno));
        ::_exit(1);
    }
    // Never propagate anything back to init's namespace.
    ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);
    if (hide_data_adb) {
        // Overmount /data/adb with an empty, inaccessible tmpfs. Trade-off:
        // mountinfo then shows one tmpfs at /data/adb instead of the module
        // mounts and files underneath. See docs/DETECTION_VECTORS.md.
        if (::mount("tmpfs", "/data/adb", "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV,
                    "mode=000") != 0) {
            log_line("mntns helper: tmpfs over /data/adb failed: %s", std::strerror(errno));
        }
    }
    for (;;) ::pause();
}

// Spawns the helper and returns its pid (0 on failure).
pid_t spawn_mntns_helper(bool hide_data_adb) {
    pid_t pid = ::fork();
    if (pid < 0) return 0;
    if (pid == 0) run_mntns_helper(hide_data_adb);
    return pid;
}

bool parse_hide_data_adb() {
    std::string s;
    if (!read_file(kConfigToml, &s)) return true;
    // trivial scan for `hide_data_adb = false`
    std::istringstream in(s);
    std::string line;
    while (std::getline(in, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        auto trim = [](std::string v) -> std::string {
            size_t a = v.find_first_not_of(" \t\r\n");
            size_t b = v.find_last_not_of(" \t\r\n");
            return a == std::string::npos ? std::string() : v.substr(a, b - a + 1);
        };
        if (trim(key) == "hide_data_adb") return trim(val) != "false";
    }
    return true;
}

bool compile_once(uint32_t mntns_pid) {
    zpanxcz::loader::CompileOptions opt;
    opt.config_path = kConfigToml;
    opt.out_path = kConfigBin;
    opt.mntns_pid = mntns_pid;
    std::string err;
    if (!zpanxcz::loader::compile_config(opt, &err)) {
        log_line("compile-config failed: %s", err.c_str());
        return false;
    }
    return true;
}

std::string payload_path_for(const std::string& abi) {
    return std::string(kBaseDir) + "/payload/" + abi + "/libzpanxcz.so";
}

int cmd_daemon() {
    // Ensure runtime dirs.
    ::mkdir(kBaseDir, 0700);
    ::mkdir((std::string(kBaseDir) + "/run").c_str(), 0700);
    ::mkdir((std::string(kBaseDir) + "/logs").c_str(), 0700);
    g_log_fd = ::open(kLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    log_line("zpanxczd starting");

    // Single instance.
    int lock_fd = ::open((std::string(kRunDir) + "/zpanxczd.lock").c_str(),
                         O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd >= 0 && ::flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        log_line("another instance is running");
        return 0;
    }

    const bool hide_adb = parse_hide_data_adb();
    const pid_t helper = spawn_mntns_helper(hide_adb);
    const uint32_t mntns_pid = helper > 0 ? static_cast<uint32_t>(helper) : 0;
    // Persist the helper pid for `compile-config` runs triggered manually.
    {
        int fd = ::open((std::string(kRunDir) + "/mntns.pid").c_str(),
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            std::string s = std::to_string(mntns_pid);
            ssize_t ignored = ::write(fd, s.c_str(), s.size());
            (void)ignored;
            ::close(fd);
        }
    }

    if (!compile_once(mntns_pid)) {
        log_line("initial config compile failed; continuing with empty/failing-closed policy");
    }
    uint64_t last_cfg_mtime = mtime_ns(kConfigToml);

    // pid -> payload currently injected for its ABI
    std::set<std::pair<pid_t, std::string>> injected;

    for (;;) {
        // Policy hot-reload: rebuild config.bin. Live zygote keeps its old
        // mapping until it restarts; children forked afterwards pick up the
        // new file on next zygote start (see docs/ARCHITECTURE.md).
        uint64_t mt = mtime_ns(kConfigToml);
        if (mt != 0 && mt != last_cfg_mtime) {
            if (compile_once(mntns_pid)) {
                last_cfg_mtime = mt;
                log_line("config recompiled");
            }
        }

        for (pid_t pid : find_zygotes()) {
            const std::string abi = abi_of(pid);
            if (abi.empty()) continue;
            if (injected.count({pid, abi}) != 0) {
                // Still alive? if not, ::kill(pid,0) fails and we forget it.
                if (::kill(pid, 0) == 0) continue;
                injected.erase({pid, abi});
            }
            const std::string path = payload_path_for(abi);
            std::string err;
            if (!zpanxcz::loader::inject_payload(pid, path, &err)) {
                log_line("inject into pid %d (%s) failed: %s", pid, abi.c_str(), err.c_str());
                continue;
            }
            injected.insert({pid, abi});
            log_line("injected payload into zygote pid %d (%s)", pid, abi.c_str());
        }

        // Reap the helper if it ever dies; nothing else to do.
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

int cmd_compile_config(uint32_t mntns_pid) {
    const std::string err_prefix = "compile-config: ";
    zpanxcz::loader::CompileOptions opt;
    opt.mntns_pid = mntns_pid;
    std::string err;
    if (!zpanxcz::loader::compile_config(opt, &err)) {
        std::fprintf(stderr, "%s%s\n", err_prefix.c_str(), err.c_str());
        return 1;
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    std::string mode = argc > 1 ? argv[1] : "daemon";
    if (mode == "daemon") return cmd_daemon();
    if (mode == "compile-config") {
        uint32_t mntns_pid = 0;
        for (int i = 2; i + 1 < argc; i++) {
            if (std::strcmp(argv[i], "--mntns-pid") == 0) {
                mntns_pid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
            }
        }
        return cmd_compile_config(mntns_pid);
    }
    if (mode == "mntns-helper") return 0; // only spawned internally
    std::fprintf(stderr, "usage: zpanxczd [daemon|compile-config [--mntns-pid N]]\n");
    return 2;
}
