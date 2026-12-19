// SPDX-License-Identifier: GPL-3.0-or-later
// Host test for the ZPanxcz policy core (the "who may see Zygisk" decision).
// Build:  g++ -std=c++20 -O2 -Wall -Wextra -I native/include
//             native/tests/policy_test.cpp native/src/common/policy.cpp -o policy_test
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "zpanxcz/config.hpp"
#include "zpanxcz/policy.hpp"

using namespace zpanxcz;

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond)                                                                \
    do {                                                                           \
        if (cond) {                                                                \
            g_pass++;                                                              \
        } else {                                                                   \
            g_fail++;                                                              \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                          \
    } while (0)

static ConfigImage make_cfg() {
    ConfigImage img;
    std::memset(&img, 0, sizeof(img));
    img.header.magic = kConfigMagic;
    img.header.version = kConfigVersion;
    img.header.header_size = sizeof(ConfigHeader);
    img.header.flags = kCfgReady;
    return img;
}

static void add_entry(ConfigImage& img, MatchKind kind, const char* name, uint32_t uid,
                      uint16_t flags) {
    ConfigEntry& e = img.entries[img.header.entry_count++];
    e.name_hash = (kind == MatchKind::Package || kind == MatchKind::Process) ? fnv1a64_cstr(name)
                                                                              : 0;
    e.uid = uid;
    e.flags = flags;
    e.kind = static_cast<uint8_t>(kind);
    e.reserved = 0;
}

int main() {
    // ---- fail-closed basics -------------------------------------------------
    CHECK(!evaluate(nullptr, 10123, "com.example", "com.example", false).keep);

    {
        ConfigImage bad = make_cfg();
        bad.header.magic = 0x12345678;
        CHECK(!evaluate(&bad, 10123, "com.example", "com.example", false).keep);
    }
    {
        ConfigImage stale = make_cfg();
        stale.header.version = kConfigVersion + 1;
        CHECK(!evaluate(&stale, 10123, "com.example", "com.example", false).keep);
    }
    {
        ConfigImage notready = make_cfg();
        notready.header.flags = 0;
        CHECK(!evaluate(&notready, 10123, "com.example", "com.example", false).keep);
    }
    {
        ConfigImage empty = make_cfg();
        CHECK(!evaluate(&empty, 10123, "com.example", "com.example", false).keep);
        CHECK(!evaluate(&empty, 10123, "com.example", nullptr, false).keep);
    }
    {
        ConfigImage over = make_cfg();
        over.header.entry_count = kMaxEntries + 1;
        CHECK(!evaluate(&over, 10123, "com.example", "com.example", false).keep);
    }

    // ---- package allowlist with uid binding --------------------------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Package, "com.example", 10123, kEntryModules | kEntryLsposed);
        Decision d = evaluate(&cfg, 10123, "com.example", "com.example", false);
        CHECK(d.keep);
        CHECK(d.modules);
        CHECK(d.lsposed);
        // Same package name, different uid (shared-uid clone / isolated) => deny.
        CHECK(!evaluate(&cfg, 10124, "com.example", "com.example", false).keep);
        // Unknown package => deny.
        CHECK(!evaluate(&cfg, 10123, "com.evil", "com.evil", false).keep);
        // Null / empty names must not crash and must not match.
        CHECK(!evaluate(&cfg, 10123, nullptr, nullptr, false).keep);
        CHECK(!evaluate(&cfg, 10123, "", "", false).keep);
    }

    // ---- uid-agnostic package, process entry, flag combination --------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Package, "com.example", kNoUid, kEntryModules);
        add_entry(cfg, MatchKind::Process, "com.example:push", kNoUid, kEntryLsposed);
        Decision d = evaluate(&cfg, 10500, "com.example:push", "com.example:push", false);
        CHECK(d.keep && d.modules && d.lsposed);
        Decision d2 = evaluate(&cfg, 10500, "com.example", "com.example", false);
        CHECK(d2.keep && d2.modules && !d2.lsposed);
        // Package entries cover every process of the package, including
        // Android's ":suffix" process names; other packages stay hidden.
        CHECK(evaluate(&cfg, 10500, "com.example:other", "com.example:other", false).keep);
        CHECK(!evaluate(&cfg, 10500, "com.other:other", "com.example:other", false).keep);
    }

    // ---- wildcard, explicit deny, system uids -------------------------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Wildcard, nullptr, kNoUid, kEntryModules | kEntryLsposed);
        add_entry(cfg, MatchKind::Package, "com.bank.app", kNoUid, kEntryDeny);

        CHECK(evaluate(&cfg, 10111, "com.anything", "com.anything", false).keep);
        CHECK(!evaluate(&cfg, 10111, "com.bank.app", "com.bank.app", false).keep);
        CHECK(!evaluate(&cfg, 10111, "com.bank.app:remote", "com.bank.app:remote", false).keep);
        // Deny wins even when it is listed before the wildcard.
        ConfigImage cfg2 = make_cfg();
        add_entry(cfg2, MatchKind::Package, "com.bank.app", kNoUid, kEntryDeny);
        add_entry(cfg2, MatchKind::Wildcard, nullptr, kNoUid, kEntryModules);
        CHECK(!evaluate(&cfg2, 10111, "com.bank.app", "com.bank.app", false).keep);
        CHECK(evaluate(&cfg2, 10111, "com.other", "com.other", false).keep);

        // System uid is hidden by default even under a wildcard.
        CHECK(!evaluate(&cfg, 1000, "com.android.phone", "com.android.phone", false).keep);
        CHECK(!evaluate(&cfg, 0, "init", "init", false).keep);

        ConfigImage suid = make_cfg();
        suid.header.flags |= kCfgAllowSystemUid;
        add_entry(suid, MatchKind::Uid, nullptr, 1000, kEntryModules | kEntrySystem);
        Decision ds = evaluate(&suid, 1000, "com.android.phone", "com.android.phone", false);
        CHECK(ds.keep && ds.system && !ds.lsposed);
        CHECK(!evaluate(&suid, 1001, "com.android.other", "com.android.other", false).keep);
    }

    // ---- system_server gating ------------------------------------------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Wildcard, nullptr, kNoUid, kEntryModules);
        CHECK(!evaluate(&cfg, 1000, "system_server", "system_server", true).keep);

        cfg.header.flags |= kCfgAllowSystemServer;
        Decision d = evaluate(&cfg, 1000, "system_server", "system_server", true);
        CHECK(d.keep && d.system && d.lsposed);
    }

    // ---- unknown entry kind fails closed ------------------------------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Package, "com.example", 10123, kEntryModules);
        cfg.entries[0].kind = 99;
        CHECK(!evaluate(&cfg, 10123, "com.example", "com.example", false).keep);
    }

    // ---- deny-only entry -----------------------------------------------------
    {
        ConfigImage cfg = make_cfg();
        add_entry(cfg, MatchKind::Package, "com.example", kNoUid, kEntryDeny);
        CHECK(!evaluate(&cfg, 10123, "com.example", "com.example", false).keep);
    }

    std::printf("policy_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
