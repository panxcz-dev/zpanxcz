# ZPanxcz

A transparent remake of Zygisk. Same module ABI and LSPosed compatibility as
Zygisk / Zygisk Next, with one structural change: **nothing of Zygisk exists in
a process that was not explicitly allowlisted.**

- Default policy: **deny-all**. Unknown package, missing config, invalid
  config — all evict.
- A non-target process is specialized exactly as on stock Android and the
  payload is unmapped before any application code runs.
- No `ro.dalvik.vm.native.bridge` property, no `LD_PRELOAD`, no global mount
  visible in the app, no named socket, no background thread in app processes,
  no plaintext identifier strings in `.rodata`.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, injection,
  hook points, keep/evict paths, eviction protocol, compatibility boundaries.
- [`docs/DETECTION_VECTORS.md`](docs/DETECTION_VECTORS.md) — vector-by-vector
  table (maps, status, mountinfo, sepolicy, binder, props, threads, strings,
  …), what ZPanxcz does about each, and the honest residuals.
- [`docs/CONFIG.md`](docs/CONFIG.md) — allowlist config reference.

## Repository layout

```
zpanxcz/
├── module/                       flashable Magisk/KernelSU module tree
│   ├── module.prop
│   ├── customize.sh, post-fs-data.sh, service.sh, uninstall.sh
│   ├── config.toml.default       installed to /data/adb/zpanxcz/config.toml
│   ├── sepolicy.rule             Magisk-only rules (reuse existing types)
│   ├── META-INF/com/google/android/{update-binary,updater-script}
│   ├── bin/<abi>/zpanxczd        built
│   └── payload/<abi>/libzpanxcz.so  built payload blob
├── config/zpanxcz.toml           reference config
├── native/
│   ├── CMakeLists.txt
│   ├── build.sh
│   ├── include/zpanxcz/
│   │   ├── config.hpp            16-byte entries, fixed-layout config.bin
│   │   ├── policy.hpp            pure decision logic (host-testable)
│   │   ├── obfuscate.hpp         compile-time XOR strings
│   │   ├── syscall.hpp           raw syscall layer, icache flush, VMA name
│   │   ├── elf.hpp               /proc/self/maps, dynsym lookup, relocs, link_map unlink
│   │   ├── hook.hpp              InlineHook / GotHook primitives
│   │   └── zygisk_api.hpp        Zygisk v5 module ABI (api_table, args views)
│   ├── src/common/               policy, elf, hook, runtime (freestanding memcpy)
│   ├── src/payload/              entry, jni_hooks, evict (stub page), module
│   ├── src/loader/               main daemon, config compiler, ptrace injector
│   └── tests/policy_test.cpp     host test for the policy core
└── docs/
```

## Build

Requirements: Android NDK r26+ (clang with `[[clang::musttail]]`), CMake 3.22+,
Ninja, `zip`. Supported ABIs: `arm64-v8a` and `x86_64` (32-bit payloads are
not implemented yet; 32-bit-only devices are skipped by the module scripts).
Module libraries follow the official Zygisk layout:
`<module>/zygisk/arm64-v8a.so` / `x86_64.so`.

```sh
export NDK=/path/to/android-ndk-r26
cd zpanxcz/native
./build.sh all          # arm64 + x86_64 -> module/{bin,payload}/<abi>/, packages out/zpanxcz.zip
./build.sh arm64        # one ABI
./build.sh test         # host g++ test of the policy core (no NDK needed)
```

Upload `out/zpanxcz.zip` in Magisk / KernelSU / APatch, reboot, then edit
`/data/adb/zpanxcz/config.toml` (see `docs/CONFIG.md`) and restart zygote.

Build checks enforced by `build.sh`: the payload has no `DT_NEEDED` imports
and is linked `-nostdlib` at vaddr 0 with an exported entry point.

## Zygisk Next compatibility notes

Checked against the upstream Zygisk Next repository and its official module
sample (`5ec1cff/ZygiskNextModuleSample`) plus Magisk's `zygisk-module-sample`:

- Classic Zygisk modules ship `zygisk/<android-abi>.so`
  (`arm64-v8a.so`, `armeabi-v7a.so`, `x86.so`, `x86_64.so`). ZPanxcz's loader
  and config compiler use exactly this naming (64-bit ABIs built today).
- The installer follows the sample's conventions: refuses recovery installs,
  checks `$ARCH`, and keeps only the matching ABI's daemon/payload.
- Zygisk Next's extra `zn_modules.txt` / `zygisk_next_api.h` mechanism
  (injecting into init-spawned services such as `adbd`) is a separate API
  from the classic Zygisk ABI and is **not** implemented here. Classic Zygisk
  modules and LSPosed are.
- Upstream Zygisk Next source is no longer published (repository now carries
  only the README and public API header), so this tree is an independent
  implementation of the documented ABI.

## Status of this tree

This repository is an implementation skeleton with complete core logic; the
items below are deliberately marked where platform data is required and must
be validated on a device:

- `art_entry_point_offset()` (needed only by `hookJniNativeMethods`) returns
  0 until a per-API `ArtMethod` offset table is filled and validated; module
  hooks through that one API call are refused rather than misapplied.
- `Api::exemptFd` records fds but does not yet merge them into zygote's
  `fds_to_ignore` argument.
- Per-Android-version JNI argv slot layouts cover AOSP 10–16 (`kForkLayout`,
  `kUspLayout`); new releases need a table row.
- Only 64-bit ABIs (`arm64-v8a`, `x86_64`) are built; 32-bit zygote processes
  (armeabi-v7a / x86) are not intercepted yet.
- `sepolicy.rule` allow rules and the mount-namespace snapshot ordering
  relative to Magisk/KernelSU module mounts must be checked against
  `dmesg | grep avc` on each root solution.
- Policy hot-reload requires a zygote restart.

The host-testable policy core and the loader/common C++ compile and are tested
with host g++ (`./build.sh test`: 31 checks). The payload compiles only under
the Android NDK clang toolchain with `jni.h`; it was not compiled here because
no NDK is installed in this environment.

## License

GPL-3.0-or-later. The Zygisk API layout mirrors Magisk's public `zygisk.hpp`
(0BSD, John Wu) for binary compatibility; the implementation is independent.
