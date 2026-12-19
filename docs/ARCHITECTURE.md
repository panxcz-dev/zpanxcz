# ZPanxcz Architecture

ZPanxcz is a from-scratch Zygisk implementation that keeps the module ABI and
LSPosed compatibility of Zygisk / Zygisk Next but changes the process model:
**Zygisk is present only in processes an explicit allowlist names. Every other
zygote child is sanitized and the payload is erased before any application
code runs.**

```
                         boot
                          │
        ┌─────────────────▼──────────────────┐
        │ zpanxczd (root daemon)             │
        │  • spawns mntns helper             │
        │  • compiles config.toml → config.bin│
        │  • polls /proc for zygote(64)       │
        │  • ptrace-injects payload           │
        └───────┬───────────────────┬────────┘
                │                   │
                │ clean mntns fd    │ ptrace: remote mmap + entry()
                ▼                   ▼
        ┌───────────────┐   ┌─────────────────────────────┐
        │ helper process│   │ zygote / zygote64 (root)    │
        │ (paused in    │   │  libzpanxcz.so blob,        │
        │  clean mntns) │   │  manually mapped, 0 imports │
        └───────────────┘   │  hooks: nativeForkAndSpec…, │
                            │  nativeForkSystemServer,    │
                            │  nativeSpecializeAppProcess,│
                            │  fork() GOT slot            │
                            └──────────────┬──────────────┘
                                           │ fork() per app launch
                                           ▼
                          ┌──────────────────────────────────┐
                          │ pre-forked zygote child (root,   │
                          │ still zygote SELinux domain)     │
                          │                                  │
                          │ policy(ctx) = evaluate(config,   │
                          │   uid, nice_name)                │
                          └───────┬───────────────┬──────────┘
                                  │ keep          │ evict (default)
                                  ▼               ▼
                   ┌────────────────────┐   ┌──────────────────────────────┐
                   │ load zygisk/*.so   │   │ setns(clean mount ns)        │
                   │ preAppSpecialize   │   │ call original JNI function    │
                   │ call original      │   │   (fork→0 cached, setuid,    │
                   │ postAppSpecialize  │   │    setcon, seccomp, mounts)  │
                   │ dlclose opt.       │   │ restore text prologues + GOT │
                   │ payload stays      │   │ unmap config, close fds      │
                   └────────────────────┘   │ tail-call stub: munmap(payload)│
                                            │ → return into ART caller      │
                                            └──────────────────────────────┘
```

## 1. Components

| Component | Runs as | Purpose |
|---|---|---|
| `zpanxczd` | root (module service) | config compiler, mount-ns helper management, injector |
| `zpanxcz-mnt` | root, own mount ns | clean mount namespace snapshot (`setns` target for evicted children) |
| `libzpanxcz.so` payload | zygote (root `u:r:zygote`) | JNI hooks, policy enforcement, module loading, eviction |
| module `zygisk/<abi>.so` | only inside kept processes | unchanged Zygisk v1–v5 modules / LSPosed |

Payload properties:
- linked `-nostdlib`, imported symbols: **none** (no PLT/GOT, no bionic TLS).
  All syscalls go through a raw register-ABI layer (`syscall.hpp`).
- manually mapped by the injector; never registered with the dynamic linker,
  so `dl_iterate_phdr` / `dlsym` / linker namespace enumeration cannot see it.
- self-relocates (`R_*_RELATIVE` only) in `zpanxcz_payload_entry()`.
- no threads, no signal handlers, no heap allocation, no logging in app
  processes.

## 2. Boot and injection sequence

1. `post-fs-data.sh` (runs before zygote is created) prepares
   `/data/adb/zpanxcz` (0700), installs the default config, starts
   `zpanxczd daemon`.
2. The daemon forks the mount-ns helper: it `unshare(CLONE_NEWNS)`s, makes the
   mount tree private and optionally overmounts `/data/adb` with an empty
   000-mode tmpfs. Its pid goes into `ConfigHeader::mntns_pid`.
3. The daemon compiles `config.toml` + scans `/data/adb/modules/*/zygisk/*.so`
   into `/data/adb/zpanxcz/run/config.bin` (magic/version/ready flag, 0600
   root, atomic rename).
4. The daemon polls `/proc/*/comm` for `zygote64` / `zygote` /
   `zygote*_secondary`, reads the ELF class of `/proc/<pid>/exe` to pick the
   matching payload ABI, and injects:
   - `PTRACE_ATTACH` to the main thread,
   - resolve `syscall()` in the target's `libc.so`,
   - remote `mmap(RW)` → write blob → remote `mprotect(RX)`,
   - call `zpanxcz_payload_entry(base, len)` through a breakpoint at the saved
     PC, wait for return, restore registers, detach.
5. The payload maps `config.bin` read-only, opens
   `/proc/<mntns_pid>/ns/mnt`, allocates the 4 KiB eviction stub page and
   installs its hooks. Any failure at this stage restores everything and
   leaves the payload completely inert (fail closed: no Zygisk anywhere).

No global property is written. In particular `ro.dalvik.vm.native.bridge` is
untouched, so nothing about ZPanxcz appears in `getprop` or `/proc/1/environ`.

## 3. Hook points

All hooks are installed **in zygote** and inherited by children. They are
COW-restorable per child.

| Target | Mechanism | Why |
|---|---|---|
| `com_android_internal_os_Zygote_nativeForkAndSpecialize` | inline hook (16 B AArch64 / ≥14 B x86_64) | every normal app launch |
| `com_android_internal_os_Zygote_nativeForkSystemServer` | inline hook | system_server launch |
| `com_android_internal_os_Zygote_nativeSpecializeAppProcess` | inline hook | USAP worker specialization (no fork inside) |
| `libc fork` GOT slot inside `libandroid_runtime.so` | GOT hook | pre-fork result cache; only active during a wrapped call |
| `libandroid_runtime` exported symbols | ELF dynsym lookup (`DT_GNU_HASH`/`DT_HASH`) | no dlsym, no hardcoded offsets |

Targets are exported JNI symbols with stable names; no byte-signature scanning
is required. The wrappers accept 24 pointer-sized argument slots and forward
them verbatim through the trampoline to the original function, so trailing
arguments added in newer Android releases pass through untouched. Only the
slot indices used to read `uid`, `nice_name`, `gid` etc. are version-mapped
(`kForkLayout` / `kUspLayout` in `jni_hooks.cpp`, to be extended per API).

### Pre-fork (Magisk's trick, reused)

`nativeForkAndSpecialize` calls our wrapper *before* the original forks. The
wrapper:

1. evaluates policy from `(uid, nice_name)` in the **zygote** process;
2. calls the real `fork()` itself (`real_fork` resolved from libc's dynsym);
3. parent: sets `g.fork_result = pid`, calls the original through the
   trampoline. The original's internal `fork()` hits the GOT hook, gets the
   cached pid, skips specialization, returns to ART. Parent returns to ART;
4. child: sets `g.fork_result = 0`, runs the pre-specialization logic while it
   is still root in the zygote SELinux domain, then calls the original. The
   original's `fork()` returns cached 0 and it performs the real
   specialization.

This is the only window in which module `.so` files can be `dlopen`ed
(`/data/adb` is not readable once `setresuid`/`setcon` have run).

## 4. Specialization decisions

`evaluate()` (`src/common/policy.cpp`) is pure, allocation-free, and
default-deny:

- invalid/missing/unready config → evict
- `system_server` → keep only if `allow_system_server = true`
- `uid < 10000` → evict unless `allow_system_uid = true` and a matching entry
- otherwise scan the entry table:
  - `Package` matches `nice_name` or the prefix before `:` (so
    `package = "com.foo"` covers `com.foo:remote`) and, if set, the uid;
  - `Process` matches the exact `nice_name`;
  - `Uid` matches the numeric uid;
  - `Wildcard` matches every remaining uid;
  - `deny` on any matching entry forces evict (checked per match, wins over
    both wildcard and other entries);
  - no match → evict; otherwise keep with the OR of matching flags
    (`modules`, `lsposed`, `api`, `system`).

The table is a fixed array (`kMaxEntries = 4096`) of 16-byte records, so a
decision is a linear scan over at most a few dozen entries: sub-microsecond,
no locks, no syscalls.

## 5. Keep path

In the pre-forked child, before the original runs:

1. `load_modules_for_process(env)` — for each `ModuleRecord`, `dlopen` the
   `zygisk/<abi>.so` (libc `dlopen` resolved via dynsym, no imports), look up
   `zygisk_module_entry(api_table*, JNIEnv*)`, hand it a v5-compatible
   `api_table` (`registerModule`, `hookJniNativeMethods`, `pltHookRegister`,
   `exemptFd`, `pltHookCommit`, `connectCompanion`, `setOption`,
   `getModuleDir`, `getFlags`). A module that fails to register is `dlclose`d
   immediately.
2. build `AppSpecializeArgs` (or `ServerSpecializeArgs`) on the stack over the
   forwarded argv slots and call every module's `preAppSpecialize` /
   `preServerSpecialize` (reference-style fields, pointer-compatible layout
   with upstream `zygisk.hpp`).
3. apply write-backs (uid, gid, runtime_flags, se_info, nice_name, …).
4. call the original JNI function through the trampoline; its internal fork
   returns cached 0; the original does unshare/mounts/setresuid/seccomp/setcon
   and returns.
5. restore the `fork` GOT hook in this child (COW), unless the child is a
   child-zygote (`is_child_zygote`) that will fork again and must keep the
   routing hooks.
6. call `postAppSpecialize` / `postServerSpecialize`; honour
   `DLCLOSE_MODULE_LIBRARY` by `dlclose`ing the module and unlinking its
   `link_map` (`elf::unlink_link_map`). Modules that did not set the option or
   that installed hooks keep their library mapped, as on stock Zygisk.
7. return to ART. The payload, config mapping and inline hooks stay in this
   process (it is an allowlisted process by definition).

## 6. Evict path (default for every non-listed process)

Still in the pre-forked child, while root in the zygote domain:

1. **No module code is loaded.** No `dlopen`, no LSPosed, no `api_table`.
2. `setns(clean_mntns_fd, 0)` — switch to the helper's mount namespace so the
   original's own `unshare(CLONE_NEWNS)` + bind mounts start from a tree that
   contains no root-manager or ZPanxcz mounts.
3. call the original through the trampoline. It performs the identical
   specialization (fork cached 0, setresuid/gid, seccomp, mounts, setcon,
   argv fixup) and returns. The process is now a normal untrusted app.
4. restore:
   - inline hooks: original prologue bytes are written back into this
     process's COW text pages, trampoline pages are munmapped, icache flushed;
     `libandroid_runtime.so` text now matches the on-disk file byte-for-byte;
   - `fork` GOT slot: original libc pointer written back (COW data page);
   - config mapping: munmapped; clean-mntns fd: closed.
5. tail-call `evict_and_return(base, size, retval, caller_lr)` (`musttail`), which
   tail-calls the stub page. The stub executes:
   `munmap(base, size); mov x0, retval; br caller_lr` (AArch64) /
   `syscall(SYS_munmap, base, size); mov rax, retval; jmp caller_lr` (x86_64)
   and returns directly into ART's JNI caller.

From that moment the app's address space contains **one 4 KiB anonymous RX
page** (the stub, no strings, six instructions) and nothing else of ZPanxcz.
No thread, no fd, no signal handler, no linker entry, no modified library
text, no extra mapping. The stub page is the documented residual
(see `DETECTION_VECTORS.md`).

Ordering note: step 4's text restore happens *after* `selinux_android_setcontext`
(the child is already `untrusted_app`), which is fine because
`mprotect`/`munmap`/`close` on own memory are permitted in that domain. The
mount namespace switch in step 2 happens *before* privilege drop, where
`CAP_SYS_ADMIN` is still held.

## 7. USAP workers

`nativeForkApp` (USAP pool) needs no wrapper: pool workers inherit the payload
from zygote and are specialized later through `nativeSpecializeAppProcess`.
That wrapper has no fork inside, so it evaluates policy at call time
(`needs_prefork = false`): evicted workers `setns` the clean namespace, call
the original, then restore and evict exactly as above. Kept workers load
modules and run the normal pre/post sequence.

## 8. Clean mount namespace

`zpanxcz-mnt` is forked by the daemon at boot, `unshare(CLONE_NEWNS)`s, makes
the tree `MS_REC|MS_PRIVATE`, and with `hide_data_adb = true` mounts an empty
`mode=000` tmpfs on `/data/adb` inside its namespace. It then sleeps forever.
Evicted children adopt this namespace with one `setns`. The helper is killed
on uninstall. Trade-off: with `hide_data_adb = true` the app's mountinfo shows
one tmpfs on `/data/adb` (no module names, no root-manager mounts); set it to
`false` if you prefer zero extra mount entries and accept the stock visibility
of `/data/adb` contents (mode 0700, unreadable by apps anyway).

## 9. Performance

- Per app launch, non-target: one inline-hook call → policy scan (few dozen
  16-byte entries) → one `fork()` → one `setns()` → original specialization →
  restore (3 `mprotect`+memcpy pairs, 1 GOT store) → one `munmap` → jump.
  No allocation, no dlopen, no threads, no IPC, no binder.
- Target launch: additionally `dlopen` of each module and the normal Zygisk
  callback work.
- Memory while idle in non-target process: 4 KiB (stub page).
- Memory in zygote: payload mapping + config mapping, unreadable to apps.

## 10. Compatibility boundaries

- **Zygisk modules**: source/binary compatible with the public `zygisk.hpp`
  API v1–v5 (`zygisk_module_entry`, `api_table`, `ModuleBase` vtable,
  `AppSpecializeArgs` reference layout). `hookJniNativeMethods` needs the
  per-API `ArtMethod::entry_point_from_jni_` offset table (`art_offsets.hpp`,
  intentionally returns "unsupported" in the skeleton until validated);
  `pltHookRegister/Commit` are implemented on top of the same GOT-slot
  mechanism; `connectCompanion` targets the daemon's root-only socket;
  `getModuleDir` returns an fd for the module root; `exemptFd` records fds but
  does not yet rewrite the zygote `fds_to_ignore` array.
- **LSPosed**: unchanged `zygisk_lsposed` module loads only in processes the
  policy allows (`modules`/`lsposed` flags), including `system_server` when
  `allow_system_server = true`. LSPosed's scope database is not read by
  ZPanxcz; scope must be expressed in the allowlist (or a wildcard).
- **Magisk / KernelSU / APatch**: the daemon is a plain root process started
  from a module script and uses only standard Linux ptrace/mount/setns
  facilities. Mount-namespace and SELinux details differ per root solution and
  are isolated in `post-fs-data.sh`, `sepolicy.rule` and the mntns helper.
- **Android 10–17**: JNI entry symbol names have been stable; the argument
  layouts are the version-dependent part. `kForkLayout`/`kUspLayout` cover
  AOSP 10–16 and must be extended for new releases. UID/package lookup does
  not depend on ART internals; only `hookJniNativeMethods` does.
- **Policy changes at runtime**: `zpanxczd` recompiles `config.bin` when
  `config.toml` changes, but zygote's mapping of the old file stays until
  zygote restarts (reboot or `stop; start` of zygote). A generation-aware
  remap on the zygote side before pre-fork is the intended follow-up.
- **Aborts**: any payload installation failure restores every hook before
  returning; a failed eviction step still performs `munmap` and returns, so a
  partial state is not left behind. A module that crashes only affects
  allowlisted processes.
