# ZPanxcz Detection Vectors and Mitigations

Adversary model: an unprivileged app process (banking, game, Play Integrity
attestation, anti-tamper SDK) that does **not** hold root and is **not**
allowlisted. It can read its own `/proc/self/*`, call any syscall, inspect its
own memory and mount namespace, query system properties and binder services,
and run Play Integrity / SafetyNet style checks. It cannot read root-owned
files or another uid's `/proc/<pid>/{maps,smaps,status,mountinfo}`.

For an allowlisted process the sheet does not apply: by configuration that
process is *supposed* to see Zygisk, exactly like official Zygisk. The default
is evict.

## Vector table

| # | Vector | How a detector sees it | Neutralization in ZPanxcz | Residual / notes |
|---|---|---|---|---|
| 1 | `/proc/self/maps` — payload mapping | anonymous RX mapping, path under `/data/adb`, `memfd:` or deleted `.so` | Evicted child has no payload mapping: config, payload and trampoline pages are munmapped before returning to ART. Payload is manually mapped (not a `.so` in the linker), so it never has a path, `memfd:` or deleted entry. | One 4 KiB anonymous RX page remains (the eviction stub, vector 2). |
| 2 | Unattributed executable anon page | enumerate `r-xp` anon VMAs, compare with ART's JIT / libc regions | Stub page is 4 KiB, contains six instructions and **no strings/ELF headers**. Optional `PR_SET_VMA_ANON_NAME` naming is implemented but off by default (see below). | **Known residual.** A detector that flags *any* unexplained 4 KiB RX page can see it. No in-process approach avoids a final executor; see "Residuals" below. |
| 3 | `dl_iterate_phdr`, `dlsym`, `dlopen(NULL)`, linker solist | payload or module libs appear as shared objects | Payload is never registered with the linker. Module libs only exist in allowlisted processes and are `dlclose`d + unlinked from `r_debug` when `DLCLOSE_MODULE_LIBRARY` is set. | None for non-target processes. |
| 4 | Memory-vs-disk comparison of `libandroid_runtime.so` text | read own mapping of the library and compare with `/system/lib64/libandroid_runtime.so` (hooks left in prologues are a classic Zygisk fingerprint) | In every evicted child the original prologue bytes are restored into its COW text pages, icache flushed, trampoline freed. Text matches the on-disk file again. | None after eviction. During the pre-fork → eviction window no app code runs. |
| 5 | GOT/PLT comparison (`fork`, `unshare`, …) | resolved GOT slots differ from what the linker would produce | The single `fork` GOT hook is rewritten back to libc's `fork` in every child (COW data page). Zygote itself retains it, and zygote `/proc/<pid>/maps`/mem is root-only. | None in app process. |
| 6 | `/proc/self/mountinfo`, `/proc/self/mountstats` | Magisk/module mounts, `/data/adb` bind mounts, overlay/tmpfs traces | Evicted child `setns()`s into the clean namespace *before* specialization unshares and mounts; final mountinfo contains no ZPanxcz or module mounts. | With `hide_data_adb = true` the clean namespace carries one empty tmpfs at `/data/adb`; that is a root-environment artifact, not a ZPanxcz name, and can be disabled (`false`) at the cost of stock `/data/adb` dir visibility. Compare against a stock device's mountinfo before shipping. |
| 7 | `/proc/self/status` — `TracerPid` | ptrace-based injectors leave `TracerPid != 0` | Injection happens only in zygote, and the daemon detaches before zygote forks any app. App processes are never ptraced. | Zygote itself is briefly traced at boot (root-only visibility). |
| 8 | `/proc/self/cmdline`, `environ` | env vars pointing at a loader (`LD_PRELOAD`, `MAGISKTMP`, `ZYGISK_*`), odd argv[0] | No environment variable is set anywhere; Zygisk is not bootstrapped through `ro.dalvik.vm.native.bridge` or `LD_PRELOAD`. Zygote's child argv is set by the original specialization code, unchanged. | None. |
| 9 | System properties (`getprop`, `__system_property_get`) | `ro.zygisk.*`, `persist.zpanxcz.*`, native-bridge props | ZPanxcz sets **no** properties at all. The daemon's control files live under `/data/adb/zpanxcz` (0700 root). | None. |
| 10 | Binder | sniffing/adding services, unexpected transactions from app to system_server/zygote | The payload never talks to servicemanager and registers no binder service. Policy decisions are made locally in the child from an mmapped table; no IPC on the hot path. | None. |
| 11 | `/proc/net/unix`, abstract sockets | named sockets exposing a Zygisk daemon | Only one root-only filesystem socket (`/data/adb/zpanxcz/run/companion.sock`) exists, used only by allowlisted modules in pre-specialize. Not an abstract socket; never opened by non-target processes. | None in non-target processes. |
| 12 | File descriptors (`/proc/self/fd`) | inherited sockets/pipes to a daemon | The clean-mntns fd is closed during eviction; the config fd is closed right after mmap; no other fd is created or inherited. All opens use `O_CLOEXEC`. | None. |
| 13 | Threads (`/proc/self/task`, thread names) | injected worker threads (e.g. anti-unload threads, monitor threads) | Payload creates **no threads** in any process. The mntns helper is a separate process visible only to root (`/proc/<pid>/comm = zpanxcz-mnt`). | None in app process. |
| 14 | Signal handlers, seccomp, ptrace self-attach | unexpected sigaction entries or seccomp filters | Untouched: the payload installs no signal handler and no filter. | None. |
| 15 | SELinux (`/proc/self/attr/current`, `getcon`) | process context not matching the app domain; custom domain/type names in policy | The original `selinux_android_setcontext` runs untouched, so the app lands in its normal `untrusted_app*` domain. No new SELinux type is introduced: the payload/config files reuse `magisk_file` (or the root manager's existing module label). | `sepolicy.rule` adds allow rules to existing types; policy dumps are not readable by apps. Verify no `zpanxcz` string is added to policy by the rules (rules only reference `zygote`, `magisk_file`, `magisk`). |
| 16 | Filesystem probing (`/data/adb`, `/data/local/tmp`, module dirs) | existence/access of root-manager paths | Nothing of ZPanxcz is written outside `/data/adb/zpanxcz` (0700 root). The clean namespace can hide `/data/adb` entirely (`hide_data_adb`). | The existence of the `/data/adb` directory itself is a root-manager artifact, handled (or not) by the root solution, not by ZPanxcz. |
| 17 | String scanning / memory dumps (zygote core, app memory) | grepping for `zygisk`, `zpanxcz`, module ids, `/data/adb` | `.rodata` contains no plaintext identifiers: symbol names, the config path, `system_server`, `fork`, companion socket path are compile-time XOR-obfuscated and decoded to wiped stack buffers on use. Payload is stripped (`-s`), `--build-id=none`, no source paths (`-fno-ident`). | Obfuscation defeats static string scans only; a live memory dump of an allowlisted process reveals decoded stack frames briefly. Non-target processes have nothing to scan after eviction. |
| 18 | `/proc/self/map_files`, `/proc/self/smaps` | file-backed maps, region names, `Shared_*` counters | Payload configurations are covered by vector 1; map_files entries for payload/modules do not exist in evicted processes. | Stub page shows in smaps as plain anonymous private. |
| 19 | Process start timing / thread count anomalies | injection adds measurable delay or threads | Decision path adds ~µs (one call + small table scan + one fork + one setns); no threads. | Within noise of normal zygote fork latency. Measure on device if timing detectors matter. |
| 20 | Kernel-level root detection (KSU/APatch/Magisk traces, `/proc/kallsyms`, mount of magisk, `su` binary) | root solution artifacts unrelated to Zygisk | Out of scope for ZPanxcz; the clean namespace removes mount traces, nothing else is touched. | Root-manager responsibility; Play Integrity will still see unlocked bootloader/verified-boot state. |
| 21 | Zygote / pre-fork child maps viewed by a same-uid sibling | reading `/proc/<pid>/maps` of a process sharing the app uid during the specialization window | The pre-fork child has root uid and zygote domain until `setresuid`; the eviction window after `setresuid` is a few instructions before any app code runs. | Small race window exists in principle; not exploitable by ordinary app code, only by a concurrent same-uid process polling `/proc`. |
| 22 | Zygisk API presence probes (module side) | probe files/props that official Zygisk exposes (e.g. `ro.zygisk.*`) | None exposed. | None. |
| 23 | LSPosed-specific fingerprints (`lspd`, module lists, hook frameworks) | only relevant where LSPosed is injected | LSPosed is loaded only in allowlisted processes; LSPosed's own in-process stealth is its responsibility, ZPanxcz only gates which processes get it. | Allowlisted apps can always detect Zygisk/LSPosed if they try; that is inherent to the feature. |

## Residuals (stated plainly)

1. **4 KiB eviction stub page.** Erasing the last executing code from inside
   the process requires that the final `munmap` + `br return_address` sequence
   run from memory that is not itself removed. ZPanxcz leaves one page with
   six instructions, no ELF header and no strings. `prepare_stub()` contains a
   commented-out `PR_SET_VMA_ANON_NAME` call that can label it as a JIT-like
   mapping (off by default: an odd-sized fake JIT VMA is itself suspicious to
   a careful detector).
   Alternatives considered and rejected:
   - keep the payload mapped and only "hide" it: fails maps scans;
   - restore and never unmap: the whole point is lost;
   - unmap from another thread/process: a second thread is visible in
     `/proc/self/task` and a remote process cannot `munmap` another process's
     memory; `ptrace` from a root daemon would leave `TracerPid` traces and
     ptrace-permission questions;
   - execute the stub from a legitimate mapping (vdso / ART page): those pages
     are read-only or text-compared against disk.
2. **Clean-namespace tmpfs over `/data/adb`.** Optional and visible in
   mountinfo; documented config trade-off.
3. **Allowlisted processes.** By design they see Zygisk, modules and LSPosed.
4. **Root solution state** (unlocked bootloader, KSU/Magisk traces outside
   process mounts) is not something a Zygisk replacement can hide.
5. **Config reload** needs a zygote restart to affect an already-running
   zygote (`config.bin` is mapped at injection time).

## What is deliberately *not* done

- no property spoofing, no `resetprop`, no fake keystore/attestation data;
- no binder service spoofing or system_server hooking by the core;
- no background keep-alive thread, no watchdog in app processes;
- no modifying `/system`, no global overlay mounts from the daemon;
- no named abstract sockets, no world-readable logs;
- no attempt to hide an allowlisted process from itself.
