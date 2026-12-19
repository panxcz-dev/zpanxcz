# ZPanxcz Configuration Reference

File: `/data/adb/zpanxcz/config.toml` (0600 root). Compiled by `zpanxczd` into
`/data/adb/zpanxcz/run/config.bin`; the payload mmaps the binary form at
zygote injection. **Default policy with no entries: deny-all.**

The parser accepts a strict TOML subset: `[general]`, `[[allow]]`, `key = "string"`,
`key = true|false`, `key = 123`, `key = ["a", "b"]`, `#` comments. A syntax
error rejects the whole file (the previous `config.bin` stays).

## `[general]`

| Key | Default | Meaning |
|---|---|---|
| `allow_system_server` | `false` | keep `system_server` and give it module/LSPosed access |
| `allow_system_uid` | `false` | allow `uid < 10000` processes that are explicitly listed (`uid` or `package`/`process` entries) |
| `hide_data_adb` | `true` | daemon mounts an empty `mode=000` tmpfs over `/data/adb` inside the clean mount namespace used by evicted processes |
| `mode` | `"allowlist"` | accepted for forward compatibility; allowlist is the only mode implemented |

## `[[allow]]`

| Key | Meaning |
|---|---|
| `package = "com.foo"` | matches process name `com.foo` and all `com.foo:<suffix>` processes. Use `"*"` for a wildcard entry. |
| `process = "com.foo:remote"` | exact process-name match only |
| `uid = 10123` | restrict the same block to this uid; alone (no package/process) it is a uid entry. `package`/`process` blocks without `uid` match any uid. |
| `flags = [...]` | capabilities granted when the block matches. If omitted: `["modules", "lsposed", "api"]`. |

Flags:

| Flag | Effect |
|---|---|
| `modules` | load `/data/adb/modules/*/zygisk/<abi>.so` modules and run their callbacks |
| `lsposed` | allow LSPosed to attach (in practice LSPosed's own Zygisk module is loaded via `modules`; the flag documents intent and is reported to policy consumers) |
| `api` | exposed through the Zygisk API surface (implied in practice by `modules`) |
| `system` | marks a process as a system-uid/server entry; informational |
| `deny` | force evict. Checked on every matching entry, wins over wildcard and all other flags. |

Matching details:

- entries are OR-ed; capabilities are the union of matched flags;
- `package = "com.foo"` also matches `com.foo:anything` (prefix before `:`);
- `process` never prefix-matches;
- `deny` on any matching entry returns evict immediately, regardless of order;
- `system_server` never consults the table — it follows `allow_system_server`;
- unknown entry kind / unready config / magic-version mismatch → evict.

## Modules

The compiler scans `/data/adb/modules/<id>/zygisk/` for `arm64.so`, `arm.so`,
`x86_64.so` or `x86.so`. Modules with a `disable` or `remove` file at their
root are skipped. Module root paths are stored in `ConfigImage::modules`; the
payload opens `<root>/zygisk/<abi>.so` at process specialization time (kept
processes only, before privilege drop). Up to 64 modules, 4096 allow entries.

## Applying changes

`zpanxczd` notices `config.toml` mtime changes and recompiles `config.bin`.
Already running zygote still has the old file mapped; restart zygote (or
reboot) for a new policy to take effect. `zpanxczd compile-config
--mntns-pid N` compiles on demand (used by tooling and module scripts).

## Examples

Deny-all except two apps and LSPosed on system_server:

```toml
[general]
allow_system_server = true
allow_system_uid = false
hide_data_adb = true

[[allow]]
package = "com.example.app"
flags = ["modules", "lsposed"]

[[allow]]
package = "com.example.game"
uid = 10234
flags = ["lsposed"]

[[allow]]
package = "com.bank.app"
flags = ["deny"]  # no-op under default deny, protects against future wildcard
```

Wildcard with carve-outs (weakens the guarantee — only for users who need
modules on every app):

```toml
[general]
allow_system_server = true

[[allow]]
package = "*"
flags = ["modules", "lsposed"]

[[allow]]
package = "com.bank.app"
flags = ["deny"]

[[allow]]
package = "com.google.android.gms"
flags = ["deny"]
```

## Policy debugging

`zpanxczd` logs injections and compile results to
`/data/adb/zpanxcz/logs/zpanxczd.log` (root-only). The payload intentionally
does not log from app processes. To verify that a package is evicted, check
from a root shell (e.g. `grep -E 'zpanxcz|anon' /proc/<app_pid>/maps`) — as
non-root you can only verify your own process, which is exactly the point.
