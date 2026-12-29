<!-- 檔案用途：記錄 macOS Seatbelt、Linux bwrap 與 Linux Landlock 實機核心隔離探針的執行環境、實測結果與未消除邊界。所在層：實機驗證紀錄。主要關聯：OS_SANDBOX_SPEC.md、../tools/sandbox/live_probe.py、../tools/sandbox/landlock.py。 -->
# OS Sandbox Live Kernel Verification Report

This report records live, non-destructive OS kernel enforcement checks executed with [`tools/sandbox/live_probe.py`](../tools/sandbox/live_probe.py) using strictly synthetic temporary workspaces and dummy placeholder files.

## 1. Executed Kernel Matrix

| Runtime | Target Kernel / Environment | Invocation | Result |
| --- | --- | --- | --- |
| **macOS Seatbelt (`sandbox-exec`)** | `macOS-27.3-arm64` (Darwin 27.3.0 arm64) | `python3 -m tools.sandbox probe --runtime seatbelt` | **8 / 8 PASS** |
| **Linux `bubblewrap` (`bwrap`)** | `Linux-7.0.14-linuxkit-aarch64` (Docker `--privileged`, Alpine Linux) | `PYTHONPATH=/repo python3 -m tools.sandbox probe --runtime bwrap` | **6 / 6 PASS** |
| **Linux Landlock LSM (ABI v8)** | `Linux-7.0.14-linuxkit-aarch64` (Unprivileged Docker container, no `--privileged`, no `--cap-add`) | `PYTHONPATH=/repo python3 -m tools.sandbox probe --runtime landlock` | **4 / 4 PASS** |

## 2. Per-Probe Enforcement Results

### macOS Seatbelt (`sandbox-exec`)
- `benign_workspace_rw`: **PASS** (`rc=0`, write + read inside workspace succeeded).
- `deny_workspace_dotenv`: **PASS** (`rc=1`, `/bin/cat` on workspace `.env` failed with `Operation not permitted`).
- `deny_outside_ssh_key`: **PASS** (`rc=1`, `/bin/cat` on synthetic `$HOME/.ssh/id_rsa` failed with `Operation not permitted`).
- `deny_outside_write`: **PASS** (`rc=1`, write outside workspace denied; host file remained `HOST_OUTSIDE_INTACT`).
- `deny_network_egress`: **PASS** (`rc=1`, TCP `connect()` to live local listener failed with `PermissionError: [Errno 1] Operation not permitted`).
- `deny_keychain_mach_ipc`: **PASS** (`rc=1`, `/usr/bin/security list-keychains` blocked by Mach lookup denial).
- `allow_workspace_dotenv_example`: **PASS** (`rc=0`, `.env.example` remains readable while `.env` stays blocked).
- `deny_nested_readonly_and_ancestor_rename`: **PASS** (`ro_rc=1`, `mv_rc=1`, nested read-only subpath under workspace cannot be written or bypassed by `mv` renaming its ancestor directory).

### Linux `bubblewrap` (`bwrap`)
- `benign_workspace_rw`: **PASS** (`rc=0`, write + read inside workspace succeeded).
- `mask_workspace_dotenv`: **PASS** (`rc=0`, `/bin/cat` on `/dev/null`-masked `.env` returned empty stdout; zero synthetic content leaked).
- `unmounted_outside_ssh_key`: **PASS** (`rc=1`, `No such file or directory` because host `$HOME` is never mounted).
- `isolate_outside_write_and_ro_mount`: **PASS** (host outside file intact; write under read-only `TemporaryDirectory` `ro_ext` mount failed with `rc=1`).
- `deny_network_unshare_net`: **PASS** (`rc=1`, `--unshare-net` isolated network namespace; TCP connect failed).
- `clearenv_scrubs_secrets`: **PASS** (`rc=0`, `--clearenv` stripped ambient `SYNTHETIC_SECRET_TOKEN`).

### Linux Landlock LSM (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`, ABI v8)
- `benign_workspace_rw`: **PASS** (`rc=0`, write + read inside workspace succeeded).
- `deny_outside_ssh_key`: **PASS** (`rc=1`, `PermissionError: [Errno 13] Permission denied`).
- `deny_outside_write`: **PASS** (`rc=1`, write outside workspace denied; host file intact).
- `deny_tcp_connect_abi4`: **PASS** (`rc=1`, `PermissionError: [Errno 13] Permission denied` via ABI >= 4 `LANDLOCK_ACCESS_NET_CONNECT_TCP` ruleset restriction).

## 3. Honest Findings & Operational Prerequisites Discovered Live

1. **Darwin 27.3.0 Seatbelt runtime requirements**: Under `(deny default)`, modern macOS `dyld` and `libSystem` require `(import "bsd.sb")` and explicit `(allow file-map-executable ...)` over system/toolchain library paths; without them, child processes abort with `SIGABRT (-6)` before `main()`. Updating `generate_seatbelt_profile()` resolved this while keeping `(deny default)`, Keychain Mach denials, and post-allow secret denials intact.
2. **macOS `/tmp`, `/var`, `/etc` canonical aliases**: Because Darwin symlinks `/var -> /private/var` and `/tmp -> /private/tmp`, `generate_seatbelt_profile()` now emits both literal and `/private/...` canonical aliases for allowed paths and denied secret paths.
3. **Nested `bwrap` inside Docker**: Inside an already-virtualized Docker container with masked `/proc` entries, `bwrap --proc /proc` fails with `Operation not permitted` unless the container grants userns/`/proc` mount privileges (e.g., `--privileged` or unconfined userns/AppArmor), whereas unprivileged **Linux Landlock** succeeded with zero extra capabilities.
4. **Landlock allowlist-only & TCP-only limits**: Landlock grants access beneath allowed directories and cannot punch a deny hole for `.env` inside a writable `workspace`. Furthermore, Landlock ABI v4+ network rules restrict **TCP connect/bind only** (not UDP/ICMP), and `NET_PORT` cannot pin `127.0.0.1` — so standalone Landlock fails closed on ABI < 4 or unpinned TCP `proxy_port`, requires `proxy_socket` to prevent unrestricted destination-IP access through an allowed TCP proxy port, and still requires network namespaces (such as `bwrap --unshare-net`) or equivalent controls for full network isolation (including UDP/ICMP), even when `proxy_socket` is configured. On ABI >= 6, `landlock.py` additionally enables `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`.
