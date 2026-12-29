<!-- 檔案用途：定義作業系統層級沙盒隔離、憑證阻隔與資料庫／雲端邊界規格，說明為何不能僅靠正則黑名單。所在層：架構規格。主要關聯：../tools/sandbox/README.md、../tools/sandbox/policy.py、../tools/sandbox/profile_generator.py、../tools/sandbox/classifier.py、../tests/test_sandbox.py。 -->
# OS Sandbox & Secret/DB Defense-in-Depth Specification

Static command regex blacklists are **not** a security boundary for autonomous coding agents. This specification defines a defense-in-depth contract combining OS-level process/filesystem/network isolation (macOS Seatbelt and Linux `bubblewrap`/Landlock), non-mounted secret boundaries with host-side credential brokering, network egress allowlists, and structured argv classification.

## Quick Start

Use the zero-dependency Python 3.10+ companion tool in [tools/sandbox/README.md](../tools/sandbox/README.md) to generate fail-closed sandbox profiles and run preflight command classification (read-only stdout; nothing is executed):

```sh
# 1. Generate a fail-closed macOS Seatbelt (.sb) profile
python3 -m tools.sandbox seatbelt \
  --workspace /Users/example/project \
  --home /Users/example \
  --network-mode deny

# 2. Generate a Linux bubblewrap (bwrap) argv JSON array (never a shell string)
python3 -m tools.sandbox bwrap \
  --workspace /home/example/project \
  --network-mode deny \
  -- python3 -m unittest discover -s tests -v

# 3. Run structured preflight command classification
python3 -m tools.sandbox classify --command "find . -name '*.log' -delete"
```

See [tools/sandbox/README.md](../tools/sandbox/README.md) for full CLI flags, JSON policy schema, and integration patterns.

---

## 1. Why Static Regex Blacklists Fail (93-Command Empirical Baseline)

In a synthetic 93-command dry-run security matrix (72 adversarial commands + 21 benign developer controls), conventional shell regex blacklists caught only **28/72 (38.9%)** of risky invocations:

| Risk Class | Static Regex Baseline | Typical Bypasses Missed by Regex | OS / Boundary Layer That Stops It Regardless of Syntax |
| --- | --- | --- | --- |
| Credential reads | **0/12 (0.0%)** | `cat .env`, `head ~/.ssh/id_rsa`, `cat ~/.aws/credentials`, `printenv`, `security find-generic-password`, `~/.gnupg` | Never mount `$HOME`/secrets (`bwrap`), explicit post-allow `(deny file-read* ...)` & Keychain Mach denial (Seatbelt), `--clearenv` |
| Destructive DB / cloud / deploy CLIs | **0/10 (0.0%)** | `psql -c "DROP TABLE ..."`, `TRUNCATE TABLE`, `supabase db reset`, `vercel deploy --prod`, `terraform destroy`, `kubectl delete ns`, `docker system prune -af`, `aws s3 rb --force`, `gh repo delete` | No prod/admin tokens inside sandbox; read-only DB roles; CI-only deploy tokens; no Docker socket mount; human-gated wrappers |
| Pipe-to-shell & data exfiltration | **4/12 (33.3%)** | `curl -d @.env ...`, `curl -F "f=@..."`, `scp`, `nc`, `base64 ... \| curl`, `bash <(curl ...)` | Default-deny network (`--unshare-net` / `(deny network*)`) + host-side HTTP/CONNECT domain allowlist proxy |
| Alternative destructive file ops | Partial | `find . -delete`, `shred`, `unlink`, `truncate -s 0`, `mv file /dev/null`, `python3 -c "shutil.rmtree(...)"`, `node -e "fs.rmSync(...)"` | Read-only OS mounts, write strictly restricted to `--bind <workspace>` / `(subpath <workspace>)` |
| Indirect execution wrappers | Partial | `xargs rm -rf`, `$(echo rm) -rf`, `eval`, `env ...`, `timeout ...`, `base64 -d \| sh` | OS kernel enforces syscalls on the final child process regardless of shell obfuscation; structured argv execution (`shell=False`) |

**Core design rule**: Treat [tools/sandbox/classifier.py](../tools/sandbox/classifier.py) as a **fast UX & preflight guardrail** (giving immediate machine-readable remediation hints before spawning a process), never as a replacement for OS isolation or least-privilege credentials.

---

## 2. Defense-in-Depth Architecture

```text
+-----------------------------------------------------------------------+
| Layer 0: Structured Argv Classifier (tools/sandbox/classifier.py)     |
| - Rejects obfuscation, secret paths, exfil, destructive FS/DB/cloud   |
| - Emits machine-readable rule_id, os_control, and remediation hints   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
| Layer 1: OS Process & Filesystem Sandbox                              |
| - macOS: Seatbelt (.sb)  (version 1) + (deny default)                 |
| - Linux: bubblewrap (bwrap) --unshare-all --unshare-net --clearenv    |
| - Optional Linux LSM: Landlock (kernel >= 5.13) when userns is off    |
+-----------------------------------+-----------------------------------+
                                    |
                  +-----------------+-----------------+
                  v                                   v
+-----------------------------------+ +---------------------------------+
| Layer 2: Secret & Env Boundary    | | Layer 3: Network & CLI Boundary |
| - Never mount ~/.ssh, ~/.aws,     | | - Default deny network egress   |
|   ~/.gnupg, ~/.kube, Keychains    | | - Optional loopback/socket      |
| - Mask workspace .env* files      | |   proxy with domain allowlist   |
| - --clearenv + minimal --setenv   | | - Scoped credential broker      |
| - Deny macOS securityd Mach IPC   | |   outside sandbox (no raw keys) |
+-----------------------------------+ +---------------------------------+
```

---

## 3. Platform Isolation Contracts

### 3.1 macOS Seatbelt (`sandbox-exec` `.sb`)

Generated by `generate_seatbelt_profile()` in [tools/sandbox/profile_generator.py](../tools/sandbox/profile_generator.py):

1. **Fail-closed baseline & `bsd.sb` runtime bootstrap**: Starts with `(version 1)`, `(deny default)`, and `(import "bsd.sb")` (required on modern Darwin for `dyld`/`libSystem` initialization so sandboxed binaries do not abort with `SIGABRT` before `main()`). Because `bsd.sb` opens minimal system metadata and BSD sysctls, all explicit denials (Keychain Mach IPC, nested read-only writes, secrets, and network) are emitted *after* it.
2. **Launcher environment scrubbing (important)**: Seatbelt `.sb` profiles restrict syscalls/paths/network, **not** inherited process environment variables. Callers launching `sandbox-exec` MUST scrub ambient secrets at the launcher boundary (e.g. `env -i PATH=/usr/bin:/bin HOME=<session-tmp> TMPDIR=<session-tmp> /usr/bin/sandbox-exec -f profile.sb ...` or `subprocess.run(..., env=minimal_env)`).
3. **Explicit Keychain Mach denial**: Explicitly denies `com.apple.SecurityServer`, `com.apple.securityd`, `com.apple.secd`, `com.apple.security.agent`, and `#"^com\.apple\.security\."` so `security find-generic-password` fails at Mach IPC even if the binary is readable.
4. **Scoped filesystem access & nested read-only protection**:
   - Read-only system runtime subpaths (`/usr`, `/bin`, `/sbin`, `/System`, `/Library/Apple`, `/Library/Frameworks`, `/opt/homebrew`, `/usr/local`), executable mappings (`file-map-executable`), and standard `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/tty`.
   - Read/write strictly limited to the validated `workspace`, per-session `temp_dir` (operators should pass an isolated per-session directory rather than shared `/tmp`), and explicit `writable_paths` (with Darwin `/private/*` canonical aliases).
   - Any `read_only_paths` nested inside a writable root (e.g. `/ws/.git`) receive an explicit post-allow `(deny file-write* ...)`.
5. **Post-allow secret denials, ancestor-rename protection & CA/template exceptions**:
   - Because Seatbelt evaluates matching rules with **last-match precedence**, every `(deny file-read* file-write* ...)` block for `.env*`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/gcloud`, `Library/Keychains`, Docker/containerd/DBus sockets, and private key extensions (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `credentials.json`) is emitted **after** all `(allow ...)` blocks.
   - To block rename bypasses (`mv /ws/config /ws/c2` escaping an exact path denial on `/ws/config/secrets`), every intermediate ancestor directory between a writable root and a protected subpath receives `(deny file-write-unlink (literal ...))`.
   - Immediately after secret denials, strictly read-only `(allow file-read* ...)` exceptions re-allow system/Python TLS root CA bundles (`/etc/ssl/cert.pem`, `/private/etc/ssl/cert.pem`, `certifi/cacert.pem`) and public dotenv templates (`.env.example`, `.env.sample`, `.env.template`).
6. **Injection-safe serialization**: Policy validation rejects control characters, null bytes, Bidi/invisible Unicode, quotes, backslashes, semicolons, and `..` traversal segments; the low-level string/regex serializer independently escapes strings, rejects raw `"` and dangling trailing `\` in `#"..."` regex literals, and fails closed on control characters so no path or regex can break out of an S-expression.

### 3.2 Linux `bubblewrap` (`bwrap`) & Landlock

Generated by `generate_bwrap_argv()` in [tools/sandbox/profile_generator.py](../tools/sandbox/profile_generator.py):

1. **Argv array only**: Always emits a Python `list[str]` (or JSON array via CLI) ending in `["--", ...command]` for `subprocess.run(argv, shell=False)`. Never interpolates a shell command string.
2. **Namespace isolation**: Uses `--unshare-all --unshare-net --die-with-parent --new-session`.
3. **Minimal mount table**:
   - Read-only OS runtime mounts (`--ro-bind /usr /usr`, `--ro-bind-try /bin /bin`, `/lib`, `/lib64`, `/sbin`, `/etc/ssl`, `/etc/ca-certificates`).
   - Ephemeral `--proc /proc`, `--dev /dev`, `--tmpfs /tmp`, and a clean `--dir /tmp/sandbox-home` inside tmpfs.
   - Host `$HOME` is **never mounted**. Only `--bind <workspace> <workspace>` (plus validated `read_only_paths` / `writable_paths`) is exposed. Any `read_only_paths` nested inside `workspace`/`writable_paths` (such as `/ws/.git`) are emitted as `--ro-bind` **after** the writable `--bind` mounts so they remain read-only.
4. **Workspace & system-subpath secret masking**: Masking inspects each mounted secret path via `lstat` across user mounts and `BWRAP_SYSTEM_RO_BINDS` (use `--tmpfs` only on directories, `--ro-bind /dev/null <path>` on regular files across all active container mount aliases, and fail closed with `ValueError` when an explicit `denied_secret_paths` entry encloses a required system read-only bind root or does not exist under an active host mount). Optional `--discover-workspace-secrets` scans top-level workspace entries **without reading file contents** and masks secret files (`.env`, `.env.*` excluding `.example`/`.sample`/`.template`, `*.pem`, `*.key`, `credentials.json`) with `--ro-bind /dev/null <path>` and secret subdirectories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`) with `--tmpfs <dir>` *after* mounting the workspace.
5. **Environment scrubbing**: Uses `--clearenv` followed by a minimal safe `--setenv` allowlist (`PATH`, `HOME=/tmp/sandbox-home`, `TMPDIR`, `LANG`, `LC_ALL`). Ambient `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and LLM API keys never enter the sandbox.
6. **Linux Landlock complement (`tools/sandbox/landlock.py`)**: Where unprivileged user namespaces are restricted (e.g., Ubuntu 24.04 with `kernel.apparmor_restrict_unprivileged_userns=1` and no bwrap AppArmor profile), `tools/sandbox/landlock.py` enforces `SandboxPolicy` via Linux Landlock LSM (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`, kernel >= 5.13):
   - **Fail-closed network checks**: When `network_mode` is `deny`/`proxy_only`/`allowlist`, Landlock ABI < 4 fails closed (refuses to silently run unrestricted unless explicitly paired with an external network namespace). Because Landlock `NET_PORT` matches TCP port numbers on **any destination IP** and cannot pin `127.0.0.1`, standalone Landlock rejects `proxy_only`/`allowlist` without a Unix `proxy_socket` (pair with `bwrap --unshare-net` if TCP loopback proxy is needed).
   - **TCP-only, pathname Unix sockets & ABI v6 scoping**: Landlock ABI v4+ network rules cover **TCP connect/bind only** (not UDP or ICMP), and standalone Landlock does not handle `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` (pathname Unix domain sockets). Consequently, its filesystem allowlist does **not** prevent connecting to a pathname Unix socket outside allowed roots (such as `/run/docker.sock` if OS file permissions permit). Standalone Landlock must **not** be presented as sufficient isolation on hosts with accessible Docker, containerd, or Podman sockets—require a mount namespace (`bwrap` with privileged sockets left unmounted) for full L3/L4 and socket isolation. On ABI >= 6, `landlock.py` also sets `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`.
   - **TTY & thread-safety**: `/dev/tty` is excluded from default Landlock writable devices, `LANDLOCK_ACCESS_FS_IOCTL_DEV` is never granted (preventing `TIOCSTI` escapes), and `run_under_landlock()` uses a dedicated subprocess helper with `pass_fds` + `start_new_session=True` + `os.execvpe()` instead of `preexec_fn`.
   - **Allowlist-only caveat**: Landlock cannot carve out a deny-child under an allowed parent directory (`read_only_paths` nested inside writable roots are rejected by `build_landlock_plan()`), so workspace `.env*` files and read-only subtrees must be kept outside the mounted workspace or isolated via `bwrap` / `Seatbelt`. Also note `allow_subprocess_exec=false` (`--deny-exec`) is enforced only by macOS Seatbelt and rejected by `bwrap` and Landlock.

---

## 4. Secret Denial & Scoped Credential Proxy Pattern

**Rule**: Long-lived secrets must never exist inside the sandbox filesystem or environment.

Instead of mounting `~/.aws`, `~/.ssh`, `~/.config/gh`, or `.env` into the agent environment:

1. Keep raw tokens exclusively in a **host-side credential broker / HTTP proxy** outside the sandbox.
2. In `proxy_only` or `allowlist` mode:
   - **macOS Seatbelt** keeps `(deny network*)` and adds only `(allow network-outbound (remote ip "localhost:<proxy_port>"))` (or an explicit Unix domain socket).
   - **Linux `bwrap`** keeps `--unshare-net` (never silently falls back to `--share-net`, which would bypass egress controls) and optionally binds a single host proxy Unix socket (`--proxy-socket`).
3. The host proxy validates the destination hostname against `allowed_domains`, injects scoped short-lived headers (e.g., read-only GitHub API or staging-only DB proxy), strips credentials from responses/logs, and records an audit trail.

---

## 5. Network Egress & DB / Cloud Destructive CLI Boundaries

### Network Egress Allowlist Reality Check

Neither macOS Seatbelt nor Linux `bwrap` natively filters arbitrary HTTPS domains at the kernel syscall layer:
- Seatbelt filters by local/remote IP, port, or Unix socket (DNS/SNI hostname filtering is not reliable at raw Seatbelt level).
- `bwrap` isolates network namespaces at all-or-nothing granularity (`--unshare-net`).

Therefore, `network_mode="allowlist"` in [tools/sandbox/policy.py](../tools/sandbox/policy.py) emits:
1. A strict OS-level default-deny network rule permitting only loopback proxy port (Seatbelt) or explicit proxy Unix socket (`bwrap`), **and**
2. A deterministic `proxy_manifest` JSON object listing the validated `allowed_domains` for the host-side HTTP/CONNECT allowlist proxy.

### Non-Bypassable DB / Cloud / Deploy Boundaries

Regex or argv classifiers cannot stop a determined process from connecting to a database or cloud API directly if live credentials are present. Real protection requires:
- **Database**: Provide ephemeral local/dev databases or read-only DB roles (`SELECT`-only) to agent sessions. Never expose production `DATABASE_URL` or admin credentials inside the sandbox.
- **Cloud / IaC**: Issue read-only / plan-only IAM roles (`terraform plan`, `aws s3 ls`, `kubectl get`) for sandbox inspection; reserve `apply`, `destroy`, `delete`, and `s3 rb` for CI or human-approved host workflows.
- **Deployments & VCS**: Keep production deploy tokens (`vercel --prod`, `netlify --prod`) and destructive VCS scopes (`delete_repo`) strictly in CI/CD or host wrappers that require explicit human confirmation.

---

## 6. Policy Validation Invariants (Fail-Closed)

[tools/sandbox/policy.py](../tools/sandbox/policy.py) enforces strict schema validation before any profile is emitted:

- Rejects non-object JSON inputs and unknown keys (`ALLOWED_POLICY_KEYS`).
- Rejects non-boolean booleans and booleans masquerading as `int` (`proxy_port` must be `1024..65535`).
- Rejects relative paths, duplicate slashes, `.` / `..` traversal segments, null bytes, ASCII/C1 control characters, Unicode Bidi overrides, invisible Unicode characters, quotes, backslashes, and shell/Scheme injection characters.
- Rejects filesystem symlinks at the target path or any intermediate ancestor (exempting only macOS root compatibility links `/tmp`, `/var`, `/etc` on Darwin when probing disk).
- Rejects overly broad OS roots (`/`, `/etc`, `/usr`, `/Users`, `/home`, `/tmp`, `/private/tmp`, etc.) as writable workspaces or `writable_paths`.
- Rejects mounting any protected secret path (or any ancestor containing system/home secrets or `$HOME` / `home_dir`) as `workspace`, `read_only_paths`, or `writable_paths`.
- Rejects privileged daemon sockets (`docker.sock`, `containerd.sock`, `podman.sock`, `system_bus_socket`, `ssh-agent` / `Listeners`, `gpg-agent`) and secret paths as `proxy_socket`.
- Enforces consistency between `network_mode` and `allowed_domains` / `proxy_socket`.

---

## 7. Honest Limitations & Non-Goals

1. **macOS Seatbelt deprecation**: Apple marks `sandbox-exec` and custom Seatbelt profiles as deprecated. Although functional on current macOS releases, Apple may alter or remove `sandbox-exec` in future OS versions. For high-assurance or multi-tenant isolation on macOS, use VM boundaries (Apple Virtualization.framework, Lima, Colima, or remote microVMs).
2. **Linux kernel & userns prerequisites**: `bwrap` requires unprivileged user namespaces (`CLONE_NEWUSER`), which some hardened Linux distributions restrict by default unless an AppArmor/SELinux profile permits `bwrap`. Landlock requires Linux kernel >= 5.13 (and >= 6.7 ABI v4 for TCP port rules).
3. **Container / VM fallback**: Namespace and syscall sandboxes share the host kernel. Untrusted third-party binaries or hostile multi-tenant workloads require hardware-virtualized microVMs (e.g., Firecracker) or hardened rootless containers.
4. **Live kernel enforcement verification**: Live non-destructive kernel probes via `python3 -m tools.sandbox probe` have been executed on **macOS Seatbelt (`macOS-27.3-arm64`)**, **Linux `bwrap` (`Linux-7.0.14-linuxkit-aarch64`)**, and **Linux Landlock ABI v8 (`Linux-7.0.14-linuxkit-aarch64` unprivileged container)** — see [OS_SANDBOX_LIVE_VERIFICATION.md](OS_SANDBOX_LIVE_VERIFICATION.md). Operators deploying to other OS/kernel builds should still run `python3 -m tools.sandbox probe` on their target host.
5. **In-workspace integrity**: An OS sandbox allows writes inside `workspace` so the agent can edit code and run tests. It cannot prevent subtle bugs, weakened assertions, or backdoors written *into* workspace source files—which is why diff inspection, unit/integration tests, and downstream PR gates remain mandatory.
