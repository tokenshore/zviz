# AGENTS.md

zviz is an OCI container runtime written in Zig that isolates untrusted code with namespaces, seccomp (including a user-notification broker), cgroups and LSM policy.

## Commands

These match `.github/workflows/ci.yml` and `build.zig`:

- Format check: `zig fmt --check src/ tests/ build.zig` (format with `zig build fmt`)
- Build: `zig build` and `zig build -Doptimize=ReleaseSafe`
- Unit tests: `zig build test`
- Integration tests: `zig build test-integration` (some need root; CI allows this step to fail)
- Cross-compile: `zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe` (also `x86_64-linux-gnu`, `aarch64-linux-gnu`, `aarch64-linux-musl`)
- Fast compile check: `zig build check`

Known CI breakage: the workflow pins Zig 0.15.0, which was never released, so Build, Test and Cross Compile fail at setup (#2). Until that is fixed, run the commands locally with a released Zig 0.15.x and state the version in your PR. The README and `build.zig.zon` also disagree on the minimum Zig version (#2).

zviz is Linux-only. Most runtime commands and the security tests (`zviz escape-test`, `zviz audit`) need root and a recent kernel.

## Project layout

- `src/main.zig`: CLI entry point and argument parsing; imports every module
- `src/runtime.zig`: OCI lifecycle (create, start, run, exec, kill, delete, state)
- `src/executor/`: process creation, init, console, OCI hooks
- `src/containment/`, `src/seccomp/`, `src/broker/`, `src/cgroup/`, `src/lsm/`, `src/network/`: the isolation layers
- `src/schema/`, `src/compiler/`: profile schema, built-in profiles, policy compiler
- `src/syscalls/`: syscall numbers and low-level Linux helpers (`linux.zig`) and the broker's syscall handler registry (`syscalls.zig`)
- `src/testing/`: in-binary validation, escape, fuzz, benchmark and comparison suites
- `src/errors.zig`, `src/log.zig`, `src/config.zig`, `src/metrics*.zig`: shared infrastructure
- `tests/`: integration tests and the `syscall_tester` helper binary
- `docs/`: design docs (threat model, enforcement model, broker, profile schema, roadmap)
- `documentation/`: MkDocs user and operator docs
- `examples/`, `deploy/`, `packaging/`, `scripts/`: profiles, Kubernetes/containerd examples, deb/rpm/AppArmor packaging, gVisor test setup

## Conventions

- Naming (from `documentation/docs/contributing/code-style.md`): functions `camelCase`, types `PascalCase`, constants `SCREAMING_SNAKE_CASE`; use `///` doc comments.
- Errors: return values from the `errors.Error` set in `src/errors.zig`; exit codes are defined there in `ExitCode`.
- Policy must fail closed: a profile or setting that cannot be parsed or enforced should be an error, never a silent fallback to a default (see #3).
- Put unit tests next to the code in `test "..."` blocks. `zig build test` compiles from `src/main.zig`, so a new file must be imported (directly or indirectly) from there or its tests will not be compiled.
- Commits follow Conventional Commits, `type(scope): description` (see `documentation/docs/contributing/index.md`).

## What not to touch

- Seccomp filters, broker decisions, namespace and capability setup, and built-in profiles (`src/seccomp/`, `src/broker/`, `src/containment/`, `src/schema/`): changes here alter the security boundary and need maintainer review. Open an issue before starting.
- Security problems: do not open a public issue or PR. Report them privately through GitHub's private vulnerability reporting (Security tab, "Report a vulnerability").
- `.github/workflows/ci.yml` release and publish jobs, `install.sh`, `packaging/`: release plumbing (#4).
- README security and benchmark claims: open an issue instead of editing them (#5).
- `build.zig.zon` fingerprint and package name.

## Picking work

- Look for issues labelled `agent-ready`: https://github.com/tokenshore/zviz/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready
- Project board: https://github.com/orgs/tokenshore/projects/1
- Comment on the issue to claim it before starting. One issue per PR.
- Run the format check, build and unit tests before opening a PR, and say which Zig version you used.
