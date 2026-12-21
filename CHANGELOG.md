# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- OCI-compatible container runtime written in Zig, with five enforcement layers applied in order: namespaces (user, PID, mount, IPC, UTS), all 41 capabilities dropped, a Landlock filesystem ruleset, a seccomp-BPF syscall filter and cgroups v2 limits.
- Seccomp policy that allows common syscalls at native speed, blocks dangerous ones (including `io_uring`) with `EPERM`, and filters `socket` by argument.
- Private `/proc`, `/sys` and `/dev` mounts inside the container, and full support for OCI `mounts[]`.
- Built-in security profiles (such as `ci-runner`, `web-server` and `minimal`) and `zviz compile` for custom profile files.
- aarch64 support with per-architecture BPF dispatch.
- An AppArmor profile for Ubuntu 24.04+, where unprivileged user namespaces are restricted.
- Kubernetes RuntimeClass and containerd integration, plus `.deb` and `.rpm` packaging.

### Fixed
- `zviz compile` now compiles the profile file it is given (#23).
- Builds and CI are pinned to Zig 0.15.2 (#24).

[Unreleased]: https://github.com/tokenshore/zviz/commits/main
