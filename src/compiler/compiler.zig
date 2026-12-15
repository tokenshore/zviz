const std = @import("std");
const log = @import("../log.zig");
const errors = @import("../errors.zig");
const schema = @import("../schema/schema.zig");
const seccomp = @import("../seccomp/seccomp.zig");
const lsm = @import("../lsm/lsm.zig");
const network = @import("../network/network.zig");

/// Compiled policy artifacts
pub const CompiledProfile = struct {
    allocator: std.mem.Allocator,

    /// Profile metadata
    name: []const u8,
    version: []const u8,

    /// Seccomp BPF program
    seccomp_bpf: []const seccomp.BpfInsn,

    /// LSM policy (AppArmor, SELinux, or Landlock)
    lsm_policy: ?[]const u8,
    lsm_type: lsm.LsmType,

    /// Network rules (nftables format)
    network_rules: ?[]const u8,

    /// Broker rule tables
    broker_rules: BrokerRules,

    /// Manifest linking rules to intent
    manifest: Manifest,

    pub fn deinit(self: *CompiledProfile) void {
        self.allocator.free(self.seccomp_bpf);
        if (self.lsm_policy) |p| self.allocator.free(p);
        if (self.network_rules) |n| self.allocator.free(n);
        self.manifest.deinit();
    }
};

/// Broker rule tables
pub const BrokerRules = struct {
    openat: OpenatRules,
    ioctl: IoctlRules,
    socket: SocketRules,
    clone: CloneRules,
    exec: ExecRules,

    pub const OpenatRules = struct {
        writable_paths: []const []const u8,
        readonly_paths: []const []const u8,
        denied_paths: []const []const u8,
    };

    pub const IoctlRules = struct {
        subsystems: []const Subsystem,

        pub const Subsystem = struct {
            name: []const u8,
            allowed_cmds: []const u32,
        };
    };

    pub const SocketRules = struct {
        allowed_domains: []const i32,
        allowed_types: []const i32,
    };

    pub const CloneRules = struct {
        allowed_flags: u64,
        denied_flags: u64,
    };

    pub const ExecRules = struct {
        allowed_paths: []const []const u8,
    };
};

/// Build manifest for auditing
pub const Manifest = struct {
    allocator: std.mem.Allocator,
    input_hash: [32]u8,
    rules: []RuleMapping,
    rules_count: usize,
    rules_capacity: usize,

    pub const RuleMapping = struct {
        rule_id: []const u8,
        intent: []const u8,
        source_line: u32,
    };

    pub fn init(allocator: std.mem.Allocator) Manifest {
        return .{
            .allocator = allocator,
            .input_hash = undefined,
            .rules = &[_]RuleMapping{},
            .rules_count = 0,
            .rules_capacity = 0,
        };
    }

    pub fn deinit(self: *Manifest) void {
        if (self.rules_capacity > 0) {
            self.allocator.free(self.rules[0..self.rules_capacity]);
        }
    }

    pub fn addRule(self: *Manifest, rule_id: []const u8, intent: []const u8, line: u32) !void {
        if (self.rules_count >= self.rules_capacity) {
            const new_capacity = if (self.rules_capacity == 0) 8 else self.rules_capacity * 2;
            const new_rules = try self.allocator.alloc(RuleMapping, new_capacity);
            if (self.rules_count > 0) {
                @memcpy(new_rules[0..self.rules_count], self.rules[0..self.rules_count]);
                self.allocator.free(self.rules[0..self.rules_capacity]);
            }
            self.rules = new_rules;
            self.rules_capacity = new_capacity;
        }
        self.rules[self.rules_count] = .{
            .rule_id = rule_id,
            .intent = intent,
            .source_line = line,
        };
        self.rules_count += 1;
    }
};

/// Compiler configuration
pub const CompilerConfig = struct {
    /// Fail if host requirements are not met
    strict: bool = true,
    /// Target LSM type (auto-detect if null)
    target_lsm: ?lsm.LsmType = null,
    /// Output directory for artifacts
    output_dir: ?[]const u8 = null,
};

/// Compile a profile from YAML to enforcement artifacts
pub fn compile(
    allocator: std.mem.Allocator,
    profile: schema.Profile,
    config: CompilerConfig,
) !CompiledProfile {
    log.info("Compiling profile: {s} v{s}", .{ profile.name, profile.version });

    // Check host requirements
    if (config.strict) {
        try checkRequirements(profile.requirements);
    }

    // Generate seccomp BPF
    const bpf = try generateSeccompBpf(allocator, profile.syscalls);

    // Determine and generate LSM policy
    const target_lsm = config.target_lsm orelse lsm.detectLsm();
    const lsm_policy = try generateLsmPolicy(allocator, profile, target_lsm);

    // Generate network rules
    const network_rules = try generateNetworkRules(allocator, profile.network);

    // Build broker rules
    const broker_rules = buildBrokerRules(profile);

    // Create manifest
    var manifest = Manifest.init(allocator);
    try manifest.addRule("seccomp.allow", "Fast-path syscalls", 0);
    try manifest.addRule("seccomp.deny", "Blocked syscalls", 0);
    try manifest.addRule("seccomp.broker", "Brokered syscalls", 0);

    return .{
        .allocator = allocator,
        .name = profile.name,
        .version = profile.version,
        .seccomp_bpf = bpf,
        .lsm_policy = lsm_policy,
        .lsm_type = target_lsm,
        .network_rules = network_rules,
        .broker_rules = broker_rules,
        .manifest = manifest,
    };
}

fn checkRequirements(reqs: schema.Requirements) !void {
    if (reqs.lsm == .required and lsm.detectLsm() == .none) {
        log.err("Profile requires LSM but none available", .{});
        return errors.Error.HostRequirementNotMet;
    }

    // TODO: Check seccomp_notify and network_policy
}

fn generateSeccompBpf(allocator: std.mem.Allocator, syscalls: schema.Syscalls) ![]seccomp.BpfInsn {
    const policy = seccomp.SyscallPolicy{
        .allow = syscalls.allow,
        .deny = syscalls.deny,
        .broker = syscalls.broker,
    };
    return seccomp.generateBpf(allocator, policy, false);
}

fn generateLsmPolicy(
    allocator: std.mem.Allocator,
    profile: schema.Profile,
    lsm_type: lsm.LsmType,
) !?[]u8 {
    return switch (lsm_type) {
        .apparmor => try lsm.generateAppArmorProfile(
            allocator,
            profile.name,
            profile.filesystem.writable,
            &.{ "/usr", "/lib", "/bin", "/etc" },
        ),
        .selinux => null, // TODO: Generate SELinux policy
        .landlock => null, // TODO: Generate Landlock ruleset
        .none => null,
    };
}

fn generateNetworkRules(allocator: std.mem.Allocator, net_config: schema.NetworkConfig) !?[]u8 {
    if (net_config.mode == .allow_all) return null;

    // Convert schema CIDRs to network.Cidr
    const cidrs = try allocator.alloc(network.Cidr, net_config.allow_cidrs.len);
    defer allocator.free(cidrs);

    var count: usize = 0;
    for (net_config.allow_cidrs) |cidr_str| {
        const cidr = network.Cidr.parse(cidr_str) catch continue;
        cidrs[count] = cidr;
        count += 1;
    }

    const config = network.Config{
        .mode = switch (net_config.mode) {
            .allow_all => .allow_all,
            .deny_all => .deny_all,
            .allow_cidr => .allow_cidr,
        },
        .allow_cidrs = cidrs[0..count],
    };

    const rules = try network.generateNftRules(allocator, config);
    return rules;
}

fn buildBrokerRules(profile: schema.Profile) BrokerRules {
    return .{
        .openat = .{
            .writable_paths = profile.filesystem.writable,
            .readonly_paths = &.{ "/usr", "/lib", "/bin" },
            .denied_paths = &.{ "/etc/shadow", "/etc/passwd" },
        },
        .ioctl = .{
            .subsystems = &.{},
        },
        .socket = .{
            .allowed_domains = &.{ 1, 2 }, // AF_UNIX, AF_INET
            .allowed_types = &.{ 1, 2 }, // SOCK_STREAM, SOCK_DGRAM
        },
        .clone = .{
            .allowed_flags = 0x00010000, // CLONE_VM (threads)
            .denied_flags = 0x7E020000, // Namespace flags
        },
        .exec = .{
            .allowed_paths = &.{ "/usr/bin", "/bin" },
        },
    };
}

/// Arguments accepted by `zviz compile`
const CompileArgs = struct {
    profile_path: []const u8,
    output_dir: ?[]const u8 = null,
};

const compile_usage = "Usage: zviz compile <profile.json> [--output <dir>]";

fn parseCompileArgs(args: []const []const u8) !CompileArgs {
    var profile_path: ?[]const u8 = null;
    var output_dir: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--output") or std.mem.eql(u8, arg, "-o")) {
            if (i + 1 >= args.len or args[i + 1].len == 0) {
                log.err("{s} requires a directory argument. " ++ compile_usage, .{arg});
                return errors.Error.ProfileNotFound;
            }
            i += 1;
            output_dir = args[i];
        } else if (std.mem.startsWith(u8, arg, "--output=")) {
            const dir = arg["--output=".len..];
            if (dir.len == 0) {
                log.err("--output requires a directory argument. " ++ compile_usage, .{});
                return errors.Error.ProfileNotFound;
            }
            output_dir = dir;
        } else if (arg.len > 1 and arg[0] == '-') {
            log.err("Unknown compile option: {s}. " ++ compile_usage, .{arg});
            return errors.Error.ProfileNotFound;
        } else if (profile_path == null) {
            profile_path = arg;
        } else {
            log.err("Unexpected argument: {s}. " ++ compile_usage, .{arg});
            return errors.Error.ProfileNotFound;
        }
    }

    const path = profile_path orelse {
        log.err(compile_usage, .{});
        return errors.Error.ProfileNotFound;
    };
    return .{ .profile_path = path, .output_dir = output_dir };
}

/// Resolve a path given on the command line against the current directory.
fn resolvePath(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(path)) return std.fs.path.resolve(allocator, &.{path});
    const cwd = try std.process.getCwdAlloc(allocator);
    return std.fs.path.resolve(allocator, &.{ cwd, path });
}

/// CLI entry point for profile compilation.
///
/// Loads the JSON profile at the given path (absolute or relative to the
/// current directory), validates it and compiles it. With `--output <dir>`
/// the artifacts are written to that directory; otherwise a summary is
/// printed to stdout. A missing, unparsable or invalid profile is an error:
/// the compiler never falls back to a built-in profile.
pub fn compileProfile(alloc: std.mem.Allocator, args: []const []const u8) !void {
    const parsed_args = try parseCompileArgs(args);

    // The parsed profile borrows its strings from the parser's allocations,
    // so everything for this compilation lives in one arena.
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // schema.loadProfile treats any file that is not JSON as YAML and returns
    // a default profile for it. Refuse such files instead of compiling the
    // defaults in their place.
    if (!std.mem.endsWith(u8, parsed_args.profile_path, ".json")) {
        log.err("Unsupported profile format: {s} (zviz compile reads JSON profiles ending in .json; YAML is not supported yet)", .{parsed_args.profile_path});
        return errors.Error.ProfileParseError;
    }

    const profile_path = try resolvePath(arena, parsed_args.profile_path);
    log.info("Loading profile: {s}", .{profile_path});

    const profile = schema.loadProfile(arena, profile_path) catch |err| {
        switch (err) {
            error.ProfileNotFound => log.err("Profile not found: {s}", .{profile_path}),
            error.ProfileParseError => log.err("Cannot parse profile {s}: expected a JSON object (at most 1 MiB)", .{profile_path}),
            else => log.err("Cannot load profile {s}: {s}", .{ profile_path, @errorName(err) }),
        }
        return err;
    };

    schema.validate(profile) catch |err| {
        log.err("Profile failed validation: {s}", .{profile_path});
        return err;
    };

    const compiled = try compile(arena, profile, .{ .output_dir = parsed_args.output_dir });

    if (parsed_args.output_dir) |output_dir| {
        try writeArtifacts(arena, output_dir, profile_path, compiled);
    } else {
        var buf: [1024]u8 = undefined;
        var stdout_writer = std.fs.File.stdout().writer(&buf);
        const out = &stdout_writer.interface;
        try writeSummary(out, profile_path, profile, compiled);
        try out.flush();
    }
}

/// Print a human-readable summary of a compiled profile.
fn writeSummary(
    out: *std.Io.Writer,
    profile_path: []const u8,
    profile: schema.Profile,
    compiled: CompiledProfile,
) !void {
    try out.print("Compiled profile {s} v{s} from {s}\n", .{ compiled.name, compiled.version, profile_path });
    try out.print("  mode:     {s}\n", .{@tagName(profile.mode)});
    try out.print("  seccomp:  {d} BPF instructions ({d} allow, {d} deny, {d} broker syscalls)\n", .{
        compiled.seccomp_bpf.len,
        profile.syscalls.allow.len,
        profile.syscalls.deny.len,
        profile.syscalls.broker.len,
    });
    if (compiled.lsm_policy) |policy| {
        try out.print("  lsm:      {s} policy, {d} bytes\n", .{ @tagName(compiled.lsm_type), policy.len });
    } else {
        try out.print("  lsm:      no policy generated (host LSM: {s})\n", .{@tagName(compiled.lsm_type)});
    }
    if (compiled.network_rules) |rules| {
        try out.print("  network:  {s}, nftables rules {d} bytes\n", .{ @tagName(profile.network.mode), rules.len });
    } else {
        try out.print("  network:  {s}, no rules generated\n", .{@tagName(profile.network.mode)});
    }
    try out.print("  manifest: {d} rules\n", .{compiled.manifest.rules_count});
    try out.writeAll("Use --output <dir> to write the artifacts.\n");
}

/// Write the compiled artifacts to `output_dir`, creating it if needed.
/// Files are named after the profile file: `<stem>.bpf`, `<stem>.<lsm>`,
/// `<stem>.nft` and `<stem>.manifest`.
fn writeArtifacts(
    allocator: std.mem.Allocator,
    output_dir: []const u8,
    profile_path: []const u8,
    compiled: CompiledProfile,
) !void {
    var dir = std.fs.cwd().makeOpenPath(output_dir, .{}) catch |err| {
        log.err("Cannot create output directory {s}: {s}", .{ output_dir, @errorName(err) });
        return err;
    };
    defer dir.close();

    const stem = std.fs.path.stem(profile_path);

    const bpf_name = try std.fmt.allocPrint(allocator, "{s}.bpf", .{stem});
    try writeArtifact(dir, output_dir, bpf_name, std.mem.sliceAsBytes(compiled.seccomp_bpf));

    var lsm_name: ?[]const u8 = null;
    if (compiled.lsm_policy) |policy| {
        const name = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ stem, @tagName(compiled.lsm_type) });
        try writeArtifact(dir, output_dir, name, policy);
        lsm_name = name;
    }

    var nft_name: ?[]const u8 = null;
    if (compiled.network_rules) |rules| {
        const name = try std.fmt.allocPrint(allocator, "{s}.nft", .{stem});
        try writeArtifact(dir, output_dir, name, rules);
        nft_name = name;
    }

    const manifest_name = try std.fmt.allocPrint(allocator, "{s}.manifest", .{stem});
    const manifest_json = try std.json.Stringify.valueAlloc(allocator, .{
        .profile = compiled.name,
        .version = compiled.version,
        .source = std.fs.path.basename(profile_path),
        .lsm = @tagName(compiled.lsm_type),
        .artifacts = .{
            .seccomp_bpf = bpf_name,
            .seccomp_instructions = compiled.seccomp_bpf.len,
            .lsm_policy = lsm_name,
            .network_rules = nft_name,
        },
        .rules = compiled.manifest.rules[0..compiled.manifest.rules_count],
    }, .{ .whitespace = .indent_2 });
    try writeArtifact(dir, output_dir, manifest_name, manifest_json);
}

fn writeArtifact(dir: std.fs.Dir, dir_path: []const u8, name: []const u8, data: []const u8) !void {
    dir.writeFile(.{ .sub_path = name, .data = data }) catch |err| {
        log.err("Cannot write {s}/{s}: {s}", .{ dir_path, name, @errorName(err) });
        return err;
    };
    log.info("Wrote {s}/{s} ({d} bytes)", .{ dir_path, name, data.len });
}

test "manifest creation" {
    var manifest = Manifest.init(std.testing.allocator);
    defer manifest.deinit();

    try manifest.addRule("test.rule", "Test intent", 42);
    try std.testing.expectEqual(@as(usize, 1), manifest.rules_count);
}

const compile_fixture = @embedFile("testdata/compile-fixture.json");

/// Write `data` to `name` inside `dir` and return the file's absolute path.
fn writeTestFile(allocator: std.mem.Allocator, dir: std.fs.Dir, name: []const u8, data: []const u8) ![]u8 {
    try dir.writeFile(.{ .sub_path = name, .data = data });
    return dir.realpathAlloc(allocator, name);
}

test "compileProfile compiles the given JSON profile into --output" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const profile_path = try writeTestFile(allocator, tmp.dir, "fixture.json", compile_fixture);
    defer allocator.free(profile_path);
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const out_path = try std.fs.path.join(allocator, &.{ tmp_path, "out" });
    defer allocator.free(out_path);

    try compileProfile(allocator, &.{ profile_path, "--output", out_path });

    // The seccomp program must be built from the fixture's syscall lists,
    // not from the built-in default profile.
    const expected_bpf = try seccomp.generateBpf(allocator, .{
        .allow = &.{ 0, 1, 3, 60, 231 },
        .deny = &.{ 101, 165 },
        .broker = &.{257},
    }, false);
    defer allocator.free(expected_bpf);
    const bpf = try tmp.dir.readFileAlloc(allocator, "out/fixture.bpf", 1 << 20);
    defer allocator.free(bpf);
    try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected_bpf), bpf);

    const nft = try tmp.dir.readFileAlloc(allocator, "out/fixture.nft", 1 << 20);
    defer allocator.free(nft);
    try std.testing.expect(std.mem.indexOf(u8, nft, "ip daddr 10.0.0.0/8 accept") != null);
    // 172.16.0.0/12 is only in the built-in CI runner profile.
    try std.testing.expect(std.mem.indexOf(u8, nft, "172.16.0.0/12") == null);

    const manifest_json = try tmp.dir.readFileAlloc(allocator, "out/fixture.manifest", 1 << 20);
    defer allocator.free(manifest_json);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, manifest_json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("compile-fixture", parsed.value.object.get("profile").?.string);
    try std.testing.expectEqualStrings("1.0", parsed.value.object.get("version").?.string);
}

test "compileProfile accepts a relative profile path and output directory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(.{ .sub_path = "fixture.json", .data = compile_fixture });

    // std.testing.tmpDir creates its directory under .zig-cache/tmp/ in the cwd.
    const rel_dir = try std.fs.path.join(allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path });
    defer allocator.free(rel_dir);
    const rel_profile = try std.fs.path.join(allocator, &.{ rel_dir, "fixture.json" });
    defer allocator.free(rel_profile);
    const rel_out = try std.fs.path.join(allocator, &.{ rel_dir, "out" });
    defer allocator.free(rel_out);

    try compileProfile(allocator, &.{ rel_profile, "-o", rel_out });

    try tmp.dir.access("out/fixture.bpf", .{});
    try tmp.dir.access("out/fixture.manifest", .{});
}

test "compileProfile fails on a missing profile file" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const missing = try std.fs.path.join(allocator, &.{ tmp_path, "missing.json" });
    defer allocator.free(missing);

    try std.testing.expectError(errors.Error.ProfileNotFound, compileProfile(allocator, &.{missing}));
}

test "compileProfile fails on invalid JSON" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try writeTestFile(allocator, tmp.dir, "broken.json", "{\"name\": \"broken\",");
    defer allocator.free(path);

    try std.testing.expectError(errors.Error.ProfileParseError, compileProfile(allocator, &.{path}));
}

test "compileProfile fails when the profile does not validate" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Syscall 101 (ptrace) in both allow and deny fails schema.validate.
    const path = try writeTestFile(allocator, tmp.dir, "overlap.json",
        \\{"name": "overlap", "version": "1.0", "syscalls": {"allow": [101], "deny": [101]}}
    );
    defer allocator.free(path);

    try std.testing.expectError(errors.Error.ProfileValidationFailed, compileProfile(allocator, &.{path}));
}

test "compileProfile refuses YAML instead of compiling the defaults" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try writeTestFile(allocator, tmp.dir, "profile.yaml", "name: yaml-profile\nversion: \"1.0\"\n");
    defer allocator.free(path);

    try std.testing.expectError(errors.Error.ProfileParseError, compileProfile(allocator, &.{path}));
}
