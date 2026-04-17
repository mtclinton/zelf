//! CLI front-end for zig-elf-linker.
//!
//! Parses argv into an `Args` struct, discovers input object files,
//! and orchestrates the reader -> relocations -> writer pipeline
//! through `link`. `run` is the top-level entry point invoked from
//! `main.zig` and returns a process exit code.

const std = @import("std");
const Allocator = std.mem.Allocator;

const reader = @import("../reader/reader.zig");
const relocations = @import("../relocations/relocations.zig");
const writer = @import("../writer/writer.zig");

// -- Args ------------------------------------------------------------------

/// Parsed command-line arguments.
///
/// `inputs` is a heap-allocated slice of argv references; the individual
/// strings alias the caller's argv memory. `output` and `entry` likewise
/// alias argv (or point at the built-in defaults). Call `deinit` to free
/// the `inputs` slice.
pub const Args = struct {
    inputs: [][]const u8,
    output: []const u8 = "a.out",
    entry: []const u8 = "_start",
    verbose: bool = false,
    help: bool = false,

    pub fn deinit(self: *Args, allocator: Allocator) void {
        allocator.free(self.inputs);
        self.inputs = &.{};
    }
};

/// Errors produced by `parse`.
pub const ArgsError = error{
    UnknownFlag,
    MissingValue,
    NoInputs,
} || Allocator.Error;

/// Parse `argv[1..]` into an `Args`. `argv` is the raw process argv
/// including the program name at index 0, matching Zig's
/// `std.process.argsAlloc` convention.
///
/// Recognised flags:
///   -o PATH / --output PATH   set the output path (default `a.out`).
///   --entry SYM               set the entry symbol (default `_start`).
///   -v / --verbose            enable verbose logging.
///   -h / --help               print help and set `help = true`.
///   --                        treat remaining args as positional.
///
/// Positional arguments become input object paths. Unknown flags error
/// with `UnknownFlag`. Flags that require a value error with
/// `MissingValue` if the value is absent.
///
/// Note: this function does NOT require at least one input — some
/// invocations (e.g. `--help`) have no inputs. Callers that need inputs
/// should check `args.inputs.len` themselves (or use `link`, which
/// enforces it).
pub fn parse(allocator: Allocator, argv: []const []const u8) ArgsError!Args {
    var inputs = std.ArrayList([]const u8).init(allocator);
    errdefer inputs.deinit();

    var output: []const u8 = "a.out";
    var entry: []const u8 = "_start";
    var verbose = false;
    var help = false;

    // Skip argv[0] (program name) if present.
    const start: usize = if (argv.len > 0) 1 else 0;

    var i: usize = start;
    var positional_only = false;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (!positional_only and a.len >= 1 and a[0] == '-') {
            if (std.mem.eql(u8, a, "--")) {
                positional_only = true;
                continue;
            }
            if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
                help = true;
                continue;
            }
            if (std.mem.eql(u8, a, "-v") or std.mem.eql(u8, a, "--verbose")) {
                verbose = true;
                continue;
            }
            if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
                if (i + 1 >= argv.len) return ArgsError.MissingValue;
                i += 1;
                output = argv[i];
                continue;
            }
            if (std.mem.startsWith(u8, a, "--output=")) {
                output = a["--output=".len..];
                continue;
            }
            if (std.mem.eql(u8, a, "--entry")) {
                if (i + 1 >= argv.len) return ArgsError.MissingValue;
                i += 1;
                entry = argv[i];
                continue;
            }
            if (std.mem.startsWith(u8, a, "--entry=")) {
                entry = a["--entry=".len..];
                continue;
            }
            // Unknown flag.
            return ArgsError.UnknownFlag;
        }
        try inputs.append(a);
    }

    return .{
        .inputs = try inputs.toOwnedSlice(),
        .output = output,
        .entry = entry,
        .verbose = verbose,
        .help = help,
    };
}

// -- Input discovery --------------------------------------------------------

/// A loaded input object file. `path` aliases the caller's `Args.inputs`
/// slice; `bytes` is a freshly-allocated buffer owned by this struct.
pub const InputFile = struct {
    path: []const u8,
    bytes: []u8,
};

/// Errors produced by `discoverInputs`.
pub const DiscoverError = error{
    NoInputs,
    EmptyInput,
    NotRegularFile,
    InputTooLarge,
} || std.fs.File.OpenError || std.fs.File.StatError || std.fs.File.ReadError || Allocator.Error;

/// Maximum object-file size we'll load into memory. 256 MiB is well
/// beyond anything a realistic static-link test case needs and keeps
/// pathological inputs from OOM'ing the linker.
pub const MAX_INPUT_SIZE: u64 = 256 * 1024 * 1024;

/// Read every input path in `args.inputs` into memory. Each returned
/// `InputFile.bytes` buffer is heap-allocated; call `freeInputs` to
/// release them. Errors on:
///   - `NoInputs` if `args.inputs` is empty
///   - `NotRegularFile` if any path is not a regular file
///   - `EmptyInput` if any path is zero-sized
///   - `InputTooLarge` if any file exceeds `MAX_INPUT_SIZE`
///   - underlying filesystem errors (missing file, permission denied, …)
pub fn discoverInputs(allocator: Allocator, args: Args) DiscoverError![]InputFile {
    if (args.inputs.len == 0) return DiscoverError.NoInputs;

    var out = try allocator.alloc(InputFile, args.inputs.len);
    var produced: usize = 0;
    errdefer {
        for (out[0..produced]) |f| allocator.free(f.bytes);
        allocator.free(out);
    }

    for (args.inputs, 0..) |path, i| {
        var file = try std.fs.cwd().openFile(path, .{});
        defer file.close();

        const stat = try file.stat();
        if (stat.kind != .file) return DiscoverError.NotRegularFile;
        if (stat.size == 0) return DiscoverError.EmptyInput;
        if (stat.size > MAX_INPUT_SIZE) return DiscoverError.InputTooLarge;

        const size: usize = @intCast(stat.size);
        const buf = try allocator.alloc(u8, size);
        errdefer allocator.free(buf);
        const n = try file.readAll(buf);
        if (n != size) return DiscoverError.EmptyInput;

        out[i] = .{ .path = path, .bytes = buf };
        produced += 1;
    }

    return out;
}

/// Free the buffers and slice produced by `discoverInputs`.
pub fn freeInputs(allocator: Allocator, inputs: []InputFile) void {
    for (inputs) |f| allocator.free(f.bytes);
    allocator.free(inputs);
}

// -------------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------------

test "parse: defaults with a single positional input" {
    const testing = std.testing;
    const argv = [_][]const u8{ "zig-elf-linker", "foo.o" };
    var args = try parse(testing.allocator, &argv);
    defer args.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 1), args.inputs.len);
    try testing.expectEqualStrings("foo.o", args.inputs[0]);
    try testing.expectEqualStrings("a.out", args.output);
    try testing.expectEqualStrings("_start", args.entry);
    try testing.expect(!args.verbose);
    try testing.expect(!args.help);
}

test "parse: -o sets output, --entry sets entry" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "-o", "out.elf", "--entry", "main", "a.o", "b.o" };
    var args = try parse(testing.allocator, &argv);
    defer args.deinit(testing.allocator);

    try testing.expectEqualStrings("out.elf", args.output);
    try testing.expectEqualStrings("main", args.entry);
    try testing.expectEqual(@as(usize, 2), args.inputs.len);
    try testing.expectEqualStrings("a.o", args.inputs[0]);
    try testing.expectEqualStrings("b.o", args.inputs[1]);
}

test "parse: --output= and --entry= forms" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "--output=o", "--entry=e", "x.o" };
    var args = try parse(testing.allocator, &argv);
    defer args.deinit(testing.allocator);

    try testing.expectEqualStrings("o", args.output);
    try testing.expectEqualStrings("e", args.entry);
    try testing.expectEqual(@as(usize, 1), args.inputs.len);
}

test "parse: --help sets help flag and does not require inputs" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "--help" };
    var args = try parse(testing.allocator, &argv);
    defer args.deinit(testing.allocator);
    try testing.expect(args.help);
    try testing.expectEqual(@as(usize, 0), args.inputs.len);
}

test "parse: unknown flag errors with UnknownFlag" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "--nope", "a.o" };
    try testing.expectError(ArgsError.UnknownFlag, parse(testing.allocator, &argv));
}

test "parse: -o without a value errors with MissingValue" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "-o" };
    try testing.expectError(ArgsError.MissingValue, parse(testing.allocator, &argv));
}

test "parse: -- terminates flag parsing" {
    const testing = std.testing;
    const argv = [_][]const u8{ "prog", "--", "--looks-like-flag", "b.o" };
    var args = try parse(testing.allocator, &argv);
    defer args.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), args.inputs.len);
    try testing.expectEqualStrings("--looks-like-flag", args.inputs[0]);
    try testing.expectEqualStrings("b.o", args.inputs[1]);
}

test "discoverInputs: reads two temp files and returns their bytes" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const a_bytes = "hello";
    const b_bytes = "world!!";
    try tmp.dir.writeFile(.{ .sub_path = "a.o", .data = a_bytes });
    try tmp.dir.writeFile(.{ .sub_path = "b.o", .data = b_bytes });

    const dir_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(dir_path);
    const p_a = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(p_a);
    const p_b = try std.fs.path.join(allocator, &.{ dir_path, "b.o" });
    defer allocator.free(p_b);

    var inputs = [_][]const u8{ p_a, p_b };
    const args = Args{ .inputs = &inputs };
    const loaded = try discoverInputs(allocator, args);
    defer freeInputs(allocator, loaded);

    try testing.expectEqual(@as(usize, 2), loaded.len);
    try testing.expectEqualStrings(a_bytes, loaded[0].bytes);
    try testing.expectEqualStrings(b_bytes, loaded[1].bytes);
    try testing.expectEqualStrings(p_a, loaded[0].path);
}

test "discoverInputs: NoInputs when args.inputs is empty" {
    const testing = std.testing;
    const args = Args{ .inputs = &.{} };
    try testing.expectError(DiscoverError.NoInputs, discoverInputs(testing.allocator, args));
}

test "discoverInputs: EmptyInput when a file is zero-sized" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "empty.o", .data = "" });

    const dir_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(dir_path);
    const p = try std.fs.path.join(allocator, &.{ dir_path, "empty.o" });
    defer allocator.free(p);

    var inputs = [_][]const u8{p};
    const args = Args{ .inputs = &inputs };
    try testing.expectError(DiscoverError.EmptyInput, discoverInputs(allocator, args));
}

test "discoverInputs: error on missing file" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(dir_path);
    const p = try std.fs.path.join(allocator, &.{ dir_path, "does-not-exist.o" });
    defer allocator.free(p);

    var inputs = [_][]const u8{p};
    const args = Args{ .inputs = &inputs };
    const r = discoverInputs(allocator, args);
    try testing.expectError(std.fs.File.OpenError.FileNotFound, r);
}

test "discoverInputs: NotRegularFile when path is a directory" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makeDir("sub");

    const dir_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(dir_path);
    const p = try std.fs.path.join(allocator, &.{ dir_path, "sub" });
    defer allocator.free(p);

    var inputs = [_][]const u8{p};
    const args = Args{ .inputs = &inputs };
    // On many platforms opening a directory as a file still works but
    // stat reports .directory; we reject either way. Accept either the
    // directory-open error or the NotRegularFile signal, whichever the
    // OS surfaces first.
    if (discoverInputs(allocator, args)) |loaded| {
        freeInputs(allocator, loaded);
        return error.TestExpectedError;
    } else |err| {
        try testing.expect(err == DiscoverError.NotRegularFile or
            err == std.fs.File.OpenError.IsDir);
    }
}

test "parse: table-driven across representative invocations" {
    const testing = std.testing;
    const Case = struct {
        name: []const u8,
        argv: []const []const u8,
        expected_output: []const u8,
        expected_entry: []const u8,
        expected_inputs: usize,
        expected_verbose: bool,
    };
    const cases = [_]Case{
        .{
            .name = "single input, all defaults",
            .argv = &.{ "p", "x.o" },
            .expected_output = "a.out",
            .expected_entry = "_start",
            .expected_inputs = 1,
            .expected_verbose = false,
        },
        .{
            .name = "long output flag",
            .argv = &.{ "p", "--output", "z", "x.o" },
            .expected_output = "z",
            .expected_entry = "_start",
            .expected_inputs = 1,
            .expected_verbose = false,
        },
        .{
            .name = "verbose short form",
            .argv = &.{ "p", "-v", "x.o" },
            .expected_output = "a.out",
            .expected_entry = "_start",
            .expected_inputs = 1,
            .expected_verbose = true,
        },
        .{
            .name = "multiple inputs",
            .argv = &.{ "p", "a.o", "b.o", "c.o" },
            .expected_output = "a.out",
            .expected_entry = "_start",
            .expected_inputs = 3,
            .expected_verbose = false,
        },
    };

    for (cases) |c| {
        var args = try parse(testing.allocator, c.argv);
        defer args.deinit(testing.allocator);
        try testing.expectEqualStrings(c.expected_output, args.output);
        try testing.expectEqualStrings(c.expected_entry, args.entry);
        try testing.expectEqual(c.expected_inputs, args.inputs.len);
        try testing.expectEqual(c.expected_verbose, args.verbose);
    }
}
