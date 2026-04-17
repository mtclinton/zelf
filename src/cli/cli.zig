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
