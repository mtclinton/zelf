//! CLI front-end for zig-elf-linker.
//!
//! Parses argv into an `Args` struct, discovers input object files,
//! and orchestrates the reader -> relocations -> writer pipeline
//! through `link`. `run` is the top-level entry point invoked from
//! `main.zig` and returns a process exit code.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

const reader = @import("../reader/reader.zig");
const relocations = @import("../relocations/relocations.zig");
const writer = @import("../writer/writer.zig");

/// In Zig 0.16, most filesystem calls require an `Io` instance. Tests
/// share the one the test runner pre-initializes; non-test builds use
/// the stdlib's global single-threaded Io, which performs real syscalls
/// without spawning worker threads.
fn defaultIo() std.Io {
    return if (builtin.is_test)
        std.testing.io
    else
        std.Io.Threaded.global_single_threaded.io();
}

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
    var inputs: std.ArrayList([]const u8) = .empty;
    errdefer inputs.deinit(allocator);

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
        try inputs.append(allocator, a);
    }

    return .{
        .inputs = try inputs.toOwnedSlice(allocator),
        .output = output,
        .entry = entry,
        .verbose = verbose,
        .help = help,
    };
}

// -- Help text --------------------------------------------------------------

/// Help text printed for `--help` / `-h`. Written verbatim to stderr
/// so stdout remains reserved for a future "--print-map" / linker
/// script mode.
pub const HELP_TEXT =
    \\zig-elf-linker - minimal static ELF linker for Linux x86-64
    \\
    \\USAGE:
    \\  zig-elf-linker [options] INPUT...
    \\
    \\OPTIONS:
    \\  -o, --output PATH    output executable path (default: a.out)
    \\      --entry SYM      entry symbol (default: _start)
    \\  -v, --verbose        log discovered inputs, symbol/reloc counts,
    \\                       and final entry vaddr to stderr
    \\  -h, --help           show this help and exit
    \\
;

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
} || std.Io.File.OpenError || std.Io.File.StatError || std.Io.File.ReadPositionalError || Allocator.Error;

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

    const io = defaultIo();
    for (args.inputs, 0..) |path, i| {
        var file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);

        const stat = try file.stat(io);
        if (stat.kind != .file) return DiscoverError.NotRegularFile;
        if (stat.size == 0) return DiscoverError.EmptyInput;
        if (stat.size > MAX_INPUT_SIZE) return DiscoverError.InputTooLarge;

        const size: usize = @intCast(stat.size);
        const buf = try allocator.alloc(u8, size);
        errdefer allocator.free(buf);
        const n = try file.readPositionalAll(io, buf, 0);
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

// -- Linker pipeline --------------------------------------------------------

/// Driver-level errors produced by `link` on top of whatever sibling
/// modules surface.
pub const LinkError = error{
    /// Two different objects defined the same strong (`STB_GLOBAL`)
    /// symbol.
    DuplicateSymbol,
    /// A relocation referenced an undefined symbol that was not
    /// provided by any input object.
    UnresolvedSymbol,
    /// The requested entry symbol (`args.entry`) was not defined in
    /// any input object.
    EntryNotFound,
};

/// Full error set `link` can return. Combines driver errors with any
/// error from the reader / relocations / writer pipeline and
/// allocation / filesystem failures from `discoverInputs` +
/// `writeExecutable`.
pub const LinkPipelineError =
    LinkError ||
    DiscoverError ||
    reader.ParseError ||
    relocations.ApplyAllError ||
    writer.WriterError ||
    std.Io.File.OpenError ||
    std.Io.File.Writer.Error ||
    std.Io.File.SyncError ||
    std.Io.File.RealPathError ||
    std.Io.Writer.Error ||
    Allocator.Error;

/// Internal: one resolved global symbol.
const GlobalEntry = struct {
    value: u64,
    is_weak: bool,
};

/// Orchestrate the full reader -> relocations -> writer pipeline.
///
/// Steps:
///   1. Load every path in `args.inputs` via `discoverInputs`.
///   2. Parse each object with `reader.parseObject`.
///   3. Merge every allocatable section into a flat slice (preserving
///      per-object order) and compute a layout with
///      `writer.computeLayout`.
///   4. Build a global symbol table. Strong vs strong is a
///      `DuplicateSymbol`; strong beats weak; first weak wins.
///   5. For each object, resolve its local symbols to runtime vaddrs
///      and call `relocations.applyAll` to patch its sections.
///   6. Resolve `args.entry` in the globals and write the final
///      executable to `args.output`.
///
/// Returns `0` on success. Errors bubble up unmodified.
pub fn link(allocator: Allocator, args: Args) LinkPipelineError!u8 {
    // ---- 1. Load inputs -------------------------------------------------
    const inputs = try discoverInputs(allocator, args);
    defer freeInputs(allocator, inputs);

    if (args.verbose) {
        std.debug.print("link: discovered {d} input(s):\n", .{inputs.len});
        for (inputs) |f| std.debug.print("  {s}\n", .{f.path});
    }

    // ---- 2. Parse every object -----------------------------------------
    var objects = try allocator.alloc(reader.ObjectFile, inputs.len);
    var parsed_count: usize = 0;
    defer {
        var i: usize = 0;
        while (i < parsed_count) : (i += 1) objects[i].deinit(allocator);
        allocator.free(objects);
    }
    for (inputs, 0..) |f, i| {
        objects[i] = try reader.parseObject(allocator, f.bytes);
        parsed_count = i + 1;
    }

    // ---- 3. Merge allocatable sections ---------------------------------
    //
    // `sec_map[o][s]` = merged-section index for section `s` in object
    // `o`, or -1 if the section is not allocatable (i.e. not laid out).
    // We keep the mapping as a flat 1-D slice with a per-object offset
    // table to avoid a slice-of-slices allocation.
    var sec_map_offsets = try allocator.alloc(usize, inputs.len + 1);
    defer allocator.free(sec_map_offsets);
    var sec_total: usize = 0;
    for (objects, 0..) |obj, i| {
        sec_map_offsets[i] = sec_total;
        sec_total += obj.sections.len;
    }
    sec_map_offsets[inputs.len] = sec_total;

    const sec_map = try allocator.alloc(i64, sec_total);
    defer allocator.free(sec_map);
    for (sec_map) |*x| x.* = -1;

    var merged: std.ArrayList(reader.Section) = .empty;
    defer merged.deinit(allocator);

    for (objects, 0..) |obj, o| {
        const base = sec_map_offsets[o];
        for (obj.sections, 0..) |s, i| {
            if ((s.sh_flags & reader.SHF_ALLOC) == 0) continue;
            const merged_idx = merged.items.len;
            try merged.append(allocator, s);
            sec_map[base + i] = @intCast(merged_idx);
        }
    }

    // ---- 4. Compute layout ---------------------------------------------
    var layout = try writer.computeLayout(allocator, merged.items, writer.DEFAULT_BASE_VADDR);
    defer writer.freeLayout(allocator, layout);

    // ---- 5. Build global symbol table ----------------------------------
    var globals = std.StringHashMap(GlobalEntry).init(allocator);
    defer globals.deinit();

    var total_symbols: usize = 0;
    for (objects) |obj| total_symbols += obj.symbols.len;

    for (objects, 0..) |obj, o| {
        const base = sec_map_offsets[o];
        for (obj.symbols) |sym| {
            if (!sym.isDefined()) continue;
            if (sym.bind != reader.STB_GLOBAL and sym.bind != reader.STB_WEAK) continue;
            if (sym.name.len == 0) continue;

            const value: u64 = blk: {
                if (sym.shndx == reader.SHN_ABS) break :blk sym.value;
                // Normal defined symbol: vaddr = section vaddr + st_value.
                const local_sec_idx: usize = sym.shndx;
                if (local_sec_idx >= obj.sections.len) {
                    // Malformed input — surface as an unresolved-ish
                    // error via the reader's error set.
                    return reader.ParseError.BadSectionIndex;
                }
                const merged_i = sec_map[base + local_sec_idx];
                if (merged_i < 0) {
                    // Symbol defined in a non-allocatable section; we
                    // have nowhere to place it. Skip silently — matches
                    // ld behaviour for .debug-only symbols etc.
                    continue;
                }
                const vaddr = layout.sectionVaddr(@intCast(merged_i)) orelse continue;
                break :blk vaddr + sym.value;
            };

            const is_weak = sym.bind == reader.STB_WEAK;
            const gop = try globals.getOrPut(sym.name);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{ .value = value, .is_weak = is_weak };
                continue;
            }
            // Collision: resolve by bind.
            const existing = gop.value_ptr.*;
            if (!existing.is_weak and !is_weak) {
                return LinkError.DuplicateSymbol;
            }
            if (existing.is_weak and !is_weak) {
                // Strong overrides weak.
                gop.value_ptr.* = .{ .value = value, .is_weak = false };
            }
            // Otherwise: existing strong beats new weak (keep existing),
            // or both weak (first wins, keep existing). No-op.
        }
    }

    // ---- 6. Apply relocations per object -------------------------------
    var total_relocs: usize = 0;
    for (objects) |obj| total_relocs += obj.relocations.len;

    for (objects, 0..) |obj, o| {
        if (obj.relocations.len == 0) continue;
        const base = sec_map_offsets[o];

        // Per-object symbol_values indexed by local symbol index.
        var symbol_values = try allocator.alloc(u64, obj.symbols.len);
        defer allocator.free(symbol_values);

        for (obj.symbols, 0..) |sym, si| {
            if (sym.shndx == reader.SHN_ABS) {
                symbol_values[si] = sym.value;
                continue;
            }
            if (sym.isDefined()) {
                const local_sec_idx: usize = sym.shndx;
                if (local_sec_idx >= obj.sections.len) {
                    return reader.ParseError.BadSectionIndex;
                }
                const merged_i = sec_map[base + local_sec_idx];
                if (merged_i >= 0) {
                    if (layout.sectionVaddr(@intCast(merged_i))) |vaddr| {
                        symbol_values[si] = vaddr + sym.value;
                        continue;
                    }
                }
                // Defined in a non-allocatable section: value is
                // section-relative with no vaddr. Leave 0 — relocations
                // that actually reference it will produce the wrong
                // answer, but so will ld for debug-only sections.
                symbol_values[si] = sym.value;
                continue;
            }
            // Undefined symbol: resolve via globals.
            if (sym.name.len == 0) {
                // Null symbol entry (index 0): any reloc referencing it
                // is malformed, but we leave 0 so we only fail on a
                // real fixup.
                symbol_values[si] = 0;
                continue;
            }
            const g = globals.get(sym.name) orelse {
                // Surface the offending name to stderr before
                // returning the structured error. Otherwise the
                // operator just sees `zelf: UnresolvedSymbol` with
                // no hint as to which symbol. Common culprits when
                // linking clang-compiled objects without compatible
                // flags include `__stack_chk_fail`, `memcpy`, and
                // `__ubsan_handle_*`.
                std.debug.print("zelf: unresolved symbol: {s}\n", .{sym.name});
                return LinkError.UnresolvedSymbol;
            };
            symbol_values[si] = g.value;
        }

        // Per-object SectionTarget slice indexed by local section idx.
        var targets = try allocator.alloc(relocations.SectionTarget, obj.sections.len);
        defer allocator.free(targets);
        for (targets) |*t| t.* = .{};

        for (obj.sections, 0..) |sec, li| {
            const merged_i = sec_map[base + li];
            if (merged_i < 0) {
                // Section exists in the input but was intentionally
                // dropped from the output layout because it isn't
                // allocatable (`.debug_*`, `.comment`, `.note.*`,
                // etc.). Mark the slot as ignored so any `.rela.*`
                // relocations targeting it are silently skipped
                // rather than erroring out. Real linkers behave the
                // same way when stripping debug info.
                if ((sec.sh_flags & reader.SHF_ALLOC) == 0) {
                    targets[li] = .{ .ignored = true };
                }
                continue;
            }
            const mi: usize = @intCast(merged_i);
            const bytes = layout.sectionBytes(mi) orelse continue;
            const vaddr = layout.sectionVaddr(mi) orelse continue;
            targets[li] = .{
                .bytes = bytes,
                .addr = vaddr,
                .present = true,
            };
        }

        try relocations.applyAll(targets, obj.relocations, symbol_values);
    }

    // ---- 7. Resolve entry and patch ------------------------------------
    const entry_entry = globals.get(args.entry) orelse
        return LinkError.EntryNotFound;
    layout.entry = entry_entry.value;

    if (args.verbose) {
        std.debug.print(
            "link: symbols={d} globals={d} relocs={d} output={s} entry={s}=0x{x}\n",
            .{
                total_symbols,
                globals.count(),
                total_relocs,
                args.output,
                args.entry,
                layout.entry,
            },
        );
    }

    // ---- 8. Emit the executable ----------------------------------------
    try writer.writeExecutable(allocator, args.output, layout);

    return 0;
}

// -- Top-level entry point --------------------------------------------------

/// Errors returned by `run`. Combines argument-parsing errors with the
/// full link pipeline's error set.
pub const RunError = ArgsError || LinkPipelineError;

/// Top-level CLI entry point invoked from `main.zig`.
///
/// Parses `argv`, handles `--help`, and hands off to `link`. Returns
/// the exit code the process should use.
pub fn run(allocator: Allocator, argv: []const []const u8) RunError!u8 {
    var args = try parse(allocator, argv);
    defer args.deinit(allocator);

    if (args.help) {
        std.debug.print("{s}", .{HELP_TEXT});
        return 0;
    }

    return link(allocator, args);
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
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = a_bytes });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "b.o", .data = b_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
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
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "empty.o", .data = "" });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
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
    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const p = try std.fs.path.join(allocator, &.{ dir_path, "does-not-exist.o" });
    defer allocator.free(p);

    var inputs = [_][]const u8{p};
    const args = Args{ .inputs = &inputs };
    const r = discoverInputs(allocator, args);
    try testing.expectError(std.Io.File.OpenError.FileNotFound, r);
}

test "discoverInputs: NotRegularFile when path is a directory" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(testing.io, "sub", .default_dir);

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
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
            err == std.Io.File.OpenError.IsDir);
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

// ------------------------------------------------------------------
// Link-pipeline tests
// ------------------------------------------------------------------

/// Options for `buildMinimalObject` / `buildObjectWithReloc`.
const MinimalObjectOpts = struct {
    /// Bytes to place in `.text` (raw instruction stream).
    text: []const u8,
    /// Name of the single STB_GLOBAL STT_FUNC symbol pointing at
    /// `.text + 0`.
    sym_name: []const u8,
    /// If non-null, emit a single R_X86_64_PC32 relocation at this
    /// offset inside `.text` referencing `reloc_sym` (the same symbol
    /// named by `sym_name`) with addend `-4`. Useful for
    /// exercising end-to-end reloc application.
    pc32_at: ?u64 = null,
};

/// Build a minimal relocatable ELF64/x86-64 object file in memory.
///
/// Layout (8 section headers):
///   [0] SHN_UNDEF
///   [1] .text           SHT_PROGBITS  SHF_ALLOC|SHF_EXECINSTR
///   [2] .symtab         SHT_SYMTAB
///   [3] .strtab         SHT_STRTAB
///   [4] .shstrtab       SHT_STRTAB
///   [5] .rela.text      SHT_RELA       (only if opts.pc32_at != null)
///
/// Symbol table (always):
///   [0] null
///   [1] STT_SECTION .text (STB_LOCAL)
///   [2] STB_GLOBAL STT_FUNC opts.sym_name @ .text+0
fn buildMinimalObject(
    allocator: Allocator,
    opts: MinimalObjectOpts,
) ![]u8 {
    const r = reader;
    const has_rela = opts.pc32_at != null;
    const n_shdrs: u16 = if (has_rela) 6 else 5;

    // ---- .shstrtab content ----
    // Build dynamically so we can include ".rela.text" only when needed.
    var shstr: std.ArrayList(u8) = .empty;
    defer shstr.deinit(allocator);
    try shstr.append(allocator, 0); // index 0 = ""
    const o_text: u32 = @intCast(shstr.items.len);
    try shstr.appendSlice(allocator, ".text\x00");
    const o_symtab: u32 = @intCast(shstr.items.len);
    try shstr.appendSlice(allocator, ".symtab\x00");
    const o_strtab: u32 = @intCast(shstr.items.len);
    try shstr.appendSlice(allocator, ".strtab\x00");
    const o_shstrtab: u32 = @intCast(shstr.items.len);
    try shstr.appendSlice(allocator, ".shstrtab\x00");
    var o_rela_text: u32 = 0;
    if (has_rela) {
        o_rela_text = @intCast(shstr.items.len);
        try shstr.appendSlice(allocator, ".rela.text\x00");
    }

    // ---- .strtab (symbol names) ----
    var strtab: std.ArrayList(u8) = .empty;
    defer strtab.deinit(allocator);
    try strtab.append(allocator, 0);
    const sym_name_off: u32 = @intCast(strtab.items.len);
    try strtab.appendSlice(allocator, opts.sym_name);
    try strtab.append(allocator, 0);

    // ---- Symbols ----
    var syms = [_]r.Sym{
        .{ .st_name = 0, .st_info = 0, .st_other = 0, .st_shndx = r.SHN_UNDEF, .st_value = 0, .st_size = 0 },
        .{ .st_name = 0, .st_info = r.stInfo(r.STB_LOCAL, r.STT_SECTION), .st_other = 0, .st_shndx = 1, .st_value = 0, .st_size = 0 },
        .{ .st_name = sym_name_off, .st_info = r.stInfo(r.STB_GLOBAL, r.STT_FUNC), .st_other = 0, .st_shndx = 1, .st_value = 0, .st_size = opts.text.len },
    };
    const symtab_bytes = syms.len * @sizeOf(r.Sym);

    // ---- Relocations ----
    var rela_bytes: usize = 0;
    var relas_storage: [1]r.Rela = undefined;
    var relas: []const r.Rela = &.{};
    if (opts.pc32_at) |off| {
        relas_storage[0] = .{
            .r_offset = off,
            .r_info = r.relaInfo(2, r.R_X86_64_PC32), // symbol 2 = global
            .r_addend = -4,
        };
        relas = relas_storage[0..1];
        rela_bytes = relas.len * @sizeOf(r.Rela);
    }

    // ---- File layout ----
    const ehdr_size: u64 = @sizeOf(r.Ehdr);
    const off_text: u64 = ehdr_size;
    const off_symtab: u64 = off_text + opts.text.len;
    const off_strtab: u64 = off_symtab + symtab_bytes;
    const off_shstrtab: u64 = off_strtab + strtab.items.len;
    var off_rela: u64 = 0;
    var off_shdrs: u64 = off_shstrtab + shstr.items.len;
    if (has_rela) {
        off_rela = std.mem.alignForward(u64, off_shdrs, 8);
        off_shdrs = off_rela + rela_bytes;
    }
    off_shdrs = std.mem.alignForward(u64, off_shdrs, 8);
    const total: u64 = off_shdrs + @as(u64, n_shdrs) * @sizeOf(r.Shdr);

    const buf = try allocator.alloc(u8, @intCast(total));
    errdefer allocator.free(buf);
    @memset(buf, 0);

    // Ehdr
    var ehdr = std.mem.zeroes(r.Ehdr);
    ehdr.e_ident[r.EI_MAG0] = r.ELFMAG0;
    ehdr.e_ident[r.EI_MAG1] = r.ELFMAG1;
    ehdr.e_ident[r.EI_MAG2] = r.ELFMAG2;
    ehdr.e_ident[r.EI_MAG3] = r.ELFMAG3;
    ehdr.e_ident[r.EI_CLASS] = r.ELFCLASS64;
    ehdr.e_ident[r.EI_DATA] = r.ELFDATA2LSB;
    ehdr.e_ident[r.EI_VERSION] = r.EV_CURRENT;
    ehdr.e_type = r.ET_REL;
    ehdr.e_machine = r.EM_X86_64;
    ehdr.e_version = r.EV_CURRENT;
    ehdr.e_ehsize = @sizeOf(r.Ehdr);
    ehdr.e_shoff = off_shdrs;
    ehdr.e_shentsize = @sizeOf(r.Shdr);
    ehdr.e_shnum = n_shdrs;
    ehdr.e_shstrndx = 4;
    @memcpy(buf[0..@sizeOf(r.Ehdr)], std.mem.asBytes(&ehdr));

    @memcpy(buf[@intCast(off_text)..][0..opts.text.len], opts.text);
    @memcpy(buf[@intCast(off_symtab)..][0..symtab_bytes], std.mem.sliceAsBytes(syms[0..]));
    @memcpy(buf[@intCast(off_strtab)..][0..strtab.items.len], strtab.items);
    @memcpy(buf[@intCast(off_shstrtab)..][0..shstr.items.len], shstr.items);
    if (has_rela) {
        @memcpy(buf[@intCast(off_rela)..][0..rela_bytes], std.mem.sliceAsBytes(relas));
    }

    // Section headers
    var shdrs_storage: [6]r.Shdr = undefined;
    shdrs_storage[0] = std.mem.zeroes(r.Shdr);
    shdrs_storage[1] = .{
        .sh_name = o_text,
        .sh_type = r.SHT_PROGBITS,
        .sh_flags = r.SHF_ALLOC | r.SHF_EXECINSTR,
        .sh_addr = 0,
        .sh_offset = off_text,
        .sh_size = opts.text.len,
        .sh_link = 0,
        .sh_info = 0,
        .sh_addralign = 1,
        .sh_entsize = 0,
    };
    shdrs_storage[2] = .{
        .sh_name = o_symtab,
        .sh_type = r.SHT_SYMTAB,
        .sh_flags = 0,
        .sh_addr = 0,
        .sh_offset = off_symtab,
        .sh_size = symtab_bytes,
        .sh_link = 3, // .strtab
        .sh_info = 2, // first non-local
        .sh_addralign = 8,
        .sh_entsize = @sizeOf(r.Sym),
    };
    shdrs_storage[3] = .{
        .sh_name = o_strtab,
        .sh_type = r.SHT_STRTAB,
        .sh_flags = 0,
        .sh_addr = 0,
        .sh_offset = off_strtab,
        .sh_size = strtab.items.len,
        .sh_link = 0,
        .sh_info = 0,
        .sh_addralign = 1,
        .sh_entsize = 0,
    };
    shdrs_storage[4] = .{
        .sh_name = o_shstrtab,
        .sh_type = r.SHT_STRTAB,
        .sh_flags = 0,
        .sh_addr = 0,
        .sh_offset = off_shstrtab,
        .sh_size = shstr.items.len,
        .sh_link = 0,
        .sh_info = 0,
        .sh_addralign = 1,
        .sh_entsize = 0,
    };
    if (has_rela) {
        shdrs_storage[5] = .{
            .sh_name = o_rela_text,
            .sh_type = r.SHT_RELA,
            .sh_flags = r.SHF_INFO_LINK,
            .sh_addr = 0,
            .sh_offset = off_rela,
            .sh_size = rela_bytes,
            .sh_link = 2, // .symtab
            .sh_info = 1, // applies to .text
            .sh_addralign = 8,
            .sh_entsize = @sizeOf(r.Rela),
        };
    }
    const shdrs_slice = shdrs_storage[0..n_shdrs];
    @memcpy(
        buf[@intCast(off_shdrs)..][0 .. n_shdrs * @sizeOf(r.Shdr)],
        std.mem.sliceAsBytes(shdrs_slice),
    );

    return buf;
}

// Minimal x86-64 Linux `_start` that exits cleanly with status 0:
//   48 31 ff          xor rdi, rdi
//   48 c7 c0 3c 00 00 00   mov rax, 60 (__NR_exit)
//   0f 05             syscall
const link_text_exit0 = [_]u8{
    0x48, 0x31, 0xff,
    0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00,
    0x0f, 0x05,
};

test "link: happy path writes ET_EXEC ELF with entry in R+X segment" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const obj_bytes = try buildMinimalObject(allocator, .{
        .text = &link_text_exit0,
        .sym_name = "_start",
    });
    defer allocator.free(obj_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = obj_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const obj_path = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(obj_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "out.elf" });
    defer allocator.free(out_path);

    var inputs = [_][]const u8{obj_path};
    const args = Args{
        .inputs = &inputs,
        .output = out_path,
        .entry = "_start",
    };

    const rc = try link(allocator, args);
    try testing.expectEqual(@as(u8, 0), rc);

    // Read back the produced executable and validate its shape.
    const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, out_path, allocator, .limited(1 << 20));
    defer allocator.free(bytes);

    try testing.expect(bytes.len >= @sizeOf(reader.Ehdr));
    try testing.expectEqual(@as(u8, 0x7f), bytes[0]);
    try testing.expectEqual(@as(u8, 'E'), bytes[1]);
    try testing.expectEqual(@as(u8, 'L'), bytes[2]);
    try testing.expectEqual(@as(u8, 'F'), bytes[3]);

    var ehdr: reader.Ehdr = undefined;
    @memcpy(std.mem.asBytes(&ehdr), bytes[0..@sizeOf(reader.Ehdr)]);
    try testing.expectEqual(writer.ET_EXEC, ehdr.e_type);
    try testing.expectEqual(writer.EM_X86_64, ehdr.e_machine);
    try testing.expect(ehdr.e_phnum >= 1);

    // Walk the program headers to confirm the entry point falls inside
    // a PT_LOAD with PF_R|PF_X.
    var found = false;
    const ph_off: usize = @intCast(ehdr.e_phoff);
    var i: usize = 0;
    while (i < ehdr.e_phnum) : (i += 1) {
        var ph: writer.Phdr = undefined;
        const off = ph_off + i * @sizeOf(writer.Phdr);
        @memcpy(std.mem.asBytes(&ph), bytes[off..][0..@sizeOf(writer.Phdr)]);
        if (ph.p_type != writer.PT_LOAD) continue;
        if (ehdr.e_entry >= ph.p_vaddr and ehdr.e_entry < ph.p_vaddr + ph.p_memsz) {
            try testing.expectEqual(writer.PF_R | writer.PF_X, ph.p_flags);
            found = true;
        }
    }
    try testing.expect(found);
}

test "link: EntryNotFound when the entry symbol is absent" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const obj_bytes = try buildMinimalObject(allocator, .{
        .text = &link_text_exit0,
        .sym_name = "foo", // NOT _start
    });
    defer allocator.free(obj_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = obj_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const obj_path = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(obj_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "out.elf" });
    defer allocator.free(out_path);

    var inputs = [_][]const u8{obj_path};
    const args = Args{
        .inputs = &inputs,
        .output = out_path,
        .entry = "_start",
    };

    try testing.expectError(LinkError.EntryNotFound, link(allocator, args));
}

test "parse: --verbose / -v toggles Args.verbose" {
    const testing = std.testing;
    {
        const argv = [_][]const u8{ "p", "--verbose", "a.o" };
        var args = try parse(testing.allocator, &argv);
        defer args.deinit(testing.allocator);
        try testing.expect(args.verbose);
    }
    {
        const argv = [_][]const u8{ "p", "-v", "a.o" };
        var args = try parse(testing.allocator, &argv);
        defer args.deinit(testing.allocator);
        try testing.expect(args.verbose);
    }
    {
        const argv = [_][]const u8{ "p", "a.o" };
        var args = try parse(testing.allocator, &argv);
        defer args.deinit(testing.allocator);
        try testing.expect(!args.verbose);
    }
}

test "link: verbose flag runs the verbose logging path without asserting stderr" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const obj_bytes = try buildMinimalObject(allocator, .{
        .text = &link_text_exit0,
        .sym_name = "_start",
    });
    defer allocator.free(obj_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = obj_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const obj_path = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(obj_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "out.elf" });
    defer allocator.free(out_path);

    var inputs = [_][]const u8{obj_path};
    const args = Args{
        .inputs = &inputs,
        .output = out_path,
        .entry = "_start",
        .verbose = true,
    };

    // We only assert the pipeline still returns 0; stderr content is
    // explicitly not part of the contract.
    const rc = try link(allocator, args);
    try testing.expectEqual(@as(u8, 0), rc);
}

test "run: --help returns 0 without touching the link pipeline" {
    const testing = std.testing;
    // Intentionally no positional inputs: run must short-circuit on
    // --help before calling link (which would fail on NoInputs).
    const argv = [_][]const u8{ "zig-elf-linker", "--help" };
    const rc = try run(testing.allocator, &argv);
    try testing.expectEqual(@as(u8, 0), rc);
}

test "run: -h short form also returns 0" {
    const testing = std.testing;
    const argv = [_][]const u8{ "zig-elf-linker", "-h" };
    const rc = try run(testing.allocator, &argv);
    try testing.expectEqual(@as(u8, 0), rc);
}

test "link: end-to-end fixture with a PC32 relocation applied in place" {
    const testing = std.testing;
    const allocator = testing.allocator;

    // .text = `call _start ; <exit0 stub>`. The CALL's 4-byte
    // displacement field starts at offset 1 and is the target of a
    // self-referential PC32 reloc (symbol _start at .text+0, addend
    // -4). After fixup it should read as i32 -5 (= 0xfffffffb LE).
    const text = [_]u8{
        0xE8, 0x00, 0x00, 0x00, 0x00, // call rel32 (placeholder)
        0x48, 0x31, 0xff, // xor rdi, rdi
        0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax, 60
        0x0f, 0x05, // syscall
    };

    const obj_bytes = try buildMinimalObject(allocator, .{
        .text = &text,
        .sym_name = "_start",
        .pc32_at = 1,
    });
    defer allocator.free(obj_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = obj_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const obj_path = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(obj_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "out.elf" });
    defer allocator.free(out_path);

    var inputs = [_][]const u8{obj_path};
    const args = Args{
        .inputs = &inputs,
        .output = out_path,
        .entry = "_start",
    };

    const rc = try link(allocator, args);
    try testing.expectEqual(@as(u8, 0), rc);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, out_path, allocator, .limited(1 << 20));
    defer allocator.free(bytes);

    // ELF magic.
    try testing.expectEqual(@as(u8, 0x7f), bytes[0]);
    try testing.expectEqual(@as(u8, 'E'), bytes[1]);
    try testing.expectEqual(@as(u8, 'L'), bytes[2]);
    try testing.expectEqual(@as(u8, 'F'), bytes[3]);

    // With a single R+X segment and `_start` at .text+0, the entry
    // point is exactly the segment's vaddr, which writer lays out at
    // DEFAULT_BASE_VADDR + PAGE_SIZE.
    var ehdr: reader.Ehdr = undefined;
    @memcpy(std.mem.asBytes(&ehdr), bytes[0..@sizeOf(reader.Ehdr)]);
    try testing.expectEqual(writer.ET_EXEC, ehdr.e_type);
    const expected_entry: u64 = writer.DEFAULT_BASE_VADDR + writer.PAGE_SIZE;
    try testing.expectEqual(expected_entry, ehdr.e_entry);

    // The relocated CALL displacement must be -5 (i32 LE):
    //   disp = S + A - P = 0 + (-4) - 1 = -5  (relative to .text base)
    // In the file, .text starts at file_off = PAGE_SIZE, so the
    // displacement slot begins at PAGE_SIZE + 1.
    const disp_off: usize = @intCast(writer.PAGE_SIZE + 1);
    const disp = std.mem.readInt(i32, bytes[disp_off..][0..4], .little);
    try testing.expectEqual(@as(i32, -5), disp);
}

test "link: DuplicateSymbol when two objects define a strong _start" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const a_bytes = try buildMinimalObject(allocator, .{
        .text = &link_text_exit0,
        .sym_name = "_start",
    });
    defer allocator.free(a_bytes);
    const b_bytes = try buildMinimalObject(allocator, .{
        .text = &link_text_exit0,
        .sym_name = "_start",
    });
    defer allocator.free(b_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.o", .data = a_bytes });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "b.o", .data = b_bytes });

    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const a_path = try std.fs.path.join(allocator, &.{ dir_path, "a.o" });
    defer allocator.free(a_path);
    const b_path = try std.fs.path.join(allocator, &.{ dir_path, "b.o" });
    defer allocator.free(b_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "out.elf" });
    defer allocator.free(out_path);

    var inputs = [_][]const u8{ a_path, b_path };
    const args = Args{
        .inputs = &inputs,
        .output = out_path,
        .entry = "_start",
    };

    try testing.expectError(LinkError.DuplicateSymbol, link(allocator, args));
}
