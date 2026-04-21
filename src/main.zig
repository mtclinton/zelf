const std = @import("std");

pub const reader = @import("reader/reader.zig");
pub const relocations = @import("relocations/relocations.zig");
pub const writer = @import("writer/writer.zig");
pub const cli = @import("cli/cli.zig");

/// Process entry point. Collects argv, hands it to `cli.run`, and
/// translates the returned exit code into `std.process.exit`.
///
/// Errors from the link pipeline are printed to stderr and mapped to
/// exit code 1 so the shell sees a clean non-zero status rather than
/// a panic-style trace.
pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const arena = init.arena.allocator();

    // `toSlice` returns `[]const [:0]const u8`; the parser treats each arg
    // as `[]const u8`, so copy pointers through the element coercion.
    const args_z = try init.minimal.args.toSlice(arena);
    const argv = try arena.alloc([]const u8, args_z.len);
    for (args_z, argv) |src, *dst| dst.* = src;

    const code = cli.run(allocator, argv) catch |err| {
        std.debug.print("zelf: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    std.process.exit(code);
}

comptime {
    _ = reader;
    _ = relocations;
    _ = writer;
    _ = cli;
}
