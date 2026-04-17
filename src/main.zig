const std = @import("std");

pub const reader = @import("reader/reader.zig");
pub const relocations = @import("relocations/relocations.zig");
pub const writer = @import("writer/writer.zig");
pub const cli = @import("cli/cli.zig");

pub fn scaffold() u32 {
    return 42;
}

test "scaffold" {
    try std.testing.expectEqual(@as(u32, 42), scaffold());
}

/// Process entry point. Collects argv, hands it to `cli.run`, and
/// translates the returned exit code into `std.process.exit`.
///
/// Errors from the link pipeline are printed to stderr and mapped to
/// exit code 1 so the shell sees a clean non-zero status rather than
/// a panic-style trace.
pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const argv = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, argv);

    const code = cli.run(allocator, argv) catch |err| {
        std.debug.print("zig-elf-linker: {s}\n", .{@errorName(err)});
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
