const std = @import("std");

pub const reader = @import("reader/reader.zig");
pub const relocations = @import("relocations/relocations.zig");
pub const writer = @import("writer/writer.zig");

pub fn scaffold() u32 {
    return 42;
}

test "scaffold" {
    try std.testing.expectEqual(@as(u32, 42), scaffold());
}

comptime {
    _ = reader;
    _ = relocations;
    _ = writer;
}
