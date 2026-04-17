const std = @import("std");

pub const reader = @import("reader/reader.zig");
pub const relocations = @import("relocations/relocations.zig");

pub fn scaffold() u32 {
    return 42;
}

test "scaffold" {
    try std.testing.expectEqual(@as(u32, 42), scaffold());
}

comptime {
    _ = reader;
    _ = relocations;
}
