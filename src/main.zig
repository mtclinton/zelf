const std = @import("std");

pub fn scaffold() u32 {
    return 42;
}

test "scaffold" {
    try std.testing.expectEqual(@as(u32, 42), scaffold());
}
