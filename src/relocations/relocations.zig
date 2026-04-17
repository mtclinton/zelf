//! x86-64 relocation type handlers.
//!
//! This module applies the relocation types we support in a static link
//! (no PLT, no runtime GOT): `R_X86_64_64`, `R_X86_64_PC32`,
//! `R_X86_64_PLT32`, `R_X86_64_GOTPCREL`, `R_X86_64_32`, and
//! `R_X86_64_32S`. Unsupported relocation types return
//! `RelocationError.UnsupportedRelocation`.
//!
//! The numeric enum values match the reader's `R_X86_64_*` constants and
//! the x86-64 psABI, so reader relocations can be routed directly into
//! this module.

const std = @import("std");
const reader = @import("../reader/reader.zig");

// -- Relocation type enum --------------------------------------------------

/// x86-64 relocation types supported by the linker. Values match the
/// psABI and the `R_X86_64_*` constants exported by `src/reader`.
pub const RelocationType = enum(u32) {
    none = 0,
    abs64 = 1, // R_X86_64_64
    pc32 = 2, // R_X86_64_PC32
    plt32 = 4, // R_X86_64_PLT32
    gotpcrel = 9, // R_X86_64_GOTPCREL
    abs32 = 10, // R_X86_64_32
    abs32s = 11, // R_X86_64_32S

    /// Convert a raw `R_X86_64_*` code from the reader into a
    /// `RelocationType`. Returns `UnsupportedRelocation` for any code
    /// that this linker does not handle yet.
    pub fn fromRaw(raw: u32) RelocationError!RelocationType {
        return switch (raw) {
            reader.R_X86_64_NONE => .none,
            reader.R_X86_64_64 => .abs64,
            reader.R_X86_64_PC32 => .pc32,
            reader.R_X86_64_PLT32 => .plt32,
            reader.R_X86_64_GOTPCREL => .gotpcrel,
            reader.R_X86_64_32 => .abs32,
            reader.R_X86_64_32S => .abs32s,
            else => RelocationError.UnsupportedRelocation,
        };
    }
};

// -- Errors ----------------------------------------------------------------

/// Error set for relocation application. These are the only errors a
/// caller needs to match on.
pub const RelocationError = error{
    /// Relocation type is outside the supported set for x86-64 static
    /// linking.
    UnsupportedRelocation,
    /// The write range (offset .. offset + width) would fall outside the
    /// target section's bytes.
    OutOfBounds,
    /// A 32-bit relocation (PC32/PLT32/GOTPCREL/32/32S) produced a value
    /// that does not fit in 32 bits with the required signedness.
    Overflow,
};

// -------------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------------

test "RelocationType values match psABI codes" {
    const testing = std.testing;
    try testing.expectEqual(@as(u32, 0), @intFromEnum(RelocationType.none));
    try testing.expectEqual(@as(u32, 1), @intFromEnum(RelocationType.abs64));
    try testing.expectEqual(@as(u32, 2), @intFromEnum(RelocationType.pc32));
    try testing.expectEqual(@as(u32, 4), @intFromEnum(RelocationType.plt32));
    try testing.expectEqual(@as(u32, 9), @intFromEnum(RelocationType.gotpcrel));
    try testing.expectEqual(@as(u32, 10), @intFromEnum(RelocationType.abs32));
    try testing.expectEqual(@as(u32, 11), @intFromEnum(RelocationType.abs32s));
}

test "RelocationType values align with reader constants" {
    const testing = std.testing;
    try testing.expectEqual(reader.R_X86_64_NONE, @intFromEnum(RelocationType.none));
    try testing.expectEqual(reader.R_X86_64_64, @intFromEnum(RelocationType.abs64));
    try testing.expectEqual(reader.R_X86_64_PC32, @intFromEnum(RelocationType.pc32));
    try testing.expectEqual(reader.R_X86_64_PLT32, @intFromEnum(RelocationType.plt32));
    try testing.expectEqual(reader.R_X86_64_GOTPCREL, @intFromEnum(RelocationType.gotpcrel));
    try testing.expectEqual(reader.R_X86_64_32, @intFromEnum(RelocationType.abs32));
    try testing.expectEqual(reader.R_X86_64_32S, @intFromEnum(RelocationType.abs32s));
}

test "RelocationType.fromRaw: supported types" {
    const testing = std.testing;
    try testing.expectEqual(RelocationType.none, try RelocationType.fromRaw(reader.R_X86_64_NONE));
    try testing.expectEqual(RelocationType.abs64, try RelocationType.fromRaw(reader.R_X86_64_64));
    try testing.expectEqual(RelocationType.pc32, try RelocationType.fromRaw(reader.R_X86_64_PC32));
    try testing.expectEqual(RelocationType.plt32, try RelocationType.fromRaw(reader.R_X86_64_PLT32));
    try testing.expectEqual(RelocationType.gotpcrel, try RelocationType.fromRaw(reader.R_X86_64_GOTPCREL));
    try testing.expectEqual(RelocationType.abs32, try RelocationType.fromRaw(reader.R_X86_64_32));
    try testing.expectEqual(RelocationType.abs32s, try RelocationType.fromRaw(reader.R_X86_64_32S));
}

test "RelocationType.fromRaw: unsupported codes return UnsupportedRelocation" {
    const testing = std.testing;
    try testing.expectError(
        RelocationError.UnsupportedRelocation,
        RelocationType.fromRaw(reader.R_X86_64_GOT32),
    );
    try testing.expectError(
        RelocationError.UnsupportedRelocation,
        RelocationType.fromRaw(0xdead_beef),
    );
}
