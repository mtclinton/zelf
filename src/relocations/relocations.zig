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

// -- Individual relocation appliers ----------------------------------------

/// Apply an `R_X86_64_64` relocation: write `symbol_value + addend`
/// as a little-endian 64-bit word at `offset` inside `bytes`.
///
/// Wraparound in `S + A` is silently ignored — the psABI defines it as
/// a modular 64-bit add. The only failure mode is a write range that
/// extends past `bytes`.
pub fn applyAbs64(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
) RelocationError!void {
    const off = std.math.cast(usize, offset) orelse return RelocationError.OutOfBounds;
    if (off > bytes.len or bytes.len - off < 8) return RelocationError.OutOfBounds;

    // S + A, modular 64-bit. Interpret the addend as an unsigned value
    // and use wrapping addition; bitcast the negative case.
    const value: u64 = symbol_value +% @as(u64, @bitCast(addend));
    std.mem.writeInt(u64, bytes[off..][0..8], value, .little);
}

/// Apply an `R_X86_64_PC32` relocation: compute `S + A - P` (where
/// `P = section_addr + offset`, the virtual address of the fixup) and
/// write the result as a sign-extended little-endian i32 at `offset`.
///
/// Returns `Overflow` if the signed displacement falls outside
/// `[i32.min, i32.max]` (i.e. the target is more than ~2 GiB from the
/// fixup site). Returns `OutOfBounds` if the 4-byte write range is not
/// fully inside `bytes`.
pub fn applyPc32(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
    section_addr: u64,
) RelocationError!void {
    const off = std.math.cast(usize, offset) orelse return RelocationError.OutOfBounds;
    if (off > bytes.len or bytes.len - off < 4) return RelocationError.OutOfBounds;

    // Compute S + A - P in i128 so nothing we care about can overflow
    // during the intermediate calculation.
    const s: i128 = @intCast(symbol_value);
    const a: i128 = @intCast(addend);
    const p_u64 = section_addr +% offset;
    const p: i128 = @intCast(p_u64);
    const disp: i128 = s + a - p;

    if (disp < std.math.minInt(i32) or disp > std.math.maxInt(i32)) {
        return RelocationError.Overflow;
    }
    const disp_i32: i32 = @intCast(disp);
    std.mem.writeInt(i32, bytes[off..][0..4], disp_i32, .little);
}

/// Apply an `R_X86_64_PLT32` relocation. In a dynamic link this would
/// resolve through a PLT entry; in a static link there is no PLT and
/// the relocation reduces to the same math as `R_X86_64_PC32`:
/// `S + A - P` as a sign-extended i32. We forward directly.
///
/// This is a standard static-link shortcut: `ld -static` and tools
/// like `mold -static` treat PLT32 and PC32 identically when no PLT
/// is being emitted.
pub fn applyPlt32(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
    section_addr: u64,
) RelocationError!void {
    return applyPc32(bytes, offset, symbol_value, addend, section_addr);
}

/// Apply an `R_X86_64_32` relocation: write `S + A` as a 32-bit
/// unsigned little-endian value. Errors with `Overflow` if the result
/// does not fit in a u32 (i.e. the high 32 bits are nonzero).
pub fn applyAbs32(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
) RelocationError!void {
    const off = std.math.cast(usize, offset) orelse return RelocationError.OutOfBounds;
    if (off > bytes.len or bytes.len - off < 4) return RelocationError.OutOfBounds;

    // S + A modular u64, then require the top 32 bits to be zero.
    const value: u64 = symbol_value +% @as(u64, @bitCast(addend));
    if (value > std.math.maxInt(u32)) return RelocationError.Overflow;
    std.mem.writeInt(u32, bytes[off..][0..4], @intCast(value), .little);
}

/// Apply an `R_X86_64_32S` relocation: write `S + A` as a 32-bit
/// signed little-endian value. Errors with `Overflow` if the signed
/// result does not fit in an i32.
pub fn applyAbs32S(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
) RelocationError!void {
    const off = std.math.cast(usize, offset) orelse return RelocationError.OutOfBounds;
    if (off > bytes.len or bytes.len - off < 4) return RelocationError.OutOfBounds;

    // Treat S as signed (so addresses above 2^63 look negative, which
    // matches what a tiny static image near 0x400000 produces when
    // combined with a moderate addend) and range-check i32.
    const s_signed: i64 = @bitCast(symbol_value);
    const sum_i128: i128 = @as(i128, s_signed) + @as(i128, addend);
    if (sum_i128 < std.math.minInt(i32) or sum_i128 > std.math.maxInt(i32)) {
        return RelocationError.Overflow;
    }
    std.mem.writeInt(i32, bytes[off..][0..4], @intCast(sum_i128), .little);
}

/// Apply an `R_X86_64_GOTPCREL` relocation.
///
/// The psABI defines this as `G + GOT + A - P` where `G + GOT` is the
/// virtual address of the target's GOT entry. In a fully static link
/// with no runtime GOT, we take the standard shortcut of treating the
/// symbol value itself as the GOT entry's effective address — i.e.
/// computing `S + A - P` the same way as PC32. This changes the
/// semantics of instructions like `mov foo@GOTPCREL(%rip), %rax`
/// (which load the address) into an effective `lea`, and matches what
/// `-no-pie -static` linkers do when the referenced symbol is local.
///
/// Limitation: this is correct when upstream code has been compiled
/// with GOTPCREL relaxation in mind (the common case for Linux static
/// executables with -fno-PIE), but does *not* generate a real GOT
/// entry. A future dynamic linker mode would need a distinct path.
pub fn applyGotpcrel32(
    bytes: []u8,
    offset: u64,
    symbol_value: u64,
    addend: i64,
    section_addr: u64,
) RelocationError!void {
    return applyPc32(bytes, offset, symbol_value, addend, section_addr);
}

// -- Dispatcher -----------------------------------------------------------

/// Everything the dispatcher needs to apply a single relocation. The
/// `section_bytes` buffer is the target section's decoded bytes
/// (mutable — fixups write into it), `section_addr` is its virtual
/// address after layout, and `symbol_value` is the already-resolved
/// runtime address of the relocation's symbol.
pub const RelocContext = struct {
    /// Mutable bytes of the section the fixup lives in.
    section_bytes: []u8,
    /// Virtual address this section will load at.
    section_addr: u64,
    /// Resolved runtime address of the reloc's symbol.
    symbol_value: u64,
};

/// Apply a single relocation, routing on its type.
///
/// `reloc` is the reader's `Relocation` struct — we don't redeclare the
/// shape here. Unknown or unsupported relocation types return
/// `UnsupportedRelocation`.
pub fn apply(ctx: RelocContext, reloc: reader.Relocation) RelocationError!void {
    const t = try RelocationType.fromRaw(reloc.type);
    switch (t) {
        .none => return,
        .abs64 => return applyAbs64(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
        ),
        .pc32 => return applyPc32(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
            ctx.section_addr,
        ),
        .plt32 => return applyPlt32(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
            ctx.section_addr,
        ),
        .gotpcrel => return applyGotpcrel32(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
            ctx.section_addr,
        ),
        .abs32 => return applyAbs32(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
        ),
        .abs32s => return applyAbs32S(
            ctx.section_bytes,
            reloc.offset,
            ctx.symbol_value,
            reloc.addend,
        ),
    }
}

// -- Batch driver ----------------------------------------------------------

/// Per-section target info used by `applyAll`. `bytes` is the mutable
/// buffer that fixups will write into (for SHT_NOBITS this can be an
/// empty slice — a relocation should never target a NOBITS section in
/// a valid object, but we surface the mismatch via OutOfBounds rather
/// than crashing). `addr` is the section's assigned virtual address.
///
/// Three states:
///
///   `present = true, ignored = false` — section is laid out in the
///       output; fixups apply to `bytes` at virtual address `addr`.
///
///   `present = false, ignored = true` — section exists in the input
///       but was intentionally dropped from the output (typically a
///       non-`SHF_ALLOC` section like `.debug_info`, `.comment`, a
///       `.rela.*` target that the linker strips). Relocations that
///       target it are silently skipped, matching the behaviour of a
///       real linker that drops debug info.
///
///   `present = false, ignored = false` — a section slot that does
///       not correspond to any real section (SHN_UNDEF, SHT_NULL,
///       SHT_STRTAB, ...). A relocation that targets one is a
///       malformed input and surfaces as `BadTargetSection`.
pub const SectionTarget = struct {
    bytes: []u8 = &.{},
    addr: u64 = 0,
    present: bool = false,
    ignored: bool = false,
};

/// Batch error set: the dispatcher's errors plus the two batch-only
/// malformed-input conditions.
pub const ApplyAllError = RelocationError || error{
    /// `reloc.target_section` is outside `ctx_per_section` or points
    /// at a section flagged `present = false`.
    BadTargetSection,
    /// `reloc.symbol_index` is outside `symbol_values`.
    BadSymbolIndex,
};

/// Apply every relocation in `relocs` in order.
///
/// - `ctx_per_section[i]` describes section index `i`. The slice must be
///   long enough to index any `reloc.target_section` encountered.
/// - `symbol_values[i]` is the already-resolved runtime address of
///   symbol index `i`. The linker driver is responsible for symbol
///   resolution before calling this.
///
/// Returns on the first failed fixup; partial writes to earlier fixups
/// are not rolled back (they share the input buffer).
pub fn applyAll(
    ctx_per_section: []const SectionTarget,
    relocs: []const reader.Relocation,
    symbol_values: []const u64,
) ApplyAllError!void {
    for (relocs) |r| {
        if (r.target_section >= ctx_per_section.len) return ApplyAllError.BadTargetSection;
        const target = ctx_per_section[r.target_section];
        // Section deliberately dropped from the output (e.g. stripped
        // debug info): skip relocations that target it. The fixup has
        // nowhere to land and the bytes it would patch don't exist in
        // the executable.
        if (target.ignored) continue;
        if (!target.present) return ApplyAllError.BadTargetSection;
        if (r.symbol_index >= symbol_values.len) return ApplyAllError.BadSymbolIndex;

        const ctx = RelocContext{
            .section_bytes = target.bytes,
            .section_addr = target.addr,
            .symbol_value = symbol_values[r.symbol_index],
        };
        try apply(ctx, r);
    }
}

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

test "applyAbs64: writes S+A at offset (table-driven)" {
    const testing = std.testing;

    const Case = struct {
        offset: u64,
        symbol_value: u64,
        addend: i64,
        expected: u64,
    };
    const cases = [_]Case{
        .{ .offset = 0, .symbol_value = 0, .addend = 0, .expected = 0 },
        .{ .offset = 0, .symbol_value = 0x1000, .addend = 0, .expected = 0x1000 },
        .{ .offset = 8, .symbol_value = 0x4000_0000, .addend = 0x24, .expected = 0x4000_0024 },
        .{ .offset = 16, .symbol_value = 0xdead_beef_cafe_babe, .addend = 0, .expected = 0xdead_beef_cafe_babe },
        .{ .offset = 0, .symbol_value = 0x1000, .addend = -8, .expected = 0x0ff8 },
        // Negative addend larger than the symbol: S+A wraps around
        // modularly, which is what the psABI specifies.
        .{ .offset = 0, .symbol_value = 0, .addend = -1, .expected = 0xffff_ffff_ffff_ffff },
    };

    for (cases) |c| {
        var buf = [_]u8{0xAA} ** 32;
        try applyAbs64(&buf, c.offset, c.symbol_value, c.addend);
        const got = std.mem.readInt(
            u64,
            buf[@intCast(c.offset)..][0..8],
            .little,
        );
        try testing.expectEqual(c.expected, got);

        // Bytes outside the write window are untouched.
        for (buf, 0..) |b, i| {
            const in_window = i >= c.offset and i < c.offset + 8;
            if (!in_window) try testing.expectEqual(@as(u8, 0xAA), b);
        }
    }
}

test "applyAbs64: OutOfBounds on short section or bad offset" {
    const testing = std.testing;

    var small = [_]u8{0} ** 7;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs64(&small, 0, 0x1000, 0),
    );

    var exact = [_]u8{0} ** 8;
    // offset 1 leaves only 7 bytes of room: too few for a u64.
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs64(&exact, 1, 0, 0),
    );

    // offset past end-of-buffer.
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs64(&exact, 9, 0, 0),
    );

    // offset = buf.len (exactly at end) also fails.
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs64(&exact, 8, 0, 0),
    );

    // Offset that overflows usize (platform-dependent but always too big
    // for any reasonable section).
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs64(&exact, std.math.maxInt(u64), 0, 0),
    );
}

test "applyAbs64: writes at the very end of the section" {
    const testing = std.testing;
    var buf = [_]u8{0} ** 8;
    try applyAbs64(&buf, 0, 0x1122_3344_5566_7788, 0);
    const got = std.mem.readInt(u64, buf[0..8], .little);
    try testing.expectEqual(@as(u64, 0x1122_3344_5566_7788), got);

    // 16-byte section, write at offset 8 (last u64 slot).
    var buf2 = [_]u8{0} ** 16;
    try applyAbs64(&buf2, 8, 0xAABB_CCDD_EEFF_0011, 0);
    const got2 = std.mem.readInt(u64, buf2[8..16], .little);
    try testing.expectEqual(@as(u64, 0xAABB_CCDD_EEFF_0011), got2);
    // Prefix left untouched.
    for (buf2[0..8]) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "applyPc32: table-driven (positive/negative deltas, boundary)" {
    const testing = std.testing;

    const Case = struct {
        section_addr: u64,
        offset: u64,
        symbol_value: u64,
        addend: i64,
        expected: i32,
    };

    // P = section_addr + offset; disp = S + A - P.
    const cases = [_]Case{
        // Classic call: call rel32, addend -4 on the reloc at
        // instruction byte 1, target 0x20 bytes away.
        .{
            .section_addr = 0x400000,
            .offset = 0x1,
            .symbol_value = 0x400020,
            .addend = -4,
            // 0x400020 + (-4) - (0x400000 + 1) = 0x20 - 4 - 1 = 0x1b
            .expected = 0x1b,
        },
        // Zero displacement (symbol is right where we're writing).
        .{
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0,
            .addend = 0,
            .expected = 0,
        },
        // Negative: symbol is earlier than P.
        .{
            .section_addr = 0x400000,
            .offset = 0x8,
            .symbol_value = 0x400000,
            .addend = 0,
            // 0x400000 - (0x400000 + 8) = -8
            .expected = -8,
        },
        // Maximum positive i32 displacement.
        .{
            .section_addr = 0,
            .offset = 0,
            .symbol_value = @as(u64, std.math.maxInt(i32)),
            .addend = 0,
            .expected = std.math.maxInt(i32),
        },
        // Minimum i32 (= -2^31) displacement via negative addend.
        .{
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0,
            .addend = std.math.minInt(i32),
            .expected = std.math.minInt(i32),
        },
    };

    for (cases, 0..) |c, i| {
        var buf = [_]u8{0xAA} ** 16;
        try applyPc32(&buf, c.offset, c.symbol_value, c.addend, c.section_addr);
        const got = std.mem.readInt(
            i32,
            buf[@intCast(c.offset)..][0..4],
            .little,
        );
        testing.expectEqual(c.expected, got) catch |err| {
            std.debug.print("case {}: expected {x} got {x}\n", .{ i, c.expected, got });
            return err;
        };
    }
}

test "applyPc32: Overflow beyond the ±2GiB boundary" {
    const testing = std.testing;

    var buf = [_]u8{0} ** 8;
    // Just past the positive edge: displacement = i32.max + 1.
    try testing.expectError(
        RelocationError.Overflow,
        applyPc32(&buf, 0, @as(u64, std.math.maxInt(i32)) + 1, 0, 0),
    );

    // Just past the negative edge: displacement = i32.min - 1.
    try testing.expectError(
        RelocationError.Overflow,
        applyPc32(&buf, 0, 0, @as(i64, std.math.minInt(i32)) - 1, 0),
    );

    // A huge positive symbol far above any reasonable image address.
    try testing.expectError(
        RelocationError.Overflow,
        applyPc32(&buf, 0, 0x1_0000_0000_0000, 0, 0),
    );
}

test "applyPc32: OutOfBounds on short section or bad offset" {
    const testing = std.testing;
    var tiny = [_]u8{0} ** 3;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyPc32(&tiny, 0, 0, 0, 0),
    );

    var four = [_]u8{0} ** 4;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyPc32(&four, 1, 0, 0, 0),
    );
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyPc32(&four, 4, 0, 0, 0),
    );
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyPc32(&four, std.math.maxInt(u64), 0, 0, 0),
    );
}

test "applyPlt32: agrees with applyPc32 across inputs" {
    const testing = std.testing;

    const Case = struct {
        section_addr: u64,
        offset: u64,
        symbol_value: u64,
        addend: i64,
    };
    const cases = [_]Case{
        .{ .section_addr = 0x400000, .offset = 0x1, .symbol_value = 0x401000, .addend = -4 },
        .{ .section_addr = 0, .offset = 0, .symbol_value = 0, .addend = 0 },
        .{ .section_addr = 0x500000, .offset = 0xc, .symbol_value = 0x4ffff0, .addend = -4 },
    };

    for (cases) |c| {
        var buf_pc = [_]u8{0xAA} ** 16;
        var buf_plt = [_]u8{0xAA} ** 16;
        try applyPc32(&buf_pc, c.offset, c.symbol_value, c.addend, c.section_addr);
        try applyPlt32(&buf_plt, c.offset, c.symbol_value, c.addend, c.section_addr);
        try testing.expectEqualSlices(u8, &buf_pc, &buf_plt);
    }
}

test "applyPlt32: Overflow and OutOfBounds match PC32 semantics" {
    const testing = std.testing;
    var buf = [_]u8{0} ** 8;
    try testing.expectError(
        RelocationError.Overflow,
        applyPlt32(&buf, 0, 0x1_0000_0000_0000, 0, 0),
    );
    var tiny = [_]u8{0} ** 3;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyPlt32(&tiny, 0, 0, 0, 0),
    );
}

test "applyGotpcrel32: reduces to PC32 in the static-link shortcut" {
    const testing = std.testing;

    // `mov foo@GOTPCREL(%rip), %rax` pattern: 7-byte instruction with
    // the reloc at byte 3 and addend -4 so the displacement points
    // from the next-instruction PC to the symbol.
    var buf = [_]u8{ 0x48, 0x8b, 0x05, 0, 0, 0, 0 };
    const section_addr: u64 = 0x401000;
    const offset: u64 = 3;
    const symbol_value: u64 = 0x402020;
    const addend: i64 = -4;

    try applyGotpcrel32(&buf, offset, symbol_value, addend, section_addr);
    const got = std.mem.readInt(i32, buf[3..7], .little);
    // disp = 0x402020 - 4 - (0x401000 + 3) = 0x1019
    try testing.expectEqual(@as(i32, 0x1019), got);

    // Agrees with applyPc32 byte-for-byte.
    var buf_pc = [_]u8{ 0x48, 0x8b, 0x05, 0, 0, 0, 0 };
    try applyPc32(&buf_pc, offset, symbol_value, addend, section_addr);
    try testing.expectEqualSlices(u8, &buf, &buf_pc);
}

test "applyGotpcrel32: Overflow and OutOfBounds" {
    const testing = std.testing;
    var buf = [_]u8{0} ** 8;
    try testing.expectError(
        RelocationError.Overflow,
        applyGotpcrel32(&buf, 0, 0, @as(i64, std.math.minInt(i32)) - 1, 0),
    );
    var short = [_]u8{0} ** 2;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyGotpcrel32(&short, 0, 0, 0, 0),
    );
}

test "applyAbs32: writes S+A as u32, errors on high bits set" {
    const testing = std.testing;
    var buf = [_]u8{0xAA} ** 8;
    try applyAbs32(&buf, 0, 0x400020, 4);
    const got = std.mem.readInt(u32, buf[0..4], .little);
    try testing.expectEqual(@as(u32, 0x400024), got);

    // S+A exactly at u32 max is fine.
    try applyAbs32(&buf, 4, std.math.maxInt(u32), 0);
    const got_max = std.mem.readInt(u32, buf[4..8], .little);
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), got_max);

    // One past u32 max overflows.
    var buf2 = [_]u8{0} ** 4;
    try testing.expectError(
        RelocationError.Overflow,
        applyAbs32(&buf2, 0, @as(u64, std.math.maxInt(u32)) + 1, 0),
    );

    // OutOfBounds.
    var tiny = [_]u8{0} ** 3;
    try testing.expectError(
        RelocationError.OutOfBounds,
        applyAbs32(&tiny, 0, 0, 0),
    );
}

test "applyAbs32S: writes S+A as i32, respects signed range" {
    const testing = std.testing;
    var buf = [_]u8{0xAA} ** 8;

    // Small positive image address fits as i32.
    try applyAbs32S(&buf, 0, 0x400020, -4);
    const got = std.mem.readInt(i32, buf[0..4], .little);
    try testing.expectEqual(@as(i32, 0x40001c), got);

    // Exact i32 max.
    try applyAbs32S(&buf, 4, std.math.maxInt(i32), 0);
    const got_max = std.mem.readInt(i32, buf[4..8], .little);
    try testing.expectEqual(std.math.maxInt(i32), got_max);

    // One past i32 max: Overflow.
    var buf2 = [_]u8{0} ** 4;
    try testing.expectError(
        RelocationError.Overflow,
        applyAbs32S(&buf2, 0, @as(u64, std.math.maxInt(i32)) + 1, 0),
    );

    // One below i32 min (via negative addend against small symbol).
    try testing.expectError(
        RelocationError.Overflow,
        applyAbs32S(&buf2, 0, 0, @as(i64, std.math.minInt(i32)) - 1),
    );
}

test "apply: dispatches every supported type (table-driven)" {
    const testing = std.testing;

    const Case = struct {
        raw_type: u32,
        // Inputs
        section_addr: u64,
        offset: u64,
        symbol_value: u64,
        addend: i64,
        // Expected bytes written starting at offset (variable width).
        expected: []const u8,
    };

    const cases = [_]Case{
        // R_X86_64_NONE: no write, bytes stay 0xAA.
        .{
            .raw_type = reader.R_X86_64_NONE,
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0x1234,
            .addend = 0,
            .expected = &[_]u8{ 0xAA, 0xAA, 0xAA, 0xAA },
        },
        // R_X86_64_64: S+A as u64 LE.
        .{
            .raw_type = reader.R_X86_64_64,
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0x1122_3344_5566_7788,
            .addend = 0,
            .expected = &[_]u8{ 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 },
        },
        // R_X86_64_PC32: S+A-P as i32 LE.
        // disp = 0x401000 - 4 - (0x400000 + 1) = 0xffb -> 0xfb 0x0f 0x00 0x00
        .{
            .raw_type = reader.R_X86_64_PC32,
            .section_addr = 0x400000,
            .offset = 1,
            .symbol_value = 0x401000,
            .addend = -4,
            .expected = &[_]u8{ 0xfb, 0x0f, 0x00, 0x00 },
        },
        // R_X86_64_PLT32: same as PC32.
        .{
            .raw_type = reader.R_X86_64_PLT32,
            .section_addr = 0x400000,
            .offset = 1,
            .symbol_value = 0x401000,
            .addend = -4,
            .expected = &[_]u8{ 0xfb, 0x0f, 0x00, 0x00 },
        },
        // R_X86_64_GOTPCREL: same as PC32 in our shortcut.
        .{
            .raw_type = reader.R_X86_64_GOTPCREL,
            .section_addr = 0x401000,
            .offset = 3,
            .symbol_value = 0x402020,
            .addend = -4,
            // disp = 0x402020 - 4 - (0x401000 + 3) = 0x1019
            .expected = &[_]u8{ 0x19, 0x10, 0x00, 0x00 },
        },
        // R_X86_64_32: S+A as u32 LE.
        .{
            .raw_type = reader.R_X86_64_32,
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0x400020,
            .addend = 4,
            .expected = &[_]u8{ 0x24, 0x00, 0x40, 0x00 },
        },
        // R_X86_64_32S: S+A as i32 LE (same bytes, different validation).
        .{
            .raw_type = reader.R_X86_64_32S,
            .section_addr = 0,
            .offset = 0,
            .symbol_value = 0x400020,
            .addend = -4,
            .expected = &[_]u8{ 0x1c, 0x00, 0x40, 0x00 },
        },
    };

    for (cases, 0..) |c, i| {
        var buf = [_]u8{0xAA} ** 16;
        const reloc = reader.Relocation{
            .offset = c.offset,
            .symbol_index = 0,
            .type = c.raw_type,
            .addend = c.addend,
            .target_section = 0,
        };
        const ctx = RelocContext{
            .section_bytes = &buf,
            .section_addr = c.section_addr,
            .symbol_value = c.symbol_value,
        };
        try apply(ctx, reloc);

        const start: usize = @intCast(c.offset);
        const end: usize = start + c.expected.len;
        testing.expectEqualSlices(u8, c.expected, buf[start..end]) catch |err| {
            std.debug.print("case {} (type={}): bytes={any}\n", .{ i, c.raw_type, buf[start..end] });
            return err;
        };
    }
}

test "apply: UnsupportedRelocation on unknown type code" {
    const testing = std.testing;
    var buf = [_]u8{0} ** 8;
    const reloc = reader.Relocation{
        .offset = 0,
        .symbol_index = 0,
        .type = reader.R_X86_64_GOT32, // not in our supported set
        .addend = 0,
        .target_section = 0,
    };
    const ctx = RelocContext{
        .section_bytes = &buf,
        .section_addr = 0,
        .symbol_value = 0,
    };
    try testing.expectError(RelocationError.UnsupportedRelocation, apply(ctx, reloc));
}

test "apply: R_X86_64_NONE is a no-op" {
    const testing = std.testing;
    var buf = [_]u8{0xCC} ** 8;
    const reloc = reader.Relocation{
        .offset = 0,
        .symbol_index = 0,
        .type = reader.R_X86_64_NONE,
        .addend = 0,
        .target_section = 0,
    };
    const ctx = RelocContext{
        .section_bytes = &buf,
        .section_addr = 0,
        .symbol_value = 0xdeadbeef,
    };
    try apply(ctx, reloc);
    for (buf) |b| try testing.expectEqual(@as(u8, 0xCC), b);
}

test "applyAll: mixed relocs produce the expected final byte pattern" {
    const testing = std.testing;

    // Synthesise a 32-byte .text section living at 0x401000.
    //
    // Fixups we will apply:
    //   1. offset 0, R_X86_64_64, symbol=0 (0xdead_beef_cafe_babe), addend=+1
    //   2. offset 8, R_X86_64_PC32, symbol=1 (0x401020), addend=-4
    //   3. offset 12, R_X86_64_32, symbol=2 (0xff00), addend=16
    //   4. offset 16, R_X86_64_PLT32, symbol=3 (0x4011f0), addend=-4
    //   5. offset 20, R_X86_64_32S, symbol=4 (-32 in two's complement), addend=0
    //   6. offset 24, R_X86_64_NONE: no-op, the 0xAA filler stays.

    var text = [_]u8{0xAA} ** 32;
    const symbols = [_]u64{
        0xdead_beef_cafe_babe, // 0
        0x401020, // 1
        0x0000_ff00, // 2
        0x0040_11f0, // 3
        @bitCast(@as(i64, -32)), // 4 (as u64: 0xfff...e0)
    };

    // Section 0 is placeholder (SHN_UNDEF analogue). Section 1 = .text.
    var ctx = [_]SectionTarget{
        .{ .bytes = &.{}, .addr = 0, .present = false },
        .{ .bytes = &text, .addr = 0x401000, .present = true },
    };

    const relocs = [_]reader.Relocation{
        .{ .offset = 0, .symbol_index = 0, .type = reader.R_X86_64_64, .addend = 1, .target_section = 1 },
        .{ .offset = 8, .symbol_index = 1, .type = reader.R_X86_64_PC32, .addend = -4, .target_section = 1 },
        .{ .offset = 12, .symbol_index = 2, .type = reader.R_X86_64_32, .addend = 16, .target_section = 1 },
        .{ .offset = 16, .symbol_index = 3, .type = reader.R_X86_64_PLT32, .addend = -4, .target_section = 1 },
        .{ .offset = 20, .symbol_index = 4, .type = reader.R_X86_64_32S, .addend = 0, .target_section = 1 },
        .{ .offset = 24, .symbol_index = 0, .type = reader.R_X86_64_NONE, .addend = 0, .target_section = 1 },
    };

    try applyAll(&ctx, &relocs, &symbols);

    // 1) 64-bit: dead_beef_cafe_babe + 1 = dead_beef_cafe_babf
    const w64 = std.mem.readInt(u64, text[0..8], .little);
    try testing.expectEqual(@as(u64, 0xdead_beef_cafe_babf), w64);

    // 2) PC32: disp = 0x401020 - 4 - (0x401000 + 8) = 0x14
    const pc = std.mem.readInt(i32, text[8..12], .little);
    try testing.expectEqual(@as(i32, 0x14), pc);

    // 3) ABS32: 0xff00 + 16 = 0xff10
    const a32 = std.mem.readInt(u32, text[12..16], .little);
    try testing.expectEqual(@as(u32, 0xff10), a32);

    // 4) PLT32: disp = 0x4011f0 - 4 - (0x401000 + 16) = 0x1dc
    const plt = std.mem.readInt(i32, text[16..20], .little);
    try testing.expectEqual(@as(i32, 0x1dc), plt);

    // 5) ABS32S: -32 fits as i32.
    const a32s = std.mem.readInt(i32, text[20..24], .little);
    try testing.expectEqual(@as(i32, -32), a32s);

    // 6) NONE: the four bytes 24..28 are still filler.
    for (text[24..28]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
    // And 28..32 was never touched.
    for (text[28..32]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
}

test "applyAll: BadTargetSection on out-of-range or absent section" {
    const testing = std.testing;

    var text = [_]u8{0} ** 16;
    var ctx = [_]SectionTarget{
        .{ .bytes = &.{}, .addr = 0, .present = false },
        .{ .bytes = &text, .addr = 0x400000, .present = true },
    };
    const symbols = [_]u64{0x1000};

    // Target section index past end.
    const out_of_range = [_]reader.Relocation{
        .{ .offset = 0, .symbol_index = 0, .type = reader.R_X86_64_64, .addend = 0, .target_section = 5 },
    };
    try testing.expectError(
        ApplyAllError.BadTargetSection,
        applyAll(&ctx, &out_of_range, &symbols),
    );

    // Target section index that isn't present.
    const absent = [_]reader.Relocation{
        .{ .offset = 0, .symbol_index = 0, .type = reader.R_X86_64_64, .addend = 0, .target_section = 0 },
    };
    try testing.expectError(
        ApplyAllError.BadTargetSection,
        applyAll(&ctx, &absent, &symbols),
    );
}

test "applyAll: BadSymbolIndex when reloc refers past the symbol table" {
    const testing = std.testing;

    var text = [_]u8{0} ** 16;
    var ctx = [_]SectionTarget{
        .{ .bytes = &text, .addr = 0x400000, .present = true },
    };
    const symbols = [_]u64{0x1000};

    const relocs = [_]reader.Relocation{
        .{ .offset = 0, .symbol_index = 42, .type = reader.R_X86_64_64, .addend = 0, .target_section = 0 },
    };
    try testing.expectError(
        ApplyAllError.BadSymbolIndex,
        applyAll(&ctx, &relocs, &symbols),
    );
}

test "applyAll: empty inputs succeed" {
    var ctx = [_]SectionTarget{};
    const relocs = [_]reader.Relocation{};
    const symbols = [_]u64{};
    try applyAll(&ctx, &relocs, &symbols);
}

test "applyAll: stops at the first failing fixup (Overflow)" {
    const testing = std.testing;

    // First fixup writes OK, second triggers Overflow; buf should show
    // the first write's bytes even though the call ultimately errors.
    var text = [_]u8{0xAA} ** 16;
    var ctx = [_]SectionTarget{
        .{ .bytes = &text, .addr = 0, .present = true },
    };
    const symbols = [_]u64{ 0x1234_5678_9abc_def0, 0x1_0000_0000 };

    const relocs = [_]reader.Relocation{
        .{ .offset = 0, .symbol_index = 0, .type = reader.R_X86_64_64, .addend = 0, .target_section = 0 },
        // ABS32 of 2^32 overflows.
        .{ .offset = 8, .symbol_index = 1, .type = reader.R_X86_64_32, .addend = 0, .target_section = 0 },
    };

    try testing.expectError(RelocationError.Overflow, applyAll(&ctx, &relocs, &symbols));

    // First fixup's bytes are present.
    const w = std.mem.readInt(u64, text[0..8], .little);
    try testing.expectEqual(@as(u64, 0x1234_5678_9abc_def0), w);
    // Second fixup's bytes remained filler.
    for (text[8..12]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
}

test "applyAll: ignored sections silently skip their relocations" {
    const testing = std.testing;

    // .text (section 1) gets one fixup that we expect to land. .debug_info
    // (section 2) is marked ignored — its `.rela.debug_info` relocation
    // must be silently skipped instead of erroring out.
    var text = [_]u8{0xAA} ** 16;

    var ctx = [_]SectionTarget{
        .{},                                                                 // 0: SHN_UNDEF
        .{ .bytes = &text, .addr = 0x401000, .present = true },              // 1: .text
        .{ .ignored = true },                                                // 2: .debug_info (dropped)
    };

    const symbols = [_]u64{ 0x401040, 0x0 };

    const relocs = [_]reader.Relocation{
        // PC32 in .text — should land.
        .{ .offset = 1, .symbol_index = 0, .type = reader.R_X86_64_PC32, .addend = -4, .target_section = 1 },
        // ABS64 targeting .debug_info — must be skipped, not error.
        .{ .offset = 0, .symbol_index = 1, .type = reader.R_X86_64_64, .addend = 0, .target_section = 2 },
        // A second valid fixup after the skip, to confirm the loop
        // continues past an ignored target rather than aborting.
        .{ .offset = 8, .symbol_index = 0, .type = reader.R_X86_64_PC32, .addend = -4, .target_section = 1 },
    };

    try applyAll(&ctx, &relocs, &symbols);

    // First PC32 wrote: disp = 0x401040 - 4 - (0x401000 + 1) = 0x3b
    try testing.expectEqual(@as(i32, 0x3b), std.mem.readInt(i32, text[1..5], .little));
    // Second PC32 wrote: disp = 0x401040 - 4 - (0x401000 + 8) = 0x34
    try testing.expectEqual(@as(i32, 0x34), std.mem.readInt(i32, text[8..12], .little));
}

test "applyAll: routes fixups to distinct target sections by index" {
    const testing = std.testing;

    // Realistic cli.link shape: `.text` lives at 0x401000, `.data` at
    // 0x402000. We dispatch one PC32 into `.text` and one ABS64 into
    // `.data`, interleaving section indices and confirming each write
    // lands in its own buffer (and the unused sections stay untouched).
    var text = [_]u8{0xAA} ** 16;
    var data = [_]u8{0xBB} ** 16;

    // Lay out seven section slots so `.text = 2` and `.data = 5` are
    // non-adjacent and both surrounded by `present = false` slots
    // (SHT_NULL / SHT_STRTAB / .symtab style entries).
    var ctx = [_]SectionTarget{
        .{}, // 0: SHN_UNDEF placeholder
        .{}, // 1: absent
        .{ .bytes = &text, .addr = 0x401000, .present = true }, // 2: .text
        .{}, // 3: absent
        .{}, // 4: absent
        .{ .bytes = &data, .addr = 0x402000, .present = true }, // 5: .data
        .{}, // 6: absent
    };

    const symbols = [_]u64{ 0x401040, 0xdead_beef_cafe_babe };

    const relocs = [_]reader.Relocation{
        // PC32 in .text at offset 1, targeting symbol 0 with addend -4.
        // disp = 0x401040 - 4 - (0x401000 + 1) = 0x3b
        .{ .offset = 1, .symbol_index = 0, .type = reader.R_X86_64_PC32, .addend = -4, .target_section = 2 },
        // ABS64 in .data at offset 8, targeting symbol 1.
        .{ .offset = 8, .symbol_index = 1, .type = reader.R_X86_64_64, .addend = 0, .target_section = 5 },
        // PC32 back in .text at offset 8: disp = symbol0 - (0x401000+8) - 4 = 0x34
        .{ .offset = 8, .symbol_index = 0, .type = reader.R_X86_64_PC32, .addend = -4, .target_section = 2 },
    };

    try applyAll(&ctx, &relocs, &symbols);

    // .text[1..5] holds the first PC32.
    try testing.expectEqual(@as(i32, 0x3b), std.mem.readInt(i32, text[1..5], .little));
    // .text[8..12] holds the second PC32.
    try testing.expectEqual(@as(i32, 0x34), std.mem.readInt(i32, text[8..12], .little));
    // .text filler outside both write windows is intact.
    try testing.expectEqual(@as(u8, 0xAA), text[0]);
    for (text[5..8]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
    for (text[12..16]) |b| try testing.expectEqual(@as(u8, 0xAA), b);

    // .data[8..16] holds the ABS64, prefix/suffix untouched.
    try testing.expectEqual(
        @as(u64, 0xdead_beef_cafe_babe),
        std.mem.readInt(u64, data[8..16], .little),
    );
    for (data[0..8]) |b| try testing.expectEqual(@as(u8, 0xBB), b);
}
