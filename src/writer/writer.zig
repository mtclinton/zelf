//! Static ELF64 executable writer for x86-64.
//!
//! Produces an `ET_EXEC`, `EM_X86_64` binary with one or two `PT_LOAD`
//! segments: a read+execute segment (text/rodata) and a read+write
//! segment (data/bss). No dynamic linking, no interpreter, no section
//! header table in the output.
//!
//! The driver populates a `Layout` describing the segments to emit,
//! picks an entry point, and calls `writeExecutable`. All file offsets
//! and virtual addresses are the writer's responsibility; callers do
//! not have to pre-align anything.

const std = @import("std");
const reader = @import("../reader/reader.zig");

// -- ELF64 executable constants --------------------------------------------

/// Executable file type. Matches `reader.ET_EXEC` but re-exported here so
/// downstream users need not pull the reader in for a handful of
/// constants.
pub const ET_EXEC: u16 = reader.ET_EXEC;

/// x86-64 machine code. Mirrors `reader.EM_X86_64`.
pub const EM_X86_64: u16 = reader.EM_X86_64;

/// ELF header version. Only `EV_CURRENT` is defined.
pub const EV_CURRENT: u32 = reader.EV_CURRENT;

// -- Program header types --------------------------------------------------

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;

// -- Program header flags --------------------------------------------------

pub const PF_X: u32 = 0x1;
pub const PF_W: u32 = 0x2;
pub const PF_R: u32 = 0x4;

// -- Layout constants ------------------------------------------------------

/// Page size used for `PT_LOAD.p_align` and segment padding. Linux/x86-64
/// uses 4 KiB pages; the kernel requires `p_offset % p_align == p_vaddr
/// % p_align` which is trivially satisfied by page-aligning both.
pub const PAGE_SIZE: u64 = 0x1000;

/// Default image base for static executables. The historical non-PIE
/// default on x86-64 Linux.
pub const DEFAULT_BASE_VADDR: u64 = 0x400000;

// -- Program header struct -------------------------------------------------

/// ELF64 program-header entry. 56 bytes, little-endian on disk.
pub const Phdr = extern struct {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
};

comptime {
    std.debug.assert(@sizeOf(Phdr) == 56);
}

// -- Layout types ----------------------------------------------------------

/// Errors surfaced by the writer.
pub const WriterError = error{
    TooManySegments,
    SegmentOverflow,
    InvalidLayout,
};

/// Description of a single `PT_LOAD` segment the writer will emit.
///
/// `bytes` is the in-memory image that will be copied verbatim into the
/// file at `file_off`. `mem_size` may exceed `bytes.len` to allocate
/// `.bss`-style zero-initialised tail bytes (the extra bytes are not
/// written to the file; the kernel zeroes them on load).
pub const Segment = struct {
    /// Virtual address the segment is loaded at.
    vaddr: u64,
    /// Offset into the output file where `bytes` will be written.
    file_off: u64,
    /// Number of bytes actually present in the file (`p_filesz`).
    /// Equal to `bytes.len`; stored explicitly so `Layout` stays a
    /// pure value-type describing the emission plan.
    file_size: u64,
    /// Total in-memory size, including bss-style zero tail
    /// (`p_memsz`). Must be >= `file_size`.
    mem_size: u64,
    /// `PF_*` flag bitmask.
    flags: u32,
    /// Section bytes to copy into the file. Lifetime must outlast
    /// the `writeExecutable` call.
    bytes: []const u8,
};

/// Layout plan handed to `writeExecutable`. Owns no memory; the
/// `segments` slice is caller-owned and the `bytes` slices inside each
/// `Segment` alias caller-owned memory.
pub const Layout = struct {
    /// Entry-point virtual address. Typically the value of `_start`.
    entry: u64,
    /// Image base virtual address (usually `DEFAULT_BASE_VADDR`).
    base_vaddr: u64,
    /// Loadable segments in file-offset order.
    segments: []const Segment,

    /// Construct a `Layout` from its components. Kept explicit so tests
    /// can build one without relying on field-ordering changes.
    pub fn init(entry: u64, base_vaddr: u64, segments: []const Segment) Layout {
        return .{
            .entry = entry,
            .base_vaddr = base_vaddr,
            .segments = segments,
        };
    }
};

// -- Tests -----------------------------------------------------------------

test "PT_* constants match ELF spec" {
    const testing = std.testing;
    try testing.expectEqual(@as(u32, 0), PT_NULL);
    try testing.expectEqual(@as(u32, 1), PT_LOAD);
    try testing.expectEqual(@as(u32, 2), PT_DYNAMIC);
    try testing.expectEqual(@as(u32, 3), PT_INTERP);
    try testing.expectEqual(@as(u32, 4), PT_NOTE);
    try testing.expectEqual(@as(u32, 6), PT_PHDR);
}

test "PF_* flag bits" {
    const testing = std.testing;
    try testing.expectEqual(@as(u32, 0x1), PF_X);
    try testing.expectEqual(@as(u32, 0x2), PF_W);
    try testing.expectEqual(@as(u32, 0x4), PF_R);
    // Common combinations used by writeExecutable:
    try testing.expectEqual(@as(u32, 0x5), PF_R | PF_X);
    try testing.expectEqual(@as(u32, 0x6), PF_R | PF_W);
}

test "ET_EXEC/EM_X86_64 re-exports match reader" {
    const testing = std.testing;
    try testing.expectEqual(reader.ET_EXEC, ET_EXEC);
    try testing.expectEqual(reader.EM_X86_64, EM_X86_64);
    try testing.expectEqual(reader.EV_CURRENT, @as(u8, @intCast(EV_CURRENT)));
}

test "page size and default base vaddr" {
    const testing = std.testing;
    try testing.expectEqual(@as(u64, 0x1000), PAGE_SIZE);
    try testing.expectEqual(@as(u64, 0x400000), DEFAULT_BASE_VADDR);
}

test "Phdr size is 56 bytes" {
    try std.testing.expectEqual(@as(usize, 56), @sizeOf(Phdr));
}

test "Layout.init wires fields" {
    const testing = std.testing;
    const text: [3]u8 = .{ 0xC3, 0x00, 0x00 };
    const seg = Segment{
        .vaddr = 0x400000,
        .file_off = 0,
        .file_size = text.len,
        .mem_size = text.len,
        .flags = PF_R | PF_X,
        .bytes = &text,
    };
    const segs = [_]Segment{seg};
    const layout = Layout.init(0x401000, 0x400000, &segs);

    try testing.expectEqual(@as(u64, 0x401000), layout.entry);
    try testing.expectEqual(@as(u64, 0x400000), layout.base_vaddr);
    try testing.expectEqual(@as(usize, 1), layout.segments.len);
    try testing.expectEqual(@as(u64, 0x400000), layout.segments[0].vaddr);
    try testing.expectEqual(PF_R | PF_X, layout.segments[0].flags);
    try testing.expectEqualSlices(u8, &text, layout.segments[0].bytes);
}
