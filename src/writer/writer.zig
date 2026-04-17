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

// -- Header emission -------------------------------------------------------

/// Emit a 64-byte ELF64 executable header for x86-64 to `out`.
///
/// The produced header always has:
///   * `e_ident`   = ELF magic, 64-bit LE, version 1, SysV OSABI
///   * `e_type`    = `ET_EXEC`
///   * `e_machine` = `EM_X86_64`
///   * `e_version` = `EV_CURRENT`
///   * `e_ehsize`  = 64
///   * `e_phentsize` = `@sizeOf(Phdr)` (56)
///   * `e_phnum`   = `phnum`
///   * `e_phoff`   = `phoff`
///   * `e_entry`   = `entry`
///   * `e_shoff`/`e_shnum`/`e_shstrndx` = 0 (we emit no section header
///     table in the output).
///
/// `out` is any writer that accepts `writeAll([]const u8)`.
pub fn writeEhdr(
    out: anytype,
    entry: u64,
    phoff: u64,
    phnum: u16,
) !void {
    var ehdr = std.mem.zeroes(reader.Ehdr);
    ehdr.e_ident[reader.EI_MAG0] = reader.ELFMAG0;
    ehdr.e_ident[reader.EI_MAG1] = reader.ELFMAG1;
    ehdr.e_ident[reader.EI_MAG2] = reader.ELFMAG2;
    ehdr.e_ident[reader.EI_MAG3] = reader.ELFMAG3;
    ehdr.e_ident[reader.EI_CLASS] = reader.ELFCLASS64;
    ehdr.e_ident[reader.EI_DATA] = reader.ELFDATA2LSB;
    ehdr.e_ident[reader.EI_VERSION] = reader.EV_CURRENT;
    // e_ident[7..16] left zero: OSABI=SysV, ABIVERSION=0, pad=0.

    ehdr.e_type = ET_EXEC;
    ehdr.e_machine = EM_X86_64;
    ehdr.e_version = EV_CURRENT;
    ehdr.e_entry = entry;
    ehdr.e_phoff = phoff;
    ehdr.e_shoff = 0;
    ehdr.e_flags = 0;
    ehdr.e_ehsize = @sizeOf(reader.Ehdr);
    ehdr.e_phentsize = @sizeOf(Phdr);
    ehdr.e_phnum = phnum;
    ehdr.e_shentsize = 0;
    ehdr.e_shnum = 0;
    ehdr.e_shstrndx = 0;

    // ELF is little-endian on x86-64 and so is the host; the extern
    // struct layout matches the on-disk format byte-for-byte.
    try out.writeAll(std.mem.asBytes(&ehdr));
}

/// Emit one `PT_LOAD` program header per `Segment` in `segments` to
/// `out`. Each header carries the segment's `p_offset` (file_off),
/// `p_vaddr` / `p_paddr` (both set to `vaddr`; static exec has no
/// distinct physical-address concept), `p_filesz` (file_size),
/// `p_memsz` (mem_size), `p_flags`, and `p_align = PAGE_SIZE`.
///
/// The caller is responsible for providing segments whose `file_off`
/// and `vaddr` satisfy the kernel's `p_offset % p_align == p_vaddr %
/// p_align` congruence.
pub fn writePhdrs(out: anytype, segments: []const Segment) !void {
    for (segments) |s| {
        const ph = Phdr{
            .p_type = PT_LOAD,
            .p_flags = s.flags,
            .p_offset = s.file_off,
            .p_vaddr = s.vaddr,
            .p_paddr = s.vaddr,
            .p_filesz = s.file_size,
            .p_memsz = s.mem_size,
            .p_align = PAGE_SIZE,
        };
        try out.writeAll(std.mem.asBytes(&ph));
    }
}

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

test "writeEhdr emits a valid 64-byte ELF64 executable header" {
    const testing = std.testing;
    var buf: [@sizeOf(reader.Ehdr)]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeEhdr(fbs.writer(), 0x401000, 64, 2);
    try testing.expectEqual(@as(usize, @sizeOf(reader.Ehdr)), fbs.pos);

    // e_ident magic and class/data/version.
    try testing.expectEqual(@as(u8, 0x7f), buf[reader.EI_MAG0]);
    try testing.expectEqual(@as(u8, 'E'), buf[reader.EI_MAG1]);
    try testing.expectEqual(@as(u8, 'L'), buf[reader.EI_MAG2]);
    try testing.expectEqual(@as(u8, 'F'), buf[reader.EI_MAG3]);
    try testing.expectEqual(reader.ELFCLASS64, buf[reader.EI_CLASS]);
    try testing.expectEqual(reader.ELFDATA2LSB, buf[reader.EI_DATA]);
    try testing.expectEqual(reader.EV_CURRENT, buf[reader.EI_VERSION]);

    // Parse the struct back byte-for-byte and check every numeric field.
    var parsed: reader.Ehdr = undefined;
    @memcpy(std.mem.asBytes(&parsed), &buf);

    try testing.expectEqual(ET_EXEC, parsed.e_type);
    try testing.expectEqual(EM_X86_64, parsed.e_machine);
    try testing.expectEqual(@as(u32, 1), parsed.e_version);
    try testing.expectEqual(@as(u64, 0x401000), parsed.e_entry);
    try testing.expectEqual(@as(u64, 64), parsed.e_phoff);
    try testing.expectEqual(@as(u64, 0), parsed.e_shoff);
    try testing.expectEqual(@as(u32, 0), parsed.e_flags);
    try testing.expectEqual(@as(u16, 64), parsed.e_ehsize);
    try testing.expectEqual(@as(u16, 56), parsed.e_phentsize);
    try testing.expectEqual(@as(u16, 2), parsed.e_phnum);
    try testing.expectEqual(@as(u16, 0), parsed.e_shentsize);
    try testing.expectEqual(@as(u16, 0), parsed.e_shnum);
    try testing.expectEqual(@as(u16, 0), parsed.e_shstrndx);
}

test "writeEhdr output survives reader.parseHeader rejection for ET_EXEC" {
    // parseHeader is for ET_REL objects; sanity-check that the only
    // reason it rejects our output is the e_type, proving the rest of
    // the identification bytes are well-formed.
    const testing = std.testing;
    var buf: [@sizeOf(reader.Ehdr)]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeEhdr(fbs.writer(), 0, 0, 0);
    try testing.expectError(reader.ParseError.UnsupportedType, reader.parseHeader(&buf));
}

test "writePhdrs emits two PT_LOAD entries with expected byte pattern" {
    const testing = std.testing;

    const rx_bytes = [_]u8{ 0xC3, 0x00, 0x00, 0x00 };
    const rw_bytes = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    const segs = [_]Segment{
        .{
            .vaddr = 0x400000,
            .file_off = 0x1000,
            .file_size = rx_bytes.len,
            .mem_size = rx_bytes.len,
            .flags = PF_R | PF_X,
            .bytes = &rx_bytes,
        },
        .{
            .vaddr = 0x401000,
            .file_off = 0x2000,
            .file_size = rw_bytes.len,
            .mem_size = 0x100,
            .flags = PF_R | PF_W,
            .bytes = &rw_bytes,
        },
    };

    var buf: [2 * @sizeOf(Phdr)]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writePhdrs(fbs.writer(), &segs);
    try testing.expectEqual(@as(usize, 2 * @sizeOf(Phdr)), fbs.pos);

    // Hand-assemble the expected byte pattern field-by-field.
    var expected: [2 * @sizeOf(Phdr)]u8 = undefined;
    @memset(&expected, 0);
    const writeU32 = std.mem.writeInt;
    const writeU64 = std.mem.writeInt;

    // Segment 0: PT_LOAD, R+X, offset 0x1000, vaddr/paddr 0x400000,
    //            filesz/memsz = 4, align 0x1000.
    writeU32(u32, expected[0..4], PT_LOAD, .little);
    writeU32(u32, expected[4..8], PF_R | PF_X, .little);
    writeU64(u64, expected[8..16], 0x1000, .little);
    writeU64(u64, expected[16..24], 0x400000, .little);
    writeU64(u64, expected[24..32], 0x400000, .little);
    writeU64(u64, expected[32..40], rx_bytes.len, .little);
    writeU64(u64, expected[40..48], rx_bytes.len, .little);
    writeU64(u64, expected[48..56], PAGE_SIZE, .little);

    // Segment 1: PT_LOAD, R+W, offset 0x2000, vaddr/paddr 0x401000,
    //            filesz = 4, memsz = 0x100, align 0x1000.
    const base = @sizeOf(Phdr);
    writeU32(u32, expected[base + 0 .. base + 4], PT_LOAD, .little);
    writeU32(u32, expected[base + 4 .. base + 8], PF_R | PF_W, .little);
    writeU64(u64, expected[base + 8 .. base + 16], 0x2000, .little);
    writeU64(u64, expected[base + 16 .. base + 24], 0x401000, .little);
    writeU64(u64, expected[base + 24 .. base + 32], 0x401000, .little);
    writeU64(u64, expected[base + 32 .. base + 40], rw_bytes.len, .little);
    writeU64(u64, expected[base + 40 .. base + 48], 0x100, .little);
    writeU64(u64, expected[base + 48 .. base + 56], PAGE_SIZE, .little);

    try testing.expectEqualSlices(u8, &expected, &buf);
}

test "writePhdrs: zero segments writes no bytes" {
    const testing = std.testing;
    var buf: [1]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writePhdrs(fbs.writer(), &.{});
    try testing.expectEqual(@as(usize, 0), fbs.pos);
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
