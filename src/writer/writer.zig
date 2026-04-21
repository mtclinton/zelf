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
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const reader = @import("../reader/reader.zig");

/// See cli.defaultIo — same rationale applies here.
fn defaultIo() std.Io {
    return if (builtin.is_test)
        std.testing.io
    else
        std.Io.Threaded.global_single_threaded.io();
}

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
///
/// `bytes` is mutable so a driver can patch relocations in place before
/// calling `writeExecutable`. When a `Layout` is produced by
/// `computeLayout` the buffer is freshly allocated and owned by the
/// Layout; `SectionPlacement` entries point into subranges of this
/// buffer.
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
    /// Section bytes to copy into the file. Mutable so callers can
    /// apply relocations in place; lifetime must outlast the
    /// `writeExecutable` call.
    bytes: []u8,
};

/// Where an input section ended up in the output layout.
///
/// One entry per section passed to `computeLayout`, in the same order,
/// so the caller can index by the section's index in its input slice.
/// Non-allocatable sections (e.g. `.symtab`, `.strtab`) get a placement
/// with `present = false` so the caller can still index by section
/// number without special-casing.
///
/// For allocatable sections:
///   - `vaddr` is the runtime virtual address the section's first byte
///     maps to; symbol values within the section should be added to
///     this to obtain resolved vaddrs.
///   - `segment_index` selects a `Segment` in `Layout.segments`.
///   - `segment_offset` is the byte offset within that segment's
///     `bytes` buffer where the section's bytes live. For NOBITS
///     sections `segment_offset` is still defined (it locates the
///     zero-filled region in memory), but the segment's `bytes`
///     slice may not reach that offset when the NOBITS region is
///     past `file_size`.
///   - `is_nobits` marks `SHT_NOBITS` sections whose contents are
///     not file-backed (no writable buffer to patch — typically a
///     relocation target bug if a driver tries to).
pub const SectionPlacement = struct {
    present: bool = false,
    is_nobits: bool = false,
    segment_index: u32 = 0,
    segment_offset: u64 = 0,
    vaddr: u64 = 0,
    size: u64 = 0,
};

/// Layout plan handed to `writeExecutable`.
///
/// When produced by `computeLayout` the Layout owns the `segments`
/// slice, each segment's `bytes` buffer, and the `placements` slice.
/// Release everything together with `freeLayout`.
///
/// Hand-built `Layout` values (e.g. tests that construct a single
/// segment from static bytes) may leave `placements` empty; only
/// `writeExecutable` is required to accept them.
pub const Layout = struct {
    /// Entry-point virtual address. Typically the value of `_start`.
    entry: u64,
    /// Image base virtual address (usually `DEFAULT_BASE_VADDR`).
    base_vaddr: u64,
    /// Loadable segments in file-offset order.
    segments: []Segment,
    /// One entry per input section, in input order. Empty when the
    /// Layout was built by hand rather than by `computeLayout`.
    placements: []SectionPlacement = &.{},

    /// Construct a `Layout` from its components. Kept explicit so tests
    /// can build one without relying on field-ordering changes.
    pub fn init(entry: u64, base_vaddr: u64, segments: []Segment) Layout {
        return .{
            .entry = entry,
            .base_vaddr = base_vaddr,
            .segments = segments,
            .placements = &.{},
        };
    }

    /// Return a mutable slice over the section's bytes inside its
    /// segment, suitable for passing as `relocations.SectionTarget.bytes`.
    /// Returns `null` for non-present (non-allocatable) sections and
    /// for NOBITS sections (no file-backed bytes to patch).
    pub fn sectionBytes(self: Layout, section_index: usize) ?[]u8 {
        if (section_index >= self.placements.len) return null;
        const p = self.placements[section_index];
        if (!p.present) return null;
        if (p.is_nobits) return null;
        const seg = self.segments[p.segment_index];
        const start: usize = @intCast(p.segment_offset);
        const end: usize = @intCast(p.segment_offset + p.size);
        if (end > seg.bytes.len) return null;
        return seg.bytes[start..end];
    }

    /// Return the runtime virtual address of the section's first byte,
    /// or `null` if the section was not placed in the output.
    pub fn sectionVaddr(self: Layout, section_index: usize) ?u64 {
        if (section_index >= self.placements.len) return null;
        const p = self.placements[section_index];
        if (!p.present) return null;
        return p.vaddr;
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

// -- Layout computation ----------------------------------------------------

/// Group the input `sections` into at most two `PT_LOAD` segments and
/// return the resulting `Layout` with freshly-allocated segment buffers
/// and a per-input-section `placements` side-table.
///
/// Grouping rules:
///   * `SHF_ALLOC`-less sections are ignored (their placement is
///     `present = false`).
///   * `SHF_ALLOC | SHF_WRITE` sections go into the R+W segment
///     (`.data`, `.bss`, ...).
///   * Every other allocatable section (`.text`, `.rodata`, ...) goes into
///     the R+X segment.
///   * Within a segment, sections are laid out in the order given. Each
///     section is placed at the next offset that satisfies its
///     `sh_addralign`. `SHT_NOBITS` sections extend the segment's
///     `mem_size` only; `file_size` is the end of the last non-NOBITS
///     byte.
///
/// Segments are emitted on page-aligned file offsets (`PAGE_SIZE`
/// bytes) so the kernel's `p_offset % p_align == p_vaddr % p_align`
/// congruence holds trivially. The first segment starts at file offset
/// `PAGE_SIZE`; ELF header + program headers live in the unmapped file
/// prefix.
///
/// The returned `Layout` owns the `segments` slice, every segment's
/// `bytes` buffer, and the `placements` slice. Release all of that
/// together with `freeLayout`.
///
/// `entry` is left as zero on the returned Layout; the driver is
/// expected to resolve it from its symbol table and patch the field
/// before calling `writeExecutable`.
pub fn computeLayout(
    allocator: Allocator,
    sections: []const reader.Section,
    base_vaddr: u64,
) (WriterError || Allocator.Error)!Layout {
    // Pre-allocate one placement slot per input section; non-allocatable
    // sections stay at their default `present = false`.
    const placements = try allocator.alloc(SectionPlacement, sections.len);
    errdefer allocator.free(placements);
    for (placements) |*p| p.* = .{};

    // Partition allocatable sections into R+X and R+W buckets while
    // preserving input order.
    var rx_indices: std.ArrayList(usize) = .empty;
    defer rx_indices.deinit(allocator);
    var rw_indices: std.ArrayList(usize) = .empty;
    defer rw_indices.deinit(allocator);

    for (sections, 0..) |s, i| {
        if ((s.sh_flags & reader.SHF_ALLOC) == 0) continue;
        if ((s.sh_flags & reader.SHF_WRITE) != 0) {
            try rw_indices.append(allocator, i);
        } else {
            try rx_indices.append(allocator, i);
        }
    }

    var built: std.ArrayList(Segment) = .empty;
    // If any later allocation fails we must free the already-built
    // segment byte buffers.
    errdefer {
        for (built.items) |seg| allocator.free(seg.bytes);
        built.deinit(allocator);
    }

    var next_file_off: u64 = PAGE_SIZE;
    var next_vaddr: u64 = base_vaddr + PAGE_SIZE;

    if (rx_indices.items.len > 0) {
        const seg_index: u32 = @intCast(built.items.len);
        const seg = try buildSegment(
            allocator,
            sections,
            rx_indices.items,
            next_file_off,
            next_vaddr,
            PF_R | PF_X,
            seg_index,
            placements,
        );
        try built.append(allocator, seg);
        next_file_off = std.mem.alignForward(u64, seg.file_off + seg.file_size, PAGE_SIZE);
        next_vaddr = std.mem.alignForward(u64, seg.vaddr + seg.mem_size, PAGE_SIZE);
    }

    if (rw_indices.items.len > 0) {
        const seg_index: u32 = @intCast(built.items.len);
        const seg = try buildSegment(
            allocator,
            sections,
            rw_indices.items,
            next_file_off,
            next_vaddr,
            PF_R | PF_W,
            seg_index,
            placements,
        );
        try built.append(allocator, seg);
    }

    const segments = try built.toOwnedSlice(allocator);
    return .{
        .entry = 0,
        .base_vaddr = base_vaddr,
        .segments = segments,
        .placements = placements,
    };
}

/// Free the heap buffers owned by a `Layout` produced by
/// `computeLayout`. Safe to call on a `Layout` with an empty
/// `segments` slice. Also frees the `placements` slice.
pub fn freeLayout(allocator: Allocator, layout: Layout) void {
    for (layout.segments) |s| allocator.free(s.bytes);
    allocator.free(layout.segments);
    if (layout.placements.len != 0) allocator.free(layout.placements);
}

fn buildSegment(
    allocator: Allocator,
    sections: []const reader.Section,
    indices: []const usize,
    file_off: u64,
    vaddr: u64,
    flags: u32,
    seg_index: u32,
    placements: []SectionPlacement,
) (WriterError || Allocator.Error)!Segment {
    // First pass: compute offsets inside the segment for every
    // contributing section, honouring sh_addralign.
    var cursor: u64 = 0;
    var last_file_end: u64 = 0;
    var mem_end: u64 = 0;

    // Remember the in-segment offset for each picked section so we can
    // blit bytes in the second pass without recomputing.
    const in_off = try allocator.alloc(u64, indices.len);
    defer allocator.free(in_off);

    for (indices, 0..) |idx, k| {
        const sec = sections[idx];
        const align_val: u64 = if (sec.sh_addralign == 0) 1 else sec.sh_addralign;
        cursor = std.mem.alignForward(u64, cursor, align_val);
        in_off[k] = cursor;
        cursor += sec.sh_size;
        mem_end = cursor;
        if (sec.sh_type != reader.SHT_NOBITS) {
            last_file_end = cursor;
        }
    }

    const file_size = last_file_end;
    const mem_size = mem_end;

    // Allocate and zero the segment buffer, then blit non-NOBITS bytes.
    const buf = try allocator.alloc(u8, @intCast(file_size));
    @memset(buf, 0);
    for (indices, 0..) |idx, k| {
        const sec = sections[idx];
        // Record this section's placement now that the segment's file
        // offset and vaddr are known. NOBITS gets its segment_offset
        // recorded too (so callers can locate its memory region), but
        // `is_nobits = true` signals there's no file-backed buffer.
        placements[idx] = .{
            .present = true,
            .is_nobits = sec.sh_type == reader.SHT_NOBITS,
            .segment_index = seg_index,
            .segment_offset = in_off[k],
            .vaddr = vaddr + in_off[k],
            .size = sec.sh_size,
        };
        if (sec.sh_type == reader.SHT_NOBITS) continue;
        if (sec.sh_size == 0) continue;
        const off: usize = @intCast(in_off[k]);
        const n: usize = @intCast(sec.sh_size);
        // sec.bytes is permitted to be shorter (defensive) — clamp.
        const src_n = @min(n, sec.bytes.len);
        @memcpy(buf[off .. off + src_n], sec.bytes[0..src_n]);
    }

    return .{
        .vaddr = vaddr,
        .file_off = file_off,
        .file_size = file_size,
        .mem_size = mem_size,
        .flags = flags,
        .bytes = buf,
    };
}

// -- Executable emission ---------------------------------------------------

/// Write a static ELF64 executable for x86-64 to `out_path`, opened
/// with mode 0o755. File contents:
///
///     [0 .. @sizeOf(reader.Ehdr))                 ELF64 header
///     [@sizeOf(reader.Ehdr) .. phdrs_end)         program headers
///     [phdrs_end .. seg0.file_off)                zero padding
///     [seg0.file_off .. seg0.file_off + filesz0)  segment 0 bytes
///     [seg0 end .. seg1.file_off)                 zero padding
///     ...
///
/// The layout's `entry` field is written into `e_entry`. All segments
/// in `layout.segments` are emitted as `PT_LOAD` program headers in
/// order.
///
/// Returns after the file is fully written and synced to disk.
pub fn writeExecutable(
    allocator: Allocator,
    out_path: []const u8,
    layout: Layout,
) !void {
    _ = allocator; // reserved for future use (dynamic buffering, etc.)

    if (layout.segments.len > std.math.maxInt(u16)) {
        return WriterError.TooManySegments;
    }
    const phnum: u16 = @intCast(layout.segments.len);

    const ehdr_size: u64 = @sizeOf(reader.Ehdr);
    const phdrs_size: u64 = @as(u64, phnum) * @as(u64, @sizeOf(Phdr));
    const headers_end: u64 = ehdr_size + phdrs_size;

    // Sanity: every segment's file_off must sit at or after the
    // program-header block so we never overwrite it with padding.
    for (layout.segments) |s| {
        if (s.file_off < headers_end) return WriterError.InvalidLayout;
        if (s.mem_size < s.file_size) return WriterError.InvalidLayout;
    }

    const io = defaultIo();
    const dir = std.Io.Dir.cwd();
    // 0o755: rwxr-xr-x, the conventional mode for an executable.
    var file = try dir.createFile(io, out_path, .{
        .truncate = true,
        .permissions = .fromMode(0o755),
    });
    defer file.close(io);

    var write_buf: [4096]u8 = undefined;
    var fw = file.writer(io, &write_buf);
    const w = &fw.interface;

    try writeEhdr(w, layout.entry, ehdr_size, phnum);
    try writePhdrs(w, layout.segments);

    // Walk segments in order, padding with zeros between them.
    var cursor: u64 = headers_end;
    for (layout.segments) |s| {
        if (s.file_off < cursor) return WriterError.InvalidLayout;
        if (s.file_off > cursor) {
            try writeZeros(w, s.file_off - cursor);
        }
        try w.writeAll(s.bytes[0..@intCast(s.file_size)]);
        cursor = s.file_off + s.file_size;
    }

    try w.flush();
    try file.sync(io);
}

fn writeZeros(w: anytype, count: u64) !void {
    var zeros = [_]u8{0} ** 256;
    var remaining = count;
    while (remaining > 0) {
        const n: usize = @intCast(@min(remaining, zeros.len));
        try w.writeAll(zeros[0..n]);
        remaining -= n;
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
    var fbs = std.Io.Writer.fixed(&buf);
    try writeEhdr(&fbs, 0x401000, 64, 2);
    try testing.expectEqual(@as(usize, @sizeOf(reader.Ehdr)), fbs.end);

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
    var fbs = std.Io.Writer.fixed(&buf);
    try writeEhdr(&fbs, 0, 0, 0);
    try testing.expectError(reader.ParseError.UnsupportedType, reader.parseHeader(&buf));
}

test "writePhdrs emits two PT_LOAD entries with expected byte pattern" {
    const testing = std.testing;

    var rx_bytes = [_]u8{ 0xC3, 0x00, 0x00, 0x00 };
    var rw_bytes = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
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
    var fbs = std.Io.Writer.fixed(&buf);
    try writePhdrs(&fbs, &segs);
    try testing.expectEqual(@as(usize, 2 * @sizeOf(Phdr)), fbs.end);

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
    var fbs = std.Io.Writer.fixed(&buf);
    try writePhdrs(&fbs, &.{});
    try testing.expectEqual(@as(usize, 0), fbs.end);
}

test "computeLayout groups four sections and honors alignment" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const text_bytes = [_]u8{ 0xC3, 0x90, 0x90, 0x90 };
    const rodata_bytes = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const data_bytes = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };

    const sections = [_]reader.Section{
        // .text  SHF_ALLOC|SHF_EXECINSTR, 4 bytes, align 1
        .{
            .name = ".text",
            .sh_type = reader.SHT_PROGBITS,
            .sh_flags = reader.SHF_ALLOC | reader.SHF_EXECINSTR,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = text_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .bytes = &text_bytes,
        },
        // .rodata  SHF_ALLOC, 8 bytes, align 8
        .{
            .name = ".rodata",
            .sh_type = reader.SHT_PROGBITS,
            .sh_flags = reader.SHF_ALLOC,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = rodata_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 8,
            .sh_entsize = 0,
            .bytes = &rodata_bytes,
        },
        // .data  SHF_ALLOC|SHF_WRITE, 4 bytes, align 4
        .{
            .name = ".data",
            .sh_type = reader.SHT_PROGBITS,
            .sh_flags = reader.SHF_ALLOC | reader.SHF_WRITE,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = data_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 4,
            .sh_entsize = 0,
            .bytes = &data_bytes,
        },
        // .bss  SHF_ALLOC|SHF_WRITE, NOBITS, size 16, align 8
        .{
            .name = ".bss",
            .sh_type = reader.SHT_NOBITS,
            .sh_flags = reader.SHF_ALLOC | reader.SHF_WRITE,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = 16,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 8,
            .sh_entsize = 0,
            .bytes = &.{},
        },
    };

    const layout = try computeLayout(allocator, &sections, DEFAULT_BASE_VADDR);
    defer freeLayout(allocator, layout);

    try testing.expectEqual(@as(usize, 2), layout.segments.len);
    try testing.expectEqual(@as(u64, DEFAULT_BASE_VADDR), layout.base_vaddr);
    try testing.expectEqual(@as(u64, 0), layout.entry);

    // Segment 0: R+X (.text at off 0, pad to 8, .rodata at off 8).
    const rx = layout.segments[0];
    try testing.expectEqual(PF_R | PF_X, rx.flags);
    try testing.expectEqual(@as(u64, PAGE_SIZE), rx.file_off);
    try testing.expectEqual(@as(u64, DEFAULT_BASE_VADDR + PAGE_SIZE), rx.vaddr);
    try testing.expectEqual(@as(u64, 16), rx.file_size);
    try testing.expectEqual(@as(u64, 16), rx.mem_size);
    try testing.expectEqualSlices(u8, &text_bytes, rx.bytes[0..4]);
    // Padding bytes [4..8) are zero.
    try testing.expect(std.mem.allEqual(u8, rx.bytes[4..8], 0));
    try testing.expectEqualSlices(u8, &rodata_bytes, rx.bytes[8..16]);

    // Segment 1: R+W (.data at off 0, pad to 8, .bss extends mem_size
    // by 16 -> mem_size 24, file_size 4).
    const rw = layout.segments[1];
    try testing.expectEqual(PF_R | PF_W, rw.flags);
    try testing.expectEqual(@as(u64, 2 * PAGE_SIZE), rw.file_off);
    try testing.expectEqual(@as(u64, DEFAULT_BASE_VADDR + 2 * PAGE_SIZE), rw.vaddr);
    try testing.expectEqual(@as(u64, 4), rw.file_size);
    try testing.expectEqual(@as(u64, 24), rw.mem_size);
    try testing.expectEqualSlices(u8, &data_bytes, rw.bytes[0..4]);

    // Kernel congruence: p_offset % p_align == p_vaddr % p_align.
    try testing.expectEqual(rx.file_off % PAGE_SIZE, rx.vaddr % PAGE_SIZE);
    try testing.expectEqual(rw.file_off % PAGE_SIZE, rw.vaddr % PAGE_SIZE);
}

test "computeLayout: only RX when no SHF_WRITE sections" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const text_bytes = [_]u8{0xC3};
    const sections = [_]reader.Section{
        .{
            .name = ".text",
            .sh_type = reader.SHT_PROGBITS,
            .sh_flags = reader.SHF_ALLOC | reader.SHF_EXECINSTR,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = text_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .bytes = &text_bytes,
        },
    };

    const layout = try computeLayout(allocator, &sections, DEFAULT_BASE_VADDR);
    defer freeLayout(allocator, layout);

    try testing.expectEqual(@as(usize, 1), layout.segments.len);
    try testing.expectEqual(PF_R | PF_X, layout.segments[0].flags);
}

test "computeLayout skips non-SHF_ALLOC sections" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const strtab_bytes = [_]u8{ 0, 'x', 0 };
    const text_bytes = [_]u8{0xC3};
    const sections = [_]reader.Section{
        // .symtab-ish: no ALLOC, must be ignored.
        .{
            .name = ".symtab",
            .sh_type = reader.SHT_SYMTAB,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = strtab_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .bytes = &strtab_bytes,
        },
        .{
            .name = ".text",
            .sh_type = reader.SHT_PROGBITS,
            .sh_flags = reader.SHF_ALLOC | reader.SHF_EXECINSTR,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = text_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
            .bytes = &text_bytes,
        },
    };

    const layout = try computeLayout(allocator, &sections, DEFAULT_BASE_VADDR);
    defer freeLayout(allocator, layout);

    try testing.expectEqual(@as(usize, 1), layout.segments.len);
    try testing.expectEqual(@as(u64, 1), layout.segments[0].file_size);
}

test "writeExecutable: round-trip file has ELF magic and a PT_LOAD" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var text = [_]u8{ 0xC3, 0x90, 0x90, 0x90 };
    var segs = [_]Segment{
        .{
            .vaddr = DEFAULT_BASE_VADDR + PAGE_SIZE,
            .file_off = PAGE_SIZE,
            .file_size = text.len,
            .mem_size = text.len,
            .flags = PF_R | PF_X,
            .bytes = &text,
        },
    };
    const layout = Layout{
        .entry = DEFAULT_BASE_VADDR + PAGE_SIZE,
        .base_vaddr = DEFAULT_BASE_VADDR,
        .segments = &segs,
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(path);
    const out_path = try std.fs.path.join(allocator, &.{ path, "test.elf" });
    defer allocator.free(out_path);

    try writeExecutable(allocator, out_path, layout);

    // Read the whole file back.
    const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, out_path, allocator, .limited(1 << 20));
    defer allocator.free(bytes);

    // ELF magic on disk.
    try testing.expect(bytes.len >= PAGE_SIZE + text.len);
    try testing.expectEqual(@as(u8, 0x7f), bytes[0]);
    try testing.expectEqual(@as(u8, 'E'), bytes[1]);
    try testing.expectEqual(@as(u8, 'L'), bytes[2]);
    try testing.expectEqual(@as(u8, 'F'), bytes[3]);

    // Parse ehdr manually.
    var ehdr: reader.Ehdr = undefined;
    @memcpy(std.mem.asBytes(&ehdr), bytes[0..@sizeOf(reader.Ehdr)]);
    try testing.expectEqual(ET_EXEC, ehdr.e_type);
    try testing.expectEqual(EM_X86_64, ehdr.e_machine);
    try testing.expectEqual(@as(u16, 1), ehdr.e_phnum);
    try testing.expectEqual(@as(u64, @sizeOf(reader.Ehdr)), ehdr.e_phoff);
    try testing.expectEqual(layout.entry, ehdr.e_entry);

    // Parse first phdr.
    var ph: Phdr = undefined;
    const ph_off: usize = @intCast(ehdr.e_phoff);
    @memcpy(std.mem.asBytes(&ph), bytes[ph_off..][0..@sizeOf(Phdr)]);
    try testing.expectEqual(PT_LOAD, ph.p_type);
    try testing.expectEqual(PF_R | PF_X, ph.p_flags);
    try testing.expectEqual(@as(u64, PAGE_SIZE), ph.p_offset);
    try testing.expectEqual(layout.segments[0].vaddr, ph.p_vaddr);
    try testing.expectEqual(@as(u64, text.len), ph.p_filesz);

    // Segment payload at file_off.
    try testing.expectEqualSlices(u8, &text, bytes[PAGE_SIZE .. PAGE_SIZE + text.len]);
}

test "writeExecutable: InvalidLayout when segment overlaps headers" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var text = [_]u8{0xC3};
    var segs = [_]Segment{
        .{
            // file_off < ehdr+phdrs should be rejected.
            .vaddr = DEFAULT_BASE_VADDR + 0x40,
            .file_off = 0x40,
            .file_size = text.len,
            .mem_size = text.len,
            .flags = PF_R | PF_X,
            .bytes = &text,
        },
    };
    const layout = Layout{
        .entry = DEFAULT_BASE_VADDR,
        .base_vaddr = DEFAULT_BASE_VADDR,
        .segments = &segs,
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(path);
    const out_path = try std.fs.path.join(allocator, &.{ path, "bad.elf" });
    defer allocator.free(out_path);

    try testing.expectError(WriterError.InvalidLayout, writeExecutable(allocator, out_path, layout));
}

// Minimal x86-64 Linux `_start` that exits cleanly with status 0:
//
//     48 31 ff          xor rdi, rdi          ; exit code 0
//     48 c7 c0 3c 00 00 00  mov rax, 60       ; __NR_exit
//     0f 05             syscall
//     c3                ret                   ; unreachable
//
// The trailing 0xC3 is the "ret" the task description asked for; the
// preamble is needed because Linux hands `_start` the raw kernel stack
// (argc on top), so `ret` alone would jump to argc and segfault.
var smoke_text = [_]u8{
    0x48, 0x31, 0xff, // xor rdi, rdi
    0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, // mov rax, 60
    0x0f, 0x05, // syscall
    0xc3, // ret (unreachable)
};

test "writeExecutable smoke: linkable layout with ret byte round-trips" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var segs = [_]Segment{
        .{
            .vaddr = DEFAULT_BASE_VADDR + PAGE_SIZE,
            .file_off = PAGE_SIZE,
            .file_size = smoke_text.len,
            .mem_size = smoke_text.len,
            .flags = PF_R | PF_X,
            .bytes = &smoke_text,
        },
    };
    const layout = Layout{
        .entry = DEFAULT_BASE_VADDR + PAGE_SIZE,
        .base_vaddr = DEFAULT_BASE_VADDR,
        .segments = &segs,
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "smoke.elf" });
    defer allocator.free(out_path);

    try writeExecutable(allocator, out_path, layout);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, out_path, allocator, .limited(1 << 20));
    defer allocator.free(bytes);

    // The last byte of the written text must be our `ret` (0xC3).
    try testing.expectEqual(@as(u8, 0xC3), bytes[PAGE_SIZE + smoke_text.len - 1]);
    // And the entry byte is our `xor rdi, rdi` REX prefix.
    try testing.expectEqual(@as(u8, 0x48), bytes[PAGE_SIZE]);
}

test "writeExecutable smoke: spawned static ELF exits 0 (linux x86-64 only)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (builtin.cpu.arch != .x86_64) return error.SkipZigTest;

    const testing = std.testing;
    const allocator = testing.allocator;

    var segs = [_]Segment{
        .{
            .vaddr = DEFAULT_BASE_VADDR + PAGE_SIZE,
            .file_off = PAGE_SIZE,
            .file_size = smoke_text.len,
            .mem_size = smoke_text.len,
            .flags = PF_R | PF_X,
            .bytes = &smoke_text,
        },
    };
    const layout = Layout{
        .entry = DEFAULT_BASE_VADDR + PAGE_SIZE,
        .base_vaddr = DEFAULT_BASE_VADDR,
        .segments = &segs,
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(dir_path);
    const out_path = try std.fs.path.join(allocator, &.{ dir_path, "smoke_exe" });
    defer allocator.free(out_path);

    try writeExecutable(allocator, out_path, layout);

    var child = std.process.Child.init(&.{out_path}, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;

    const term = try child.spawnAndWait();
    switch (term) {
        .Exited => |code| try testing.expectEqual(@as(u8, 0), code),
        else => return error.TestUnexpectedTermination,
    }
}

test "Layout.init wires fields" {
    const testing = std.testing;
    var text: [3]u8 = .{ 0xC3, 0x00, 0x00 };
    const seg = Segment{
        .vaddr = 0x400000,
        .file_off = 0,
        .file_size = text.len,
        .mem_size = text.len,
        .flags = PF_R | PF_X,
        .bytes = &text,
    };
    var segs = [_]Segment{seg};
    const layout = Layout.init(0x401000, 0x400000, &segs);

    try testing.expectEqual(@as(u64, 0x401000), layout.entry);
    try testing.expectEqual(@as(u64, 0x400000), layout.base_vaddr);
    try testing.expectEqual(@as(usize, 1), layout.segments.len);
    try testing.expectEqual(@as(u64, 0x400000), layout.segments[0].vaddr);
    try testing.expectEqual(PF_R | PF_X, layout.segments[0].flags);
    try testing.expectEqualSlices(u8, &text, layout.segments[0].bytes);
    try testing.expectEqual(@as(usize, 0), layout.placements.len);
}
