//! ELF64 object-file reader for x86-64 relocatable objects.
//!
//! Exposes `parseObject` which turns raw bytes into an `ObjectFile`
//! containing sections, symbols, and relocations. Shared types here are
//! imported by the relocations, writer, and cli modules.

const std = @import("std");
const mem = std.mem;
const Allocator = std.mem.Allocator;

// -- ELF identification indices (e_ident) ------------------------------------

pub const EI_MAG0: usize = 0;
pub const EI_MAG1: usize = 1;
pub const EI_MAG2: usize = 2;
pub const EI_MAG3: usize = 3;
pub const EI_CLASS: usize = 4;
pub const EI_DATA: usize = 5;
pub const EI_VERSION: usize = 6;
pub const EI_OSABI: usize = 7;
pub const EI_ABIVERSION: usize = 8;
pub const EI_PAD: usize = 9;
pub const EI_NIDENT: usize = 16;

pub const ELFMAG0: u8 = 0x7f;
pub const ELFMAG1: u8 = 'E';
pub const ELFMAG2: u8 = 'L';
pub const ELFMAG3: u8 = 'F';

pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;

pub const ELFDATA2LSB: u8 = 1;
pub const ELFDATA2MSB: u8 = 2;

pub const EV_CURRENT: u8 = 1;

// -- ELF header `e_type` values ---------------------------------------------

pub const ET_NONE: u16 = 0;
pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const ET_CORE: u16 = 4;

// -- ELF header `e_machine` values ------------------------------------------

pub const EM_NONE: u16 = 0;
pub const EM_X86_64: u16 = 62;

// -- Section header types ---------------------------------------------------

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_HASH: u32 = 5;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;
pub const SHT_SHLIB: u32 = 10;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_GROUP: u32 = 17;

// -- Section header flags ---------------------------------------------------

pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHF_MERGE: u64 = 0x10;
pub const SHF_STRINGS: u64 = 0x20;
pub const SHF_INFO_LINK: u64 = 0x40;

// -- Special section indices ------------------------------------------------

pub const SHN_UNDEF: u16 = 0;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;

// -- Symbol bindings (st_info high nibble) ---------------------------------

pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

// -- Symbol types (st_info low nibble) -------------------------------------

pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;
pub const STT_COMMON: u8 = 5;
pub const STT_TLS: u8 = 6;

pub inline fn stBind(info: u8) u8 {
    return info >> 4;
}

pub inline fn stType(info: u8) u8 {
    return info & 0xf;
}

pub inline fn stInfo(bind: u8, typ: u8) u8 {
    return (bind << 4) | (typ & 0xf);
}

// -- x86-64 relocation types (needed by the relocations module) ------------

pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_PC32: u32 = 2;
pub const R_X86_64_GOT32: u32 = 3;
pub const R_X86_64_PLT32: u32 = 4;
pub const R_X86_64_GOTPCREL: u32 = 9;
pub const R_X86_64_32: u32 = 10;
pub const R_X86_64_32S: u32 = 11;

pub inline fn relaSym(info: u64) u32 {
    return @intCast(info >> 32);
}

pub inline fn relaType(info: u64) u32 {
    return @truncate(info & 0xffff_ffff);
}

pub inline fn relaInfo(sym: u32, typ: u32) u64 {
    return (@as(u64, sym) << 32) | @as(u64, typ);
}

// -- Structural types -------------------------------------------------------

/// ELF64 file header. Fields follow the psABI; all numeric fields are
/// stored little-endian on disk.
pub const Ehdr = extern struct {
    e_ident: [EI_NIDENT]u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
};

pub const Shdr = extern struct {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
};

pub const Sym = extern struct {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
};

pub const Rela = extern struct {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
};

comptime {
    std.debug.assert(@sizeOf(Ehdr) == 64);
    std.debug.assert(@sizeOf(Shdr) == 64);
    std.debug.assert(@sizeOf(Sym) == 24);
    std.debug.assert(@sizeOf(Rela) == 24);
}

// -- Errors ----------------------------------------------------------------

pub const ParseError = error{
    TruncatedInput,
    BadElfMagic,
    UnsupportedClass,
    UnsupportedEndian,
    UnsupportedElfVersion,
    UnsupportedType,
    UnsupportedMachine,
    InvalidSectionTable,
    InvalidStringTable,
    InvalidSymbolTable,
    InvalidRelocationTable,
    BadSectionIndex,
    BadStringOffset,
};

/// Parse and validate an ELF64 file header from the beginning of `bytes`.
/// Only accepts 64-bit little-endian ET_REL / EM_X86_64 objects.
pub fn parseHeader(bytes: []const u8) ParseError!Ehdr {
    if (bytes.len < @sizeOf(Ehdr)) return ParseError.TruncatedInput;

    // Validate e_ident before copying the struct out so we emit a precise
    // error on the first problem found.
    if (bytes[EI_MAG0] != ELFMAG0 or
        bytes[EI_MAG1] != ELFMAG1 or
        bytes[EI_MAG2] != ELFMAG2 or
        bytes[EI_MAG3] != ELFMAG3)
    {
        return ParseError.BadElfMagic;
    }
    if (bytes[EI_CLASS] != ELFCLASS64) return ParseError.UnsupportedClass;
    if (bytes[EI_DATA] != ELFDATA2LSB) return ParseError.UnsupportedEndian;
    if (bytes[EI_VERSION] != EV_CURRENT) return ParseError.UnsupportedElfVersion;

    // Safe: ELF is LE, host is LE on the supported targets, and the file
    // layout matches the extern struct. Copy via @memcpy rather than a
    // pointer cast to avoid alignment UB on unaligned input buffers.
    var ehdr: Ehdr = undefined;
    @memcpy(std.mem.asBytes(&ehdr), bytes[0..@sizeOf(Ehdr)]);

    if (ehdr.e_type != ET_REL) return ParseError.UnsupportedType;
    if (ehdr.e_machine != EM_X86_64) return ParseError.UnsupportedMachine;
    if (ehdr.e_version != EV_CURRENT) return ParseError.UnsupportedElfVersion;

    return ehdr;
}

// -- Section view ----------------------------------------------------------

/// A decoded section header paired with a byte-slice view into the file
/// buffer. `bytes` aliases the original input for SHT_PROGBITS / SHT_RELA /
/// SHT_SYMTAB / SHT_STRTAB sections and is an empty slice for SHT_NOBITS.
pub const Section = struct {
    /// Resolved section name from the section-header string table. Points
    /// into the input buffer; lifetime equals the input.
    name: []const u8,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
    /// Raw section contents. Empty for SHT_NOBITS.
    bytes: []const u8,
};

/// Look up a null-terminated string at `offset` inside a string-table
/// section. Returns an error if the offset is out of range or the string
/// is unterminated.
pub fn stringAt(strtab: []const u8, offset: u32) ParseError![]const u8 {
    if (offset >= strtab.len) return ParseError.BadStringOffset;
    const slice = strtab[offset..];
    const end = std.mem.indexOfScalar(u8, slice, 0) orelse
        return ParseError.BadStringOffset;
    return slice[0..end];
}

/// Parse the section header table into a freshly allocated slice of
/// `Section`. Section `bytes` fields alias the input buffer; do not free
/// them individually. The returned slice itself must be freed by the
/// caller (or via `ObjectFile.deinit`).
pub fn parseSections(
    allocator: Allocator,
    bytes: []const u8,
    ehdr: Ehdr,
) (ParseError || Allocator.Error)![]Section {
    if (ehdr.e_shnum == 0) return allocator.alloc(Section, 0);
    if (ehdr.e_shentsize != @sizeOf(Shdr)) return ParseError.InvalidSectionTable;

    const shoff = ehdr.e_shoff;
    const n: usize = ehdr.e_shnum;
    const table_end_u64 = shoff + @as(u64, n) * @as(u64, @sizeOf(Shdr));
    if (table_end_u64 > bytes.len) return ParseError.InvalidSectionTable;

    // Decode each Shdr via @memcpy to dodge alignment UB.
    const shdrs = try allocator.alloc(Shdr, n);
    defer allocator.free(shdrs);
    {
        var i: usize = 0;
        while (i < n) : (i += 1) {
            const off: usize = @intCast(shoff + @as(u64, i) * @as(u64, @sizeOf(Shdr)));
            @memcpy(std.mem.asBytes(&shdrs[i]), bytes[off..][0..@sizeOf(Shdr)]);
        }
    }

    // Resolve the section-header string table (shstrtab) first.
    if (ehdr.e_shstrndx >= n) return ParseError.InvalidSectionTable;
    const shstrtab_shdr = shdrs[ehdr.e_shstrndx];
    const shstrtab = try sectionViewFromShdr(bytes, shstrtab_shdr);

    // Populate the Section slice.
    const sections = try allocator.alloc(Section, n);
    errdefer allocator.free(sections);

    for (shdrs, 0..) |sh, i| {
        const view = try sectionViewFromShdr(bytes, sh);
        const name_res = stringAt(shstrtab, sh.sh_name);
        const name: []const u8 = if (name_res) |resolved|
            resolved
        else |err| blk: {
            // The SHN_UNDEF (index 0) entry may have sh_name == 0 pointing
            // to an empty string; tolerate that and otherwise bubble up.
            if (err == ParseError.BadStringOffset and i == 0 and sh.sh_name == 0) {
                break :blk @as([]const u8, "");
            }
            return err;
        };
        sections[i] = .{
            .name = name,
            .sh_type = sh.sh_type,
            .sh_flags = sh.sh_flags,
            .sh_addr = sh.sh_addr,
            .sh_offset = sh.sh_offset,
            .sh_size = sh.sh_size,
            .sh_link = sh.sh_link,
            .sh_info = sh.sh_info,
            .sh_addralign = sh.sh_addralign,
            .sh_entsize = sh.sh_entsize,
            .bytes = view,
        };
    }
    return sections;
}

// -- Symbol table ----------------------------------------------------------

/// Decoded symbol-table entry. `name` aliases the input buffer's `.strtab`
/// section and is the empty string when `st_name == 0`.
pub const Symbol = struct {
    name: []const u8,
    value: u64,
    size: u64,
    bind: u8,
    type: u8,
    shndx: u16,

    pub fn isDefined(self: Symbol) bool {
        return self.shndx != SHN_UNDEF;
    }
};

/// Parse the (single) SHT_SYMTAB section into a slice of `Symbol`.
/// If no SHT_SYMTAB is present, returns an empty slice. The `sections`
/// argument is the one produced by `parseSections`.
pub fn parseSymbols(
    allocator: Allocator,
    bytes: []const u8,
    sections: []const Section,
) (ParseError || Allocator.Error)![]Symbol {
    var symtab_idx: ?usize = null;
    for (sections, 0..) |s, i| {
        if (s.sh_type == SHT_SYMTAB) {
            if (symtab_idx != null) return ParseError.InvalidSymbolTable;
            symtab_idx = i;
        }
    }
    const idx = symtab_idx orelse return allocator.alloc(Symbol, 0);
    const symtab = sections[idx];

    if (symtab.sh_entsize != @sizeOf(Sym)) return ParseError.InvalidSymbolTable;
    if (symtab.bytes.len % @sizeOf(Sym) != 0) return ParseError.InvalidSymbolTable;

    // Resolve the linked .strtab.
    const link: usize = symtab.sh_link;
    if (link >= sections.len) return ParseError.InvalidSymbolTable;
    const strtab_sec = sections[link];
    if (strtab_sec.sh_type != SHT_STRTAB) return ParseError.InvalidSymbolTable;
    const strtab = strtab_sec.bytes;
    _ = bytes; // retained for parallelism with parseSections; strings live in strtab_sec.bytes

    const count = symtab.bytes.len / @sizeOf(Sym);
    const out = try allocator.alloc(Symbol, count);
    errdefer allocator.free(out);

    var i: usize = 0;
    while (i < count) : (i += 1) {
        var raw: Sym = undefined;
        const off = i * @sizeOf(Sym);
        @memcpy(std.mem.asBytes(&raw), symtab.bytes[off..][0..@sizeOf(Sym)]);

        const name: []const u8 = if (raw.st_name == 0)
            ""
        else blk: {
            const r = stringAt(strtab, raw.st_name);
            if (r) |s| break :blk s else |_| return ParseError.InvalidSymbolTable;
        };

        out[i] = .{
            .name = name,
            .value = raw.st_value,
            .size = raw.st_size,
            .bind = stBind(raw.st_info),
            .type = stType(raw.st_info),
            .shndx = raw.st_shndx,
        };
    }
    return out;
}

// -- Relocations -----------------------------------------------------------

/// Decoded RELA entry. x86-64 never uses REL (implicit-addend) relocations,
/// so we only surface the RELA form.
pub const Relocation = struct {
    /// Offset into the target section where the fixup is written.
    offset: u64,
    /// Index into the object's symbol table.
    symbol_index: u32,
    /// R_X86_64_* relocation type.
    type: u32,
    /// Explicit addend.
    addend: i64,
    /// Section index this relocation applies to (from the SHT_RELA
    /// section's `sh_info`).
    target_section: u32,
};

/// Parse every `SHT_RELA` section in the object into a single flat slice
/// of `Relocation`. Relocations from different SHT_RELA sections are
/// concatenated in section order; use `target_section` to identify
/// which input section a fixup belongs to.
pub fn parseRelocations(
    allocator: Allocator,
    bytes: []const u8,
    sections: []const Section,
) (ParseError || Allocator.Error)![]Relocation {
    _ = bytes;

    // First pass: count.
    var total: usize = 0;
    for (sections) |s| {
        if (s.sh_type != SHT_RELA) continue;
        if (s.sh_entsize != @sizeOf(Rela)) return ParseError.InvalidRelocationTable;
        if (s.bytes.len % @sizeOf(Rela) != 0) return ParseError.InvalidRelocationTable;
        total += s.bytes.len / @sizeOf(Rela);
    }

    const out = try allocator.alloc(Relocation, total);
    errdefer allocator.free(out);

    var cursor: usize = 0;
    for (sections) |s| {
        if (s.sh_type != SHT_RELA) continue;
        const n = s.bytes.len / @sizeOf(Rela);
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var raw: Rela = undefined;
            @memcpy(std.mem.asBytes(&raw), s.bytes[i * @sizeOf(Rela) ..][0..@sizeOf(Rela)]);
            out[cursor] = .{
                .offset = raw.r_offset,
                .symbol_index = relaSym(raw.r_info),
                .type = relaType(raw.r_info),
                .addend = raw.r_addend,
                .target_section = s.sh_info,
            };
            cursor += 1;
        }
    }
    return out;
}

fn sectionViewFromShdr(bytes: []const u8, sh: Shdr) ParseError![]const u8 {
    if (sh.sh_type == SHT_NOBITS or sh.sh_size == 0) {
        return bytes[0..0];
    }
    const start = sh.sh_offset;
    const end_u64 = start + sh.sh_size;
    if (end_u64 > bytes.len) return ParseError.InvalidSectionTable;
    return bytes[@intCast(start)..@intCast(end_u64)];
}

// -- ObjectFile ------------------------------------------------------------

/// The parsed view of a single ELF64 relocatable object.
///
/// Section `bytes` slices and all `name` strings alias the original input
/// buffer passed to `parseObject`; that buffer must outlive the ObjectFile.
/// The three slices themselves (`sections`, `symbols`, `relocations`) are
/// heap-allocated and are freed by `deinit`.
pub const ObjectFile = struct {
    header: Ehdr,
    sections: []Section,
    symbols: []Symbol,
    relocations: []Relocation,

    pub fn deinit(self: *ObjectFile, allocator: Allocator) void {
        allocator.free(self.sections);
        allocator.free(self.symbols);
        allocator.free(self.relocations);
        self.sections = &.{};
        self.symbols = &.{};
        self.relocations = &.{};
    }

    /// Look up a section by name. Returns null if not found.
    pub fn findSection(self: ObjectFile, name: []const u8) ?*const Section {
        for (self.sections) |*s| {
            if (std.mem.eql(u8, s.name, name)) return s;
        }
        return null;
    }
};

/// Parse a relocatable ELF64/x86-64 object file into an `ObjectFile`.
/// The returned value owns heap-allocated section/symbol/relocation
/// slices; call `deinit` to release them. All byte-slice views inside
/// reference the input `bytes` and remain valid only as long as `bytes`
/// is live.
pub fn parseObject(
    allocator: Allocator,
    bytes: []const u8,
) (ParseError || Allocator.Error)!ObjectFile {
    const ehdr = try parseHeader(bytes);

    const sections = try parseSections(allocator, bytes, ehdr);
    errdefer allocator.free(sections);

    const symbols = try parseSymbols(allocator, bytes, sections);
    errdefer allocator.free(symbols);

    const relocations = try parseRelocations(allocator, bytes, sections);
    errdefer allocator.free(relocations);

    return .{
        .header = ehdr,
        .sections = sections,
        .symbols = symbols,
        .relocations = relocations,
    };
}

// -- Test helpers ----------------------------------------------------------

/// Build a minimal valid Ehdr byte slice suitable for parseHeader tests.
/// The returned memory is a pointer to a `static`-scoped array; callers
/// may copy it and patch individual bytes to exercise rejection paths.
fn makeValidEhdrBytes() [@sizeOf(Ehdr)]u8 {
    var out = std.mem.zeroes([@sizeOf(Ehdr)]u8);
    out[EI_MAG0] = ELFMAG0;
    out[EI_MAG1] = ELFMAG1;
    out[EI_MAG2] = ELFMAG2;
    out[EI_MAG3] = ELFMAG3;
    out[EI_CLASS] = ELFCLASS64;
    out[EI_DATA] = ELFDATA2LSB;
    out[EI_VERSION] = EV_CURRENT;

    // e_type = ET_REL (u16 LE at offset 16)
    std.mem.writeInt(u16, out[16..18], ET_REL, .little);
    // e_machine = EM_X86_64 (u16 LE at offset 18)
    std.mem.writeInt(u16, out[18..20], EM_X86_64, .little);
    // e_version = EV_CURRENT (u32 LE at offset 20)
    std.mem.writeInt(u32, out[20..24], @as(u32, EV_CURRENT), .little);
    // e_ehsize = 64
    std.mem.writeInt(u16, out[52..54], @sizeOf(Ehdr), .little);
    // e_shentsize = 64
    std.mem.writeInt(u16, out[58..60], @sizeOf(Shdr), .little);

    return out;
}

// -------------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------------

test "ELF magic constants" {
    const testing = std.testing;
    try testing.expectEqual(@as(u8, 0x7f), ELFMAG0);
    try testing.expectEqual(@as(u8, 'E'), ELFMAG1);
    try testing.expectEqual(@as(u8, 'L'), ELFMAG2);
    try testing.expectEqual(@as(u8, 'F'), ELFMAG3);
    try testing.expectEqual(@as(usize, 16), EI_NIDENT);
}

test "ELF class/data/version" {
    const testing = std.testing;
    try testing.expectEqual(@as(u8, 2), ELFCLASS64);
    try testing.expectEqual(@as(u8, 1), ELFDATA2LSB);
    try testing.expectEqual(@as(u8, 1), EV_CURRENT);
}

test "ELF header e_type values" {
    const testing = std.testing;
    try testing.expectEqual(@as(u16, 0), ET_NONE);
    try testing.expectEqual(@as(u16, 1), ET_REL);
    try testing.expectEqual(@as(u16, 2), ET_EXEC);
    try testing.expectEqual(@as(u16, 3), ET_DYN);
}

test "EM_X86_64 constant" {
    try std.testing.expectEqual(@as(u16, 62), EM_X86_64);
}

test "SHT_* constants match spec" {
    const testing = std.testing;
    try testing.expectEqual(@as(u32, 0), SHT_NULL);
    try testing.expectEqual(@as(u32, 1), SHT_PROGBITS);
    try testing.expectEqual(@as(u32, 2), SHT_SYMTAB);
    try testing.expectEqual(@as(u32, 3), SHT_STRTAB);
    try testing.expectEqual(@as(u32, 4), SHT_RELA);
    try testing.expectEqual(@as(u32, 8), SHT_NOBITS);
    try testing.expectEqual(@as(u32, 11), SHT_DYNSYM);
}

test "SHF_* flag values" {
    const testing = std.testing;
    try testing.expectEqual(@as(u64, 0x1), SHF_WRITE);
    try testing.expectEqual(@as(u64, 0x2), SHF_ALLOC);
    try testing.expectEqual(@as(u64, 0x4), SHF_EXECINSTR);
}

test "STB_* and STT_* values" {
    const testing = std.testing;
    try testing.expectEqual(@as(u8, 0), STB_LOCAL);
    try testing.expectEqual(@as(u8, 1), STB_GLOBAL);
    try testing.expectEqual(@as(u8, 2), STB_WEAK);
    try testing.expectEqual(@as(u8, 0), STT_NOTYPE);
    try testing.expectEqual(@as(u8, 1), STT_OBJECT);
    try testing.expectEqual(@as(u8, 2), STT_FUNC);
    try testing.expectEqual(@as(u8, 3), STT_SECTION);
}

test "st_info bind/type packing" {
    const testing = std.testing;
    const info = stInfo(STB_GLOBAL, STT_FUNC);
    try testing.expectEqual(@as(u8, (1 << 4) | 2), info);
    try testing.expectEqual(STB_GLOBAL, stBind(info));
    try testing.expectEqual(STT_FUNC, stType(info));
}

test "R_X86_64_* constants" {
    const testing = std.testing;
    try testing.expectEqual(@as(u32, 0), R_X86_64_NONE);
    try testing.expectEqual(@as(u32, 1), R_X86_64_64);
    try testing.expectEqual(@as(u32, 2), R_X86_64_PC32);
    try testing.expectEqual(@as(u32, 4), R_X86_64_PLT32);
    try testing.expectEqual(@as(u32, 9), R_X86_64_GOTPCREL);
    try testing.expectEqual(@as(u32, 10), R_X86_64_32);
    try testing.expectEqual(@as(u32, 11), R_X86_64_32S);
}

test "Rela info packing" {
    const testing = std.testing;
    const info = relaInfo(0x1234_5678, R_X86_64_PC32);
    try testing.expectEqual(@as(u32, 0x1234_5678), relaSym(info));
    try testing.expectEqual(R_X86_64_PC32, relaType(info));
}

test "struct sizes are correct" {
    const testing = std.testing;
    try testing.expectEqual(@as(usize, 64), @sizeOf(Ehdr));
    try testing.expectEqual(@as(usize, 64), @sizeOf(Shdr));
    try testing.expectEqual(@as(usize, 24), @sizeOf(Sym));
    try testing.expectEqual(@as(usize, 24), @sizeOf(Rela));
}

test "parseHeader: happy path on a valid ET_REL x86-64 header" {
    const testing = std.testing;
    const bytes = makeValidEhdrBytes();
    const ehdr = try parseHeader(&bytes);
    try testing.expectEqual(@as(u16, ET_REL), ehdr.e_type);
    try testing.expectEqual(@as(u16, EM_X86_64), ehdr.e_machine);
    try testing.expectEqual(@as(u32, EV_CURRENT), ehdr.e_version);
    try testing.expectEqual(@as(u16, @sizeOf(Ehdr)), ehdr.e_ehsize);
}

test "parseHeader: table-driven rejection cases" {
    const testing = std.testing;

    const Case = struct {
        name: []const u8,
        patch: *const fn (*[@sizeOf(Ehdr)]u8) void,
        expected: ParseError,
    };

    const cases = [_]Case{
        .{
            .name = "bad magic",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    b[EI_MAG1] = 'X';
                }
            }.f,
            .expected = ParseError.BadElfMagic,
        },
        .{
            .name = "32-bit class rejected",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    b[EI_CLASS] = ELFCLASS32;
                }
            }.f,
            .expected = ParseError.UnsupportedClass,
        },
        .{
            .name = "big-endian rejected",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    b[EI_DATA] = ELFDATA2MSB;
                }
            }.f,
            .expected = ParseError.UnsupportedEndian,
        },
        .{
            .name = "e_ident version != EV_CURRENT",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    b[EI_VERSION] = 0;
                }
            }.f,
            .expected = ParseError.UnsupportedElfVersion,
        },
        .{
            .name = "ET_EXEC rejected (only ET_REL supported)",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    std.mem.writeInt(u16, b[16..18], ET_EXEC, .little);
                }
            }.f,
            .expected = ParseError.UnsupportedType,
        },
        .{
            .name = "non-x86-64 machine rejected",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    std.mem.writeInt(u16, b[18..20], @as(u16, 3), .little); // EM_386
                }
            }.f,
            .expected = ParseError.UnsupportedMachine,
        },
        .{
            .name = "e_version != EV_CURRENT",
            .patch = struct {
                fn f(b: *[@sizeOf(Ehdr)]u8) void {
                    std.mem.writeInt(u32, b[20..24], @as(u32, 0), .little);
                }
            }.f,
            .expected = ParseError.UnsupportedElfVersion,
        },
    };

    for (cases) |c| {
        var bytes = makeValidEhdrBytes();
        c.patch(&bytes);
        const got = parseHeader(&bytes);
        try testing.expectError(c.expected, got);
    }
}

test "parseHeader: truncated input" {
    const testing = std.testing;
    const short = [_]u8{ 0x7f, 'E', 'L', 'F' };
    try testing.expectError(ParseError.TruncatedInput, parseHeader(&short));
}

// ------------------------------------------------------------------
// Fixture builder: a tiny, hand-assembled ET_REL/x86-64 object with:
//   [0] SHN_UNDEF
//   [1] .text        (SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR)
//   [2] .data        (SHT_PROGBITS, SHF_ALLOC|SHF_WRITE)
//   [3] .bss         (SHT_NOBITS,   SHF_ALLOC|SHF_WRITE)
//   [4] .symtab      (SHT_SYMTAB)
//   [5] .strtab      (SHT_STRTAB)
//   [6] .rela.text   (SHT_RELA, sh_link=4, sh_info=1)
//   [7] .shstrtab    (SHT_STRTAB)
// ------------------------------------------------------------------

/// Layout produced by `buildFixtureObject`: gives tests stable indices
/// for poking at expected offsets.
pub const FixtureLayout = struct {
    bytes: []u8,
    text_index: u16 = 1,
    data_index: u16 = 2,
    bss_index: u16 = 3,
    symtab_index: u16 = 4,
    strtab_index: u16 = 5,
    rela_text_index: u16 = 6,
    shstrtab_index: u16 = 7,
};

const fixture_text = [_]u8{ 0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, 0xc3 };
const fixture_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };

fn buildFixtureObject(allocator: Allocator) !FixtureLayout {
    // .shstrtab content: we need offsets for each name.
    // Layout: \0 .text\0 .data\0 .bss\0 .symtab\0 .strtab\0 .rela.text\0 .shstrtab\0
    const shstrtab_bytes =
        "\x00" ++
        ".text\x00" ++
        ".data\x00" ++
        ".bss\x00" ++
        ".symtab\x00" ++
        ".strtab\x00" ++
        ".rela.text\x00" ++
        ".shstrtab\x00";
    const o_text: u32 = 1;
    const o_data: u32 = 1 + 6;
    const o_bss: u32 = 1 + 6 + 6;
    const o_symtab: u32 = 1 + 6 + 6 + 5;
    const o_strtab: u32 = 1 + 6 + 6 + 5 + 8;
    const o_rela_text: u32 = 1 + 6 + 6 + 5 + 8 + 8;
    const o_shstrtab: u32 = 1 + 6 + 6 + 5 + 8 + 8 + 11;

    // .strtab content (symbol names): \0 _start\0 glob\0 undef\0
    const strtab_bytes = "\x00_start\x00glob\x00undef\x00";
    const sym_name_start: u32 = 1;
    const sym_name_glob: u32 = 1 + 7;
    const sym_name_undef: u32 = 1 + 7 + 5;

    // Symbol table: [0] null, [1] SECTION .text, [2] FUNC _start (.text),
    //               [3] OBJECT glob (.data), [4] NOTYPE undef (UND)
    var syms = [_]Sym{
        .{ .st_name = 0, .st_info = 0, .st_other = 0, .st_shndx = SHN_UNDEF, .st_value = 0, .st_size = 0 },
        .{ .st_name = 0, .st_info = stInfo(STB_LOCAL, STT_SECTION), .st_other = 0, .st_shndx = 1, .st_value = 0, .st_size = 0 },
        .{ .st_name = sym_name_start, .st_info = stInfo(STB_GLOBAL, STT_FUNC), .st_other = 0, .st_shndx = 1, .st_value = 0, .st_size = fixture_text.len },
        .{ .st_name = sym_name_glob, .st_info = stInfo(STB_GLOBAL, STT_OBJECT), .st_other = 0, .st_shndx = 2, .st_value = 0, .st_size = 4 },
        .{ .st_name = sym_name_undef, .st_info = stInfo(STB_GLOBAL, STT_NOTYPE), .st_other = 0, .st_shndx = SHN_UNDEF, .st_value = 0, .st_size = 0 },
    };
    const symtab_byte_len = syms.len * @sizeOf(Sym);

    // One RELA entry: at .text offset 3, refer to symbol index 4 (undef)
    // with R_X86_64_PC32, addend -4.
    var relas = [_]Rela{
        .{ .r_offset = 3, .r_info = relaInfo(4, R_X86_64_PC32), .r_addend = -4 },
    };
    const rela_byte_len = relas.len * @sizeOf(Rela);

    // -- File layout -----------------------------------------------------
    // Order: ehdr, .text, .data, .symtab, .strtab, .rela.text, .shstrtab, shdrs
    const ehdr_size: u64 = @sizeOf(Ehdr);
    const off_text: u64 = ehdr_size;
    const off_data: u64 = off_text + fixture_text.len;
    const off_symtab: u64 = off_data + fixture_data.len;
    const off_strtab: u64 = off_symtab + symtab_byte_len;
    const off_rela_text: u64 = off_strtab + strtab_bytes.len;
    const off_shstrtab: u64 = off_rela_text + rela_byte_len;
    var off_shdrs: u64 = off_shstrtab + shstrtab_bytes.len;
    // Align shdrs to 8 bytes for cleanliness.
    off_shdrs = std.mem.alignForward(u64, off_shdrs, 8);
    const n_shdrs: u16 = 8;
    const total: u64 = off_shdrs + @as(u64, n_shdrs) * @as(u64, @sizeOf(Shdr));

    const buf = try allocator.alloc(u8, @intCast(total));
    errdefer allocator.free(buf);
    @memset(buf, 0);

    // Ehdr
    var ehdr = std.mem.zeroes(Ehdr);
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
    ehdr.e_ident[EI_VERSION] = EV_CURRENT;
    ehdr.e_type = ET_REL;
    ehdr.e_machine = EM_X86_64;
    ehdr.e_version = EV_CURRENT;
    ehdr.e_ehsize = @sizeOf(Ehdr);
    ehdr.e_shoff = off_shdrs;
    ehdr.e_shentsize = @sizeOf(Shdr);
    ehdr.e_shnum = n_shdrs;
    ehdr.e_shstrndx = 7;
    @memcpy(buf[0..@sizeOf(Ehdr)], std.mem.asBytes(&ehdr));

    @memcpy(buf[@intCast(off_text)..][0..fixture_text.len], &fixture_text);
    @memcpy(buf[@intCast(off_data)..][0..fixture_data.len], &fixture_data);
    @memcpy(buf[@intCast(off_symtab)..][0..symtab_byte_len], std.mem.sliceAsBytes(syms[0..]));
    @memcpy(buf[@intCast(off_strtab)..][0..strtab_bytes.len], strtab_bytes);
    @memcpy(buf[@intCast(off_rela_text)..][0..rela_byte_len], std.mem.sliceAsBytes(relas[0..]));
    @memcpy(buf[@intCast(off_shstrtab)..][0..shstrtab_bytes.len], shstrtab_bytes);

    var shdrs = [_]Shdr{
        // [0] SHN_UNDEF
        std.mem.zeroes(Shdr),
        // [1] .text
        .{
            .sh_name = o_text,
            .sh_type = SHT_PROGBITS,
            .sh_flags = SHF_ALLOC | SHF_EXECINSTR,
            .sh_addr = 0,
            .sh_offset = off_text,
            .sh_size = fixture_text.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
        },
        // [2] .data
        .{
            .sh_name = o_data,
            .sh_type = SHT_PROGBITS,
            .sh_flags = SHF_ALLOC | SHF_WRITE,
            .sh_addr = 0,
            .sh_offset = off_data,
            .sh_size = fixture_data.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
        },
        // [3] .bss (NOBITS)
        .{
            .sh_name = o_bss,
            .sh_type = SHT_NOBITS,
            .sh_flags = SHF_ALLOC | SHF_WRITE,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = 16,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
        },
        // [4] .symtab
        .{
            .sh_name = o_symtab,
            .sh_type = SHT_SYMTAB,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = off_symtab,
            .sh_size = symtab_byte_len,
            .sh_link = 5, // link to .strtab
            .sh_info = 2, // first non-local symbol index
            .sh_addralign = 8,
            .sh_entsize = @sizeOf(Sym),
        },
        // [5] .strtab
        .{
            .sh_name = o_strtab,
            .sh_type = SHT_STRTAB,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = off_strtab,
            .sh_size = strtab_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
        },
        // [6] .rela.text
        .{
            .sh_name = o_rela_text,
            .sh_type = SHT_RELA,
            .sh_flags = SHF_INFO_LINK,
            .sh_addr = 0,
            .sh_offset = off_rela_text,
            .sh_size = rela_byte_len,
            .sh_link = 4, // link to .symtab
            .sh_info = 1, // applies to .text
            .sh_addralign = 8,
            .sh_entsize = @sizeOf(Rela),
        },
        // [7] .shstrtab
        .{
            .sh_name = o_shstrtab,
            .sh_type = SHT_STRTAB,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = off_shstrtab,
            .sh_size = shstrtab_bytes.len,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 1,
            .sh_entsize = 0,
        },
    };
    @memcpy(
        buf[@intCast(off_shdrs)..][0 .. n_shdrs * @sizeOf(Shdr)],
        std.mem.sliceAsBytes(shdrs[0..]),
    );

    return .{ .bytes = buf };
}

test "stringAt: resolves strings and rejects bad offsets" {
    const testing = std.testing;
    const strtab = "\x00hello\x00world\x00";
    try testing.expectEqualStrings("hello", try stringAt(strtab, 1));
    try testing.expectEqualStrings("world", try stringAt(strtab, 7));
    try testing.expectEqualStrings("", try stringAt(strtab, 0));
    try testing.expectError(ParseError.BadStringOffset, stringAt(strtab, 99));
}

test "parseSections: parses fixture and resolves names" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const fx = try buildFixtureObject(allocator);
    defer allocator.free(fx.bytes);

    const ehdr = try parseHeader(fx.bytes);
    const sections = try parseSections(allocator, fx.bytes, ehdr);
    defer allocator.free(sections);

    try testing.expectEqual(@as(usize, 8), sections.len);
    try testing.expectEqualStrings("", sections[0].name);
    try testing.expectEqualStrings(".text", sections[fx.text_index].name);
    try testing.expectEqualStrings(".data", sections[fx.data_index].name);
    try testing.expectEqualStrings(".bss", sections[fx.bss_index].name);
    try testing.expectEqualStrings(".symtab", sections[fx.symtab_index].name);
    try testing.expectEqualStrings(".strtab", sections[fx.strtab_index].name);
    try testing.expectEqualStrings(".rela.text", sections[fx.rela_text_index].name);
    try testing.expectEqualStrings(".shstrtab", sections[fx.shstrtab_index].name);

    // .text bytes view matches what we stuffed in.
    try testing.expectEqualSlices(u8, &fixture_text, sections[fx.text_index].bytes);
    // .bss is NOBITS -> empty slice but sh_size nonzero.
    try testing.expectEqual(@as(usize, 0), sections[fx.bss_index].bytes.len);
    try testing.expectEqual(@as(u64, 16), sections[fx.bss_index].sh_size);
    // .rela.text is sh_link -> symtab, sh_info -> .text.
    try testing.expectEqual(@as(u32, 4), sections[fx.rela_text_index].sh_link);
    try testing.expectEqual(@as(u32, 1), sections[fx.rela_text_index].sh_info);
}

test "parseSymbols: resolves names, bind/type, and is_defined" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const fx = try buildFixtureObject(allocator);
    defer allocator.free(fx.bytes);

    const ehdr = try parseHeader(fx.bytes);
    const sections = try parseSections(allocator, fx.bytes, ehdr);
    defer allocator.free(sections);
    const symbols = try parseSymbols(allocator, fx.bytes, sections);
    defer allocator.free(symbols);

    try testing.expectEqual(@as(usize, 5), symbols.len);

    // [0] null symbol
    try testing.expectEqualStrings("", symbols[0].name);
    try testing.expect(!symbols[0].isDefined());

    // [1] SECTION for .text (name is empty by convention)
    try testing.expectEqualStrings("", symbols[1].name);
    try testing.expectEqual(STT_SECTION, symbols[1].type);
    try testing.expectEqual(STB_LOCAL, symbols[1].bind);
    try testing.expect(symbols[1].isDefined());

    // [2] _start, global func in .text
    try testing.expectEqualStrings("_start", symbols[2].name);
    try testing.expectEqual(STB_GLOBAL, symbols[2].bind);
    try testing.expectEqual(STT_FUNC, symbols[2].type);
    try testing.expectEqual(@as(u16, 1), symbols[2].shndx);
    try testing.expect(symbols[2].isDefined());
    try testing.expectEqual(@as(u64, fixture_text.len), symbols[2].size);

    // [3] glob, global object in .data
    try testing.expectEqualStrings("glob", symbols[3].name);
    try testing.expectEqual(STT_OBJECT, symbols[3].type);
    try testing.expectEqual(@as(u16, 2), symbols[3].shndx);
    try testing.expect(symbols[3].isDefined());

    // [4] undef, global NOTYPE, SHN_UNDEF
    try testing.expectEqualStrings("undef", symbols[4].name);
    try testing.expectEqual(STT_NOTYPE, symbols[4].type);
    try testing.expectEqual(SHN_UNDEF, symbols[4].shndx);
    try testing.expect(!symbols[4].isDefined());
}

test "parseRelocations: extracts RELA entries with target_section" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const fx = try buildFixtureObject(allocator);
    defer allocator.free(fx.bytes);

    const ehdr = try parseHeader(fx.bytes);
    const sections = try parseSections(allocator, fx.bytes, ehdr);
    defer allocator.free(sections);

    const relocs = try parseRelocations(allocator, fx.bytes, sections);
    defer allocator.free(relocs);

    try testing.expectEqual(@as(usize, 1), relocs.len);
    try testing.expectEqual(@as(u64, 3), relocs[0].offset);
    try testing.expectEqual(@as(u32, 4), relocs[0].symbol_index);
    try testing.expectEqual(R_X86_64_PC32, relocs[0].type);
    try testing.expectEqual(@as(i64, -4), relocs[0].addend);
    try testing.expectEqual(@as(u32, 1), relocs[0].target_section); // .text
}

test "parseRelocations: table-driven over R_X86_64_{64,PC32,PLT32}" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const Case = struct {
        rel_type: u32,
        sym: u32,
        offset: u64,
        addend: i64,
    };
    const cases = [_]Case{
        .{ .rel_type = R_X86_64_64, .sym = 7, .offset = 0x10, .addend = 0 },
        .{ .rel_type = R_X86_64_PC32, .sym = 2, .offset = 0x20, .addend = -4 },
        .{ .rel_type = R_X86_64_PLT32, .sym = 3, .offset = 0x40, .addend = -4 },
    };

    // Craft a SHT_RELA section in a bare buffer and feed it through.
    var buf: [cases.len * @sizeOf(Rela)]u8 = undefined;
    for (cases, 0..) |c, i| {
        var rela = Rela{
            .r_offset = c.offset,
            .r_info = relaInfo(c.sym, c.rel_type),
            .r_addend = c.addend,
        };
        @memcpy(buf[i * @sizeOf(Rela) ..][0..@sizeOf(Rela)], std.mem.asBytes(&rela));
    }

    const sections = [_]Section{
        .{
            .name = ".rela.text",
            .sh_type = SHT_RELA,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = buf.len,
            .sh_link = 0,
            .sh_info = 42, // arbitrary target section index we can check
            .sh_addralign = 8,
            .sh_entsize = @sizeOf(Rela),
            .bytes = &buf,
        },
    };

    const relocs = try parseRelocations(allocator, &.{}, &sections);
    defer allocator.free(relocs);

    try testing.expectEqual(cases.len, relocs.len);
    for (cases, 0..) |c, i| {
        try testing.expectEqual(c.rel_type, relocs[i].type);
        try testing.expectEqual(c.sym, relocs[i].symbol_index);
        try testing.expectEqual(c.offset, relocs[i].offset);
        try testing.expectEqual(c.addend, relocs[i].addend);
        try testing.expectEqual(@as(u32, 42), relocs[i].target_section);
    }
}

test "parseObject: integration over the fixture object" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const fx = try buildFixtureObject(allocator);
    defer allocator.free(fx.bytes);

    var obj = try parseObject(allocator, fx.bytes);
    defer obj.deinit(allocator);

    // Header basics.
    try testing.expectEqual(@as(u16, ET_REL), obj.header.e_type);
    try testing.expectEqual(@as(u16, EM_X86_64), obj.header.e_machine);

    // Sections.
    try testing.expectEqual(@as(usize, 8), obj.sections.len);
    const text = obj.findSection(".text") orelse return error.TestExpectedSection;
    const data = obj.findSection(".data") orelse return error.TestExpectedSection;
    const bss = obj.findSection(".bss") orelse return error.TestExpectedSection;
    try testing.expectEqual(@as(u64, SHF_ALLOC | SHF_EXECINSTR), text.sh_flags);
    try testing.expectEqualSlices(u8, &fixture_text, text.bytes);
    try testing.expectEqualSlices(u8, &fixture_data, data.bytes);
    try testing.expectEqual(@as(u32, SHT_NOBITS), bss.sh_type);

    // Symbols: null, SECTION, _start, glob, undef.
    try testing.expectEqual(@as(usize, 5), obj.symbols.len);
    const start_sym = blk: {
        for (obj.symbols) |s| if (std.mem.eql(u8, s.name, "_start")) break :blk s;
        return error.TestMissingStartSym;
    };
    try testing.expectEqual(STB_GLOBAL, start_sym.bind);
    try testing.expectEqual(STT_FUNC, start_sym.type);
    try testing.expect(start_sym.isDefined());

    const undef_sym = blk: {
        for (obj.symbols) |s| if (std.mem.eql(u8, s.name, "undef")) break :blk s;
        return error.TestMissingUndefSym;
    };
    try testing.expect(!undef_sym.isDefined());

    // Relocations: one PC32 entry against symbol index 4 (undef), target .text.
    try testing.expectEqual(@as(usize, 1), obj.relocations.len);
    try testing.expectEqual(R_X86_64_PC32, obj.relocations[0].type);
    try testing.expectEqual(@as(u32, 4), obj.relocations[0].symbol_index);
    try testing.expectEqual(@as(u32, 1), obj.relocations[0].target_section);
}

test "ObjectFile.deinit is idempotent-ish (safe to call once)" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const fx = try buildFixtureObject(allocator);
    defer allocator.free(fx.bytes);

    var obj = try parseObject(allocator, fx.bytes);
    obj.deinit(allocator);
    try testing.expectEqual(@as(usize, 0), obj.sections.len);
    try testing.expectEqual(@as(usize, 0), obj.symbols.len);
    try testing.expectEqual(@as(usize, 0), obj.relocations.len);
    // A second call must be a no-op; it frees the empty sentinel slices.
    obj.deinit(allocator);
}

test "parseSymbols: returns empty slice when no SHT_SYMTAB" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const only_null = [_]Section{
        .{
            .name = "",
            .sh_type = SHT_NULL,
            .sh_flags = 0,
            .sh_addr = 0,
            .sh_offset = 0,
            .sh_size = 0,
            .sh_link = 0,
            .sh_info = 0,
            .sh_addralign = 0,
            .sh_entsize = 0,
            .bytes = &.{},
        },
    };
    const syms = try parseSymbols(allocator, &.{}, &only_null);
    defer allocator.free(syms);
    try testing.expectEqual(@as(usize, 0), syms.len);
}
