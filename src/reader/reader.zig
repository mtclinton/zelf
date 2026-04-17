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
