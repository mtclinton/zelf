# zelf

A small static ELF linker for Linux x86-64, written in Zig.

`zelf` takes one or more `.o` files produced by `gcc -c` (or anything that emits ELF64 relocatable objects), resolves symbols, applies x86-64 relocations, lays out segments, and writes a runnable static executable. It's self-contained — no libc, no external linker scripts, no dependency on `ld`.

It was built as a weekend project to demystify what `ld` does between your object files and `/proc/self/exe`. The scope is deliberately narrow: enough to link small hand-written programs end-to-end, not a drop-in replacement for `ld.bfd`.

## Requirements

- Zig 0.16 or newer
- Linux x86-64 (for actually running the binaries you link; building works on any host)
- `gcc` or `clang` if you want to compile test inputs to `.o` files

## Quick start

```sh
zig build                         # debug build → ./zig-out/bin/zelf
zig build -Doptimize=ReleaseSafe  # release build
zig build test                    # run the test suite (86 tests)
```

End-to-end smoke test, starting from a hand-written `_start`:

```c
// hello.c
void _exit(long code) {
    asm volatile ("syscall" : : "a"(60), "D"(code));
    __builtin_unreachable();
}
void _start(void) { _exit(0); }
```

```sh
gcc -c -fno-PIC -ffreestanding -nostdlib hello.c -o hello.o
./zig-out/bin/zelf hello.o -o hello --verbose
./hello
echo $?   # 0
```

The `--verbose` flag prints what the linker saw and how it laid things out:

```
link: discovered 1 input(s):
  hello.o
link: symbols=4 globals=1 relocs=1 output=hello entry=_start=0x401000
```

## What it supports

- ELF64 relocatable objects (`ET_REL`) for `EM_X86_64`
- Sections: `.text`, `.rodata`, `.data`, `.bss`, plus metadata (`.symtab`, `.strtab`, `.shstrtab`, `SHT_RELA`)
- Symbol table parsing with bind/type/shndx resolution, including `SHN_ABS`
- x86-64 relocations: `R_X86_64_64`, `R_X86_64_PC32`, `R_X86_64_PLT32`, `R_X86_64_GOTPCREL`
- Segment layout into `R+X` (code) and `R+W` (data/bss) `PT_LOAD` segments
- A real ELF64 executable header and program headers written by hand
- A CLI with `--output`/`-o`, `--verbose`, and `--help`

## What it does not support

These were out of scope and are documented in the source where they come up:

- Dynamic linking (no `.dynsym`, no `PT_DYNAMIC`, no shared objects)
- PIE executables
- Debug information (`.debug_*` sections are ignored)
- Section groups and comdat deduplication
- `SHN_COMMON` coalescing into `.bss` — symbols in common are surfaced as unresolved
- `e_shstrndx == SHN_XINDEX` (a section-0 overflow escape valve modern toolchains never emit)
- Partial-write rollback on a mid-batch relocation error (documented and tested)
- Architectures other than x86-64
- ELF classes other than ELF64

If you try to link something that triggers one of these, you'll get a structured error (`UnresolvedSymbol`, `UnsupportedRelocation`, etc.) rather than a bad binary.

## Project layout

```
src/
├── main.zig                 process entry point
├── cli/cli.zig              argv parsing, input discovery, link driver
├── reader/reader.zig        ELF64 parser (headers, sections, symbols, relocs)
├── relocations/relocations.zig   x86-64 relocation handlers
└── writer/writer.zig        segment layout + ELF64 executable emission
```

Each module has its tests inline (Zig's `test` blocks). The CLI module has an end-to-end test that compiles a fixture with `cc -c`, runs the linker on it, and spawns the result.

## Design notes

A few choices worth calling out for anyone reading the source:

- **Layout is data, not behaviour.** `writer.Layout` is a flat struct describing where each input section lands; it's computed once by `computeLayout` and then mutated in place by `cli.link` to apply relocations. This avoids a round trip through the writer to patch bytes after the fact.
- **Relocations take a context, not loose arguments.** `relocations.apply` consumes a `RelocContext` carrying the output buffer, the target virtual address, and the resolved symbol value. This keeps the four handler functions consistent and makes `applyAll` a simple dispatch table.
- **The reader returns owned slices.** Parsing an object file allocates a single backing buffer and hands out slices into it. Freeing the `ObjectFile` frees everything the parser produced.
- **No panics on malformed input.** Every parse step returns an error from a named error set (`reader.ParseError`, `relocations.RelocError`, etc.). The test suite includes corrupted-input cases for each.

## Why write another linker

Mostly for myself — to stop treating `ld` as a magic word at the end of a build. A working toy linker forces you to read the ELF spec honestly, learn what the relocation types actually compute, and understand why program headers look the way they do. If that sounds useful to you, the source is hopefully readable enough to serve as a starting point for your own version.

## License

MIT. See [LICENSE](LICENSE).
