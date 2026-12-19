# Elfward

A small C++17 command-line tool that reads 64-bit Linux binaries and reports
which exploit mitigations they were built with. It has its own ELF parser, so
it needs no libelf or binutils and also runs on macOS.

**Status: v0.1.** The ELF64 parser and the PIE and NX checks are done and
tested. RELRO, stack canary, FORTIFY and RPATH checks are not written yet (see
[Roadmap](#roadmap)).

## Problem it solves

Compilers and linkers can make memory bugs much harder to exploit, but whether
a given binary got those protections depends on flags, toolchain defaults and
any hand-written assembly linked in. One object file without a stack note can
quietly make the whole program's stack executable. Elfward checks the finished
binary, which is what actually ships.

## How it works

```
  file
    |
    v
  parse_elf()  -- 1. header: magic, 64-bit, little-endian, version
    |             2. program header table
    |             3. dynamic section, found through PT_DYNAMIC
    v
  ElfFile { type, machine, entry, segments, dynamic }
    |
    v
  check_pie(), check_nx()
```

* **Parser** (`src/elf.cpp`): one small `Reader` class is the only code that
  touches the file's bytes. Every read is bounds-checked, in a form that a huge
  offset or length cannot wrap around. Malformed input raises `ParseError`.
* **PIE**: an `ET_EXEC` file has a fixed load address, so the answer is no.
  PIEs and shared libraries are both `ET_DYN`; a file counts as a PIE if it
  has the `DF_1_PIE` flag in its dynamic section or names an interpreter.
  Otherwise it is reported as a shared library, where PIE does not apply.
* **NX**: looks at the `PT_GNU_STACK` segment. Without the execute flag the
  stack is non-executable. With it, or with no such segment, the result is no:
  when the segment is missing the loader decides, and may choose an executable
  stack.

## Build and run

Needs CMake 3.16 or newer and a C++17 compiler.

```bash
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build

./build/elfward check path/to/binary [more files ...]
./build/elfward version
```

Example output, for a shared library:

```
attach_linux_amd64.so
  PIE  n/a (shared library)
  NX   yes
```

Exit codes: `0` all protections present, `1` something is missing, `2` usage
or parse error. A file that cannot be parsed does not stop the others from
being reported.

## Tests

```bash
cmake -B build-asan -S . -DELFWARD_SANITIZE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

10 test cases, 58 checks on macOS, all passing in a Release build and under
AddressSanitizer and UBSan. The ELF files are built in memory, so no binary
fixtures are stored in the repository. The tests cover:

* header, segment and dynamic fields, and each PIE and NX outcome;
* wrong class, byte order and version, and offsets that would overflow;
* every possible truncation of a valid file, which must be rejected;
* every value of every byte in that file, which must give a result or a
  `ParseError`;
* the command line's output and exit codes.

One more test case parses the test program itself. It is compiled only on
Linux and has not been run yet, because development so far was on macOS.

I also broke the code on purpose in three ways, and the sanitizer build failed
each time: removing the bounds check, writing it so that it can overflow, and
ignoring the executable-stack flag.

## Known limitations

* Only little-endian ELF64 is supported. 32-bit and big-endian files are
  rejected with an error.
* A shared library that names an interpreter, as glibc's `libc.so.6` does, is
  reported as a PIE.
* NX is read from the file only. The kernel, the CPU or a library loaded later
  can still change whether the stack is executable at run time.
* Files with 65,535 or more program headers use an extended count that the
  parser rejects.
* The whole file is read into memory.
* Outside the synthetic tests, the only real ELF file tried so far is one
  x86-64 shared library.

## Roadmap

- [x] ELF64 parser: header, program headers, dynamic section
- [x] PIE and NX checks, command line with exit codes
- [ ] RELRO (none, partial, full) and RPATH/RUNPATH
- [ ] Stack canary and FORTIFY, from symbol names

## License

MIT, see [LICENSE](LICENSE).
