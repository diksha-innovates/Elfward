# Elfward

A small C++17 command-line tool that reads 64-bit Linux binaries and reports
which exploit mitigations they were built with. It has its own ELF parser, so
it needs no libelf or binutils and also runs on macOS.

**Status: v0.2.** Checks for PIE, NX, RELRO, stack canary, FORTIFY and
RPATH/RUNPATH are done and tested on synthetic files. Testing on real Linux
binaries is still thin (see [Known limitations](#known-limitations)).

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
    |             4. RPATH and RUNPATH strings, found through PT_LOAD
    |             5. symbol names, found through the section headers
    v
  ElfFile { type, machine, entry, segments, dynamic, symbols, rpath, runpath }
    |
    v
  check_pie(), check_nx(), check_relro(), check_canary(), check_fortify(),
  check_search_path()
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
* **RELRO**: no `PT_GNU_RELRO` segment means no. With the segment, the result
  is full if the file also asks for all symbols to be bound at startup
  (`DT_BIND_NOW`, `DF_BIND_NOW` or `DF_1_NOW`), otherwise partial: lazily bound
  function pointers stay writable. Partial counts as missing protection.
* **Stack canary**: looks for the symbol `__stack_chk_fail`, which protected
  functions call when their canary was overwritten.
* **FORTIFY**: looks for checked libc calls such as `__memcpy_chk`. If there are
  none, but the file uses a function that could have been replaced, such as
  `memcpy`, the result is "not found". If there is no such function either, it
  does not apply. In a file that needs shared libraries only imports count.
* **RPATH/RUNPATH**: extra directories the loader searches for libraries. An
  entry is risky if it is empty or relative, because it then depends on the
  directory the program is started from, or if it is under `/tmp`, `/var/tmp` or
  `/dev/shm`, where any user can create files. `$ORIGIN` entries are accepted.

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
  PIE      n/a (shared library)
  NX       yes
  RELRO    partial (no bind-now)
  Canary   yes
  FORTIFY  yes
  RPATH    not set
  RUNPATH  not set
```

Exit codes: `0` all protections present, `1` something is missing or
could not be confirmed, `2` usage or parse error. A file that cannot be parsed does not stop the others from
being reported.

## Tests

```bash
cmake -B build-asan -S . -DELFWARD_SANITIZE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

17 test cases, 142 checks on macOS, all passing in a Release build and under
AddressSanitizer and UBSan. The ELF files are built in memory, so no binary
fixtures are stored in the repository. The tests cover:

* header, segment, dynamic and symbol fields, and each outcome of each check;
* wrong class, byte order and version, broken section, symbol and string tables,
  and offsets and counts that would overflow;
* every possible truncation of a valid file, which must be rejected;
* every value of every byte in that file, which must give a result or a
  `ParseError`;
* the command line's output and exit codes.

One more test case parses the test program itself. It is compiled only on
Linux and has not been run yet, because development so far was on macOS.

I also broke the code on purpose in seven ways, and the sanitizer build failed
each time: removing the bounds check, writing it so that it can overflow,
dropping the section count limit or the dynamic string table limit, ignoring the
executable-stack flag, ignoring bind-now, and counting defined functions as
FORTIFY calls.

## Known limitations

* Only little-endian ELF64 is supported. 32-bit and big-endian files are
  rejected with an error.
* A shared library that names an interpreter, as glibc's `libc.so.6` does, is
  reported as a PIE.
* NX is read from the file only. The kernel, the CPU or a library loaded later
  can still change whether the stack is executable at run time.
* Canary and FORTIFY results mean "at least one use was found", not that every
  function is protected. "Not found" can also be correct code: the compiler adds
  neither where it sees no need, and musl libc has no FORTIFY functions.
* In a static binary, libc's own code counts too, so a canary or FORTIFY result
  may come from libc and not from the program.
* Symbol names are found through the section headers. If those or all symbols
  were stripped, canary and FORTIFY are reported as unknown.
* RELRO is reported as partial without bind-now even if the file has no lazily
  bound functions, as in a static binary.
* The RPATH check looks at the text only. It does not check who can write to a
  directory, so `/home/someone/lib` is listed but not called risky, and it does
  not know whether a `$ORIGIN` binary is setuid or sits in a shared directory.
* Files with 65,535 or more program headers use an extended count that the
  parser rejects.
* The whole file is read into memory.
* Outside the synthetic tests, the only real ELF file tried so far is one
  x86-64 shared library. Its RELRO, canary, FORTIFY and RPATH/RUNPATH results
  agree with the output of `llvm-objdump`.

## Roadmap

- [x] ELF64 parser: header, program headers, dynamic section
- [x] PIE and NX checks, command line with exit codes
- [x] RELRO (none, partial, full) and RPATH/RUNPATH
- [x] Stack canary and FORTIFY, from symbol names
- [ ] Run the tests on Linux and compare results on real binaries

## License

MIT, see [LICENSE](LICENSE).
