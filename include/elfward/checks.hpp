#pragma once

#include <optional>
#include <string>

#include "elfward/elf.hpp"

namespace elfward {

enum class Pie {
    Yes,            // position-independent executable
    No,             // fixed load address (ET_EXEC)
    SharedLibrary,  // always relocatable, so PIE does not apply
    NotApplicable,  // object file, core dump, ...
};

enum class Nx {
    Enabled,        // PT_GNU_STACK without PF_X
    Disabled,       // PT_GNU_STACK asks for an executable stack
    Missing,        // no PT_GNU_STACK: the loader picks, often executable
    NotApplicable,  // object file, core dump, ...
};

enum class Relro {
    Full,           // PT_GNU_RELRO and bind-now: the whole GOT becomes read-only
    Partial,        // PT_GNU_RELRO only: lazily bound GOT entries stay writable
    None,           // no PT_GNU_RELRO
    NotApplicable,  // object file, core dump, ...
};

// For checks that can only look for symbol names.
enum class SymbolCheck {
    Found,
    NotFound,
    NothingToProtect,  // FORTIFY only: no call that it could have replaced
    Unknown,           // the file has no symbol names to look at
    NotApplicable,     // object file, core dump, ...
};

enum class SearchPath {
    NotSet,
    Set,    // present, with no entry known to be risky
    Risky,  // an entry depends on the current directory or is world-writable
};

Pie check_pie(const ElfFile& elf);
Nx check_nx(const ElfFile& elf);
Relro check_relro(const ElfFile& elf);
SymbolCheck check_canary(const ElfFile& elf);
SymbolCheck check_fortify(const ElfFile& elf);
// For the value of DT_RPATH or DT_RUNPATH.
SearchPath check_search_path(const std::optional<std::string>& path);

const char* to_string(Pie p);
const char* to_string(Nx n);
const char* to_string(Relro r);
const char* to_string(SymbolCheck s);

// True when the binary lacks the protection or it could not be confirmed.
bool is_weak(Pie p);
bool is_weak(Nx n);
bool is_weak(Relro r);
bool is_weak(SymbolCheck s);
bool is_weak(SearchPath s);

}  // namespace elfward
