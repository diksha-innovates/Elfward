#pragma once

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

Pie check_pie(const ElfFile& elf);
Nx check_nx(const ElfFile& elf);

const char* to_string(Pie p);
const char* to_string(Nx n);

// True when the result means the binary lacks the protection.
bool is_weak(Pie p);
bool is_weak(Nx n);

}  // namespace elfward
