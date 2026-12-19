#include "elfward/checks.hpp"

namespace elfward {
namespace {

bool is_loadable(const ElfFile& elf) { return elf.type == kTypeExec || elf.type == kTypeDyn; }

}  // namespace

Pie check_pie(const ElfFile& elf) {
    if (!is_loadable(elf)) return Pie::NotApplicable;
    if (elf.type == kTypeExec) return Pie::No;

    // PIEs and shared libraries are both ET_DYN. Linkers mark PIEs with
    // DF_1_PIE; older ones did not, but a dynamic executable names its loader.
    for (const DynamicEntry& d : elf.dynamic) {
        if (d.tag == kDtFlags1 && (d.value & kDf1Pie) != 0) return Pie::Yes;
    }
    return elf.has_segment(kPtInterp) ? Pie::Yes : Pie::SharedLibrary;
}

Nx check_nx(const ElfFile& elf) {
    if (!is_loadable(elf)) return Nx::NotApplicable;
    Nx result = Nx::Missing;
    for (const ProgramHeader& ph : elf.segments) {
        if (ph.type != kPtGnuStack) continue;
        if ((ph.flags & kFlagExec) != 0) return Nx::Disabled;
        result = Nx::Enabled;
    }
    return result;
}

const char* to_string(Pie p) {
    switch (p) {
        case Pie::Yes: return "yes";
        case Pie::No: return "no";
        case Pie::SharedLibrary: return "n/a (shared library)";
        case Pie::NotApplicable: return "n/a";
    }
    return "?";
}

const char* to_string(Nx n) {
    switch (n) {
        case Nx::Enabled: return "yes";
        case Nx::Disabled: return "no (executable stack)";
        case Nx::Missing: return "no (PT_GNU_STACK missing)";
        case Nx::NotApplicable: return "n/a";
    }
    return "?";
}

bool is_weak(Pie p) { return p == Pie::No; }
bool is_weak(Nx n) { return n == Nx::Disabled || n == Nx::Missing; }

}  // namespace elfward
