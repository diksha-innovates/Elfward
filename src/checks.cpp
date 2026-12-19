#include "elfward/checks.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <string_view>

namespace elfward {
namespace {

bool is_loadable(const ElfFile& elf) { return elf.type == kTypeExec || elf.type == kTypeDyn; }

// Common libc functions that _FORTIFY_SOURCE can replace with a checked one.
constexpr std::array<std::string_view, 26> kFortifiable = {
    "memcpy",   "memmove", "memset",   "mempcpy",   "strcpy",  "stpcpy",   "strncpy",
    "strcat",   "strncat", "sprintf",  "snprintf",  "printf",  "fprintf",  "vsprintf",
    "vsnprintf", "vprintf", "vfprintf", "gets",     "fgets",   "read",     "recv",
    "recvfrom", "getcwd",  "realpath", "readlink",  "syslog"};

// __memcpy_chk and friends. __stack_chk_fail does not match.
bool is_fortified_name(std::string_view name) {
    constexpr std::string_view suffix = "_chk";
    return name.size() > 2 + suffix.size() && name.substr(0, 2) == "__" &&
           name.substr(name.size() - suffix.size()) == suffix;
}

bool is_inside(std::string_view path, std::string_view dir) {
    return path.substr(0, dir.size()) == dir &&
           (path.size() == dir.size() || path[dir.size()] == '/');
}

bool is_risky_entry(const std::string& entry) {
    // The loader replaces $ORIGIN with the directory that holds the binary.
    if (is_inside(entry, "$ORIGIN") || is_inside(entry, "${ORIGIN}")) return false;
    // Empty or relative: looked up from wherever the program is started.
    if (entry.empty() || entry[0] != '/') return true;
    // Collapse leading slashes by hand: std::filesystem may treat "//tmp" as a
    // different root.
    const std::size_t first = std::min(entry.find_first_not_of('/'), entry.size());
    const std::string path =
        std::filesystem::path("/" + entry.substr(first)).lexically_normal().string();
    return is_inside(path, "/tmp") || is_inside(path, "/var/tmp") || is_inside(path, "/dev/shm");
}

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

Relro check_relro(const ElfFile& elf) {
    if (!is_loadable(elf)) return Relro::NotApplicable;
    if (!elf.has_segment(kPtGnuRelro)) return Relro::None;
    // Linkers can record "bind now" in any of three places.
    const bool bind_now = elf.dynamic_value(kDtBindNow).has_value() ||
                          (elf.dynamic_value(kDtFlags).value_or(0) & kDfBindNow) != 0 ||
                          (elf.dynamic_value(kDtFlags1).value_or(0) & kDf1Now) != 0;
    return bind_now ? Relro::Full : Relro::Partial;
}

SymbolCheck check_canary(const ElfFile& elf) {
    if (!is_loadable(elf)) return SymbolCheck::NotApplicable;
    if (elf.symbols.empty()) return SymbolCheck::Unknown;
    const bool found = std::any_of(elf.symbols.begin(), elf.symbols.end(),
                                   [](const Symbol& s) { return s.name == "__stack_chk_fail"; });
    return found ? SymbolCheck::Found : SymbolCheck::NotFound;
}

SymbolCheck check_fortify(const ElfFile& elf) {
    if (!is_loadable(elf)) return SymbolCheck::NotApplicable;
    if (elf.symbols.empty()) return SymbolCheck::Unknown;
    // With shared libraries, a libc call is an import; a definition only means
    // the file provides that function. A static binary has no imports.
    const bool imports_only = elf.dynamic_value(kDtNeeded).has_value();
    bool fortifiable = false;
    for (const Symbol& s : elf.symbols) {
        if (imports_only && !s.undefined) continue;
        if (is_fortified_name(s.name)) return SymbolCheck::Found;
        fortifiable = fortifiable || std::find(kFortifiable.begin(), kFortifiable.end(), s.name) !=
                                         kFortifiable.end();
    }
    return fortifiable ? SymbolCheck::NotFound : SymbolCheck::NothingToProtect;
}

SearchPath check_search_path(const std::optional<std::string>& path) {
    // glibc ignores an empty string, but not an empty entry within a list.
    if (!path || path->empty()) return SearchPath::NotSet;
    std::size_t start = 0;
    while (true) {
        const std::size_t colon = path->find(':', start);
        if (is_risky_entry(path->substr(start, colon - start))) return SearchPath::Risky;
        if (colon == std::string::npos) return SearchPath::Set;
        start = colon + 1;
    }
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

const char* to_string(Relro r) {
    switch (r) {
        case Relro::Full: return "full";
        case Relro::Partial: return "partial (no bind-now)";
        case Relro::None: return "no";
        case Relro::NotApplicable: return "n/a";
    }
    return "?";
}

const char* to_string(SymbolCheck s) {
    switch (s) {
        case SymbolCheck::Found: return "yes";
        case SymbolCheck::NotFound: return "not found";
        case SymbolCheck::NothingToProtect: return "n/a (no fortifiable calls)";
        case SymbolCheck::Unknown: return "unknown (no symbol names)";
        case SymbolCheck::NotApplicable: return "n/a";
    }
    return "?";
}

bool is_weak(Pie p) { return p == Pie::No; }
bool is_weak(Nx n) { return n == Nx::Disabled || n == Nx::Missing; }
bool is_weak(Relro r) { return r == Relro::Partial || r == Relro::None; }
bool is_weak(SymbolCheck s) { return s == SymbolCheck::NotFound || s == SymbolCheck::Unknown; }
bool is_weak(SearchPath s) { return s == SearchPath::Risky; }

}  // namespace elfward
