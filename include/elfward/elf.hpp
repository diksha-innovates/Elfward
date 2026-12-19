#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace elfward {

// The ELF constants Elfward uses. Defined here because macOS has no <elf.h>.
constexpr std::uint16_t kTypeRel = 1;
constexpr std::uint16_t kTypeExec = 2;
constexpr std::uint16_t kTypeDyn = 3;
constexpr std::uint16_t kTypeCore = 4;

constexpr std::uint32_t kPtLoad = 1;
constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kPtGnuStack = 0x6474e551;
constexpr std::uint32_t kPtGnuRelro = 0x6474e552;

constexpr std::uint32_t kFlagExec = 1;  // PF_X

constexpr std::int64_t kDtNull = 0;
constexpr std::int64_t kDtNeeded = 1;
constexpr std::int64_t kDtStrtab = 5;
constexpr std::int64_t kDtStrsz = 10;
constexpr std::int64_t kDtRpath = 15;
constexpr std::int64_t kDtBindNow = 24;
constexpr std::int64_t kDtRunpath = 29;
constexpr std::int64_t kDtFlags = 30;
constexpr std::int64_t kDtFlags1 = 0x6ffffffb;
constexpr std::uint64_t kDfBindNow = 0x8;
constexpr std::uint64_t kDf1Now = 0x1;
constexpr std::uint64_t kDf1Pie = 0x08000000;

constexpr std::uint32_t kShtSymtab = 2;
constexpr std::uint32_t kShtStrtab = 3;
constexpr std::uint32_t kShtDynsym = 11;

// Thrown for anything that is not a well-formed little-endian ELF64 file.
struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct ProgramHeader {
    std::uint32_t type = 0;
    std::uint32_t flags = 0;
    std::uint64_t offset = 0;
    std::uint64_t vaddr = 0;
    std::uint64_t filesz = 0;
    std::uint64_t memsz = 0;
};

struct DynamicEntry {
    std::int64_t tag = 0;
    std::uint64_t value = 0;
};

struct Symbol {
    std::string name;        // without any "@VERSION" suffix
    bool undefined = false;  // imported from another file
};

struct ElfFile {
    std::uint16_t type = 0;
    std::uint16_t machine = 0;
    std::uint64_t entry = 0;
    std::vector<ProgramHeader> segments;
    std::vector<DynamicEntry> dynamic;  // up to, not including, DT_NULL
    std::vector<Symbol> symbols;        // .symtab and .dynsym, see read_symbols()
    std::optional<std::string> rpath;
    std::optional<std::string> runpath;

    bool has_segment(std::uint32_t segment_type) const;
    // The value of the last entry with this tag, which is the one loaders use.
    std::optional<std::uint64_t> dynamic_value(std::int64_t tag) const;
};

// Parses the header, program headers, dynamic section and symbol tables. Never
// reads outside [data, data + size); throws ParseError if the file asks it to.
ElfFile parse_elf(const std::uint8_t* data, std::size_t size);

// Reads a regular file into memory and parses it.
ElfFile parse_elf_file(const std::string& path);

}  // namespace elfward
