#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace elfward {

// The ELF constants Elfward uses. Defined here because macOS has no <elf.h>.
constexpr std::uint16_t kTypeRel = 1;
constexpr std::uint16_t kTypeExec = 2;
constexpr std::uint16_t kTypeDyn = 3;
constexpr std::uint16_t kTypeCore = 4;

constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kPtGnuStack = 0x6474e551;

constexpr std::uint32_t kFlagExec = 1;  // PF_X

constexpr std::int64_t kDtNull = 0;
constexpr std::int64_t kDtFlags1 = 0x6ffffffb;
constexpr std::uint64_t kDf1Pie = 0x08000000;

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

struct ElfFile {
    std::uint16_t type = 0;
    std::uint16_t machine = 0;
    std::uint64_t entry = 0;
    std::vector<ProgramHeader> segments;
    std::vector<DynamicEntry> dynamic;  // up to, not including, DT_NULL

    bool has_segment(std::uint32_t segment_type) const;
};

// Parses the header, program headers and dynamic section. Never reads outside
// [data, data + size); throws ParseError if the file asks it to.
ElfFile parse_elf(const std::uint8_t* data, std::size_t size);

// Reads a regular file into memory and parses it.
ElfFile parse_elf_file(const std::string& path);

}  // namespace elfward
