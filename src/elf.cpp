#include "elfward/elf.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <utility>

namespace elfward {
namespace {

constexpr std::size_t kEhdrSize = 64;
constexpr std::size_t kPhdrSize = 56;
constexpr std::size_t kDynSize = 16;
constexpr std::size_t kShdrSize = 64;
constexpr std::size_t kSymSize = 24;
constexpr std::uint8_t kSymTypeFile = 4;    // STT_FILE: names a source file
constexpr std::size_t kMaxSymbolName = 64;  // longer names are skipped
constexpr std::uint16_t kPnXnum = 0xffff;  // real count is stored elsewhere

// The only code that touches the input bytes. Values are assembled byte by
// byte, so alignment and host endianness do not matter.
class Reader {
public:
    Reader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

    std::size_t size() const { return size_; }

    // Written as a subtraction so a huge offset or length cannot wrap around.
    void require(std::uint64_t offset, std::uint64_t length, const char* what) const {
        if (offset > size_ || length > size_ - offset) {
            throw ParseError(std::string(what) + " extends past the end of the file");
        }
    }

    std::uint8_t u8(std::uint64_t offset) const {
        return static_cast<std::uint8_t>(little_endian(offset, 1));
    }
    std::uint16_t u16(std::uint64_t offset) const {
        return static_cast<std::uint16_t>(little_endian(offset, 2));
    }
    std::uint32_t u32(std::uint64_t offset) const {
        return static_cast<std::uint32_t>(little_endian(offset, 4));
    }
    std::uint64_t u64(std::uint64_t offset) const { return little_endian(offset, 8); }

private:
    std::uint64_t little_endian(std::uint64_t offset, unsigned width) const {
        require(offset, width, "field");
        std::uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) {
            value |= static_cast<std::uint64_t>(data_[offset + i]) << (8 * i);
        }
        return value;
    }

    const std::uint8_t* data_;
    std::size_t size_;
};

void check_ident(const Reader& r) {
    if (r.size() < 4 || r.u8(0) != 0x7f || r.u8(1) != 'E' || r.u8(2) != 'L' || r.u8(3) != 'F') {
        throw ParseError("not an ELF file");
    }
    r.require(0, 16, "ELF identification");
    if (r.u8(4) != 2) throw ParseError("not a 64-bit ELF file");
    if (r.u8(5) != 1) throw ParseError("not a little-endian ELF file");
    if (r.u8(6) != 1) throw ParseError("unknown ELF version");
}

std::vector<ProgramHeader> read_segments(const Reader& r) {
    const std::uint64_t phoff = r.u64(32);
    const std::uint16_t phentsize = r.u16(54);
    const std::uint16_t phnum = r.u16(56);

    std::vector<ProgramHeader> out;
    if (phnum == 0) return out;
    if (phnum == kPnXnum) throw ParseError("extended program header count is not supported");
    if (phentsize != kPhdrSize) throw ParseError("unexpected program header entry size");
    r.require(phoff, std::uint64_t{phnum} * kPhdrSize, "program header table");

    out.reserve(phnum);
    for (std::uint64_t i = 0; i < phnum; ++i) {
        const std::uint64_t at = phoff + i * kPhdrSize;
        ProgramHeader ph;
        ph.type = r.u32(at);
        ph.flags = r.u32(at + 4);
        ph.offset = r.u64(at + 8);
        ph.vaddr = r.u64(at + 16);
        ph.filesz = r.u64(at + 32);
        ph.memsz = r.u64(at + 40);
        out.push_back(ph);
    }
    return out;
}

std::vector<DynamicEntry> read_dynamic(const Reader& r, const ProgramHeader& ph) {
    r.require(ph.offset, ph.filesz, "dynamic section");
    std::vector<DynamicEntry> out;
    for (std::uint64_t i = 0; i < ph.filesz / kDynSize; ++i) {
        const std::uint64_t at = ph.offset + i * kDynSize;
        const DynamicEntry entry{static_cast<std::int64_t>(r.u64(at)), r.u64(at + 8)};
        if (entry.tag == kDtNull) return out;
        out.push_back(entry);
    }
    throw ParseError("dynamic section has no DT_NULL terminator");
}

// A string table's place in the file. Only built from a range that was checked.
struct StringTable {
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
};

// Reads the NUL-terminated string at `index`. Stops early, returning nullopt,
// once the string is longer than `max_length`.
std::optional<std::string> read_string(const Reader& r, const StringTable& table,
                                       std::uint64_t index, std::uint64_t max_length) {
    std::string out;
    for (std::uint64_t i = index; i < table.size; ++i) {
        const char c = static_cast<char>(r.u8(table.offset + i));
        if (c == '\0') return out;
        if (out.size() == max_length) return std::nullopt;
        out += c;
    }
    throw ParseError("string extends past the end of its table");
}

struct SectionHeader {
    std::uint32_t type = 0;
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
    std::uint32_t link = 0;
    std::uint64_t entsize = 0;
};

std::vector<SectionHeader> read_sections(const Reader& r) {
    const std::uint64_t shoff = r.u64(40);
    std::vector<SectionHeader> out;
    if (shoff == 0) return out;
    if (r.u16(58) != kShdrSize) throw ParseError("unexpected section header entry size");

    // A count too large for the header is stored in the first section's size.
    r.require(shoff, kShdrSize, "section header table");
    std::uint64_t count = r.u16(60);
    if (count == 0) count = r.u64(shoff + 32);
    if (count > r.size() / kShdrSize) {
        throw ParseError("section header table extends past the end of the file");
    }
    r.require(shoff, count * kShdrSize, "section header table");

    out.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0; i < count; ++i) {
        const std::uint64_t at = shoff + i * kShdrSize;
        SectionHeader sh;
        sh.type = r.u32(at + 4);
        sh.offset = r.u64(at + 24);
        sh.size = r.u64(at + 32);
        sh.link = r.u32(at + 40);
        sh.entsize = r.u64(at + 56);
        out.push_back(sh);
    }
    return out;
}

// Symbols may share one string, so a small file can describe a huge amount of
// text. Skipping long names keeps the work proportional to the file size, and
// the names the checks look for are all short.
void read_symbols(const Reader& r, const std::vector<SectionHeader>& sections,
                  const SectionHeader& table, std::vector<Symbol>& out) {
    if (table.entsize != kSymSize) throw ParseError("unexpected symbol table entry size");
    r.require(table.offset, table.size, "symbol table");
    if (table.link >= sections.size() || sections[table.link].type != kShtStrtab) {
        throw ParseError("symbol table has no string table");
    }
    const StringTable names{sections[table.link].offset, sections[table.link].size};
    r.require(names.offset, names.size, "symbol string table");

    for (std::uint64_t i = 0; i < table.size / kSymSize; ++i) {
        const std::uint64_t at = table.offset + i * kSymSize;
        const std::uint32_t name_index = r.u32(at);
        if (name_index == 0 || (r.u8(at + 4) & 0xf) == kSymTypeFile) continue;
        std::optional<std::string> name = read_string(r, names, name_index, kMaxSymbolName);
        if (!name) continue;
        name->resize(std::min(name->find('@'), name->size()));
        if (!name->empty()) out.push_back({std::move(*name), r.u16(at + 6) == 0});
    }
}

// The dynamic section gives its string table as a memory address. This finds
// the file bytes that PT_LOAD maps there.
StringTable dynamic_strings(const Reader& r, const ElfFile& elf) {
    const auto address = elf.dynamic_value(kDtStrtab);
    const auto size = elf.dynamic_value(kDtStrsz);
    if (!address || !size) throw ParseError("dynamic section has no string table");
    for (const ProgramHeader& ph : elf.segments) {
        if (ph.type != kPtLoad || *address < ph.vaddr) continue;
        const std::uint64_t delta = *address - ph.vaddr;
        if (delta >= ph.filesz) continue;
        if (*size > ph.filesz - delta) break;
        r.require(ph.offset, ph.filesz, "loadable segment");
        return {ph.offset + delta, *size};
    }
    throw ParseError("dynamic string table is not inside a loadable segment");
}

std::optional<std::string> read_dynamic_string(const Reader& r, const ElfFile& elf,
                                               std::int64_t tag) {
    const auto index = elf.dynamic_value(tag);
    if (!index) return std::nullopt;
    return read_string(r, dynamic_strings(r, elf), *index, r.size());
}

}  // namespace

bool ElfFile::has_segment(std::uint32_t segment_type) const {
    return std::any_of(segments.begin(), segments.end(),
                       [&](const ProgramHeader& ph) { return ph.type == segment_type; });
}

std::optional<std::uint64_t> ElfFile::dynamic_value(std::int64_t tag) const {
    const auto it = std::find_if(dynamic.rbegin(), dynamic.rend(),
                                 [&](const DynamicEntry& d) { return d.tag == tag; });
    if (it == dynamic.rend()) return std::nullopt;
    return it->value;
}

ElfFile parse_elf(const std::uint8_t* data, std::size_t size) {
    const Reader r(data, size);
    check_ident(r);
    r.require(0, kEhdrSize, "ELF header");

    ElfFile elf;
    elf.type = r.u16(16);
    elf.machine = r.u16(18);
    elf.entry = r.u64(24);
    elf.segments = read_segments(r);

    bool seen_dynamic = false;
    for (const ProgramHeader& ph : elf.segments) {
        if (ph.type != kPtDynamic) continue;
        if (seen_dynamic) throw ParseError("more than one dynamic segment");
        seen_dynamic = true;
        elf.dynamic = read_dynamic(r, ph);
    }
    elf.rpath = read_dynamic_string(r, elf, kDtRpath);
    elf.runpath = read_dynamic_string(r, elf, kDtRunpath);

    const std::vector<SectionHeader> sections = read_sections(r);
    bool seen_symtab = false;
    bool seen_dynsym = false;
    for (const SectionHeader& sh : sections) {
        if (sh.type != kShtSymtab && sh.type != kShtDynsym) continue;
        bool& seen = sh.type == kShtSymtab ? seen_symtab : seen_dynsym;
        if (seen) throw ParseError("more than one symbol table of the same type");
        seen = true;
        read_symbols(r, sections, sh, elf.symbols);
    }
    return elf;
}

ElfFile parse_elf_file(const std::string& path) {
    std::error_code ec;
    // Opening a FIFO would block and reading a directory is meaningless.
    if (!std::filesystem::is_regular_file(path, ec)) throw ParseError("not a regular file");
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    std::ifstream in(path, std::ios::binary);
    if (ec || !in) throw ParseError("cannot open file");

    // Check the magic first so a large non-ELF file is not read into memory.
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(std::min<std::uintmax_t>(size, 16)));
    const auto fill = [&](std::size_t from) {
        const auto want = static_cast<std::streamsize>(bytes.size() - from);
        in.read(reinterpret_cast<char*>(bytes.data()) + from, want);
        if (in.gcount() != want) throw ParseError("cannot read file");
    };
    fill(0);
    check_ident(Reader(bytes.data(), bytes.size()));
    const std::size_t have = bytes.size();
    bytes.resize(static_cast<std::size_t>(size));
    fill(have);
    return parse_elf(bytes.data(), bytes.size());
}

}  // namespace elfward
