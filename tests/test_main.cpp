// Minimal dependency-free test runner. Every ELF file used here is built in
// memory, so the suite runs the same on macOS and Linux.

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "elfward/checks.hpp"
#include "elfward/elf.hpp"

namespace fs = std::filesystem;
using namespace elfward;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        ++g_checks;                                                                    \
        if (!(cond)) {                                                                 \
            ++g_failures;                                                              \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; \
        }                                                                              \
    } while (0)

// ---- synthetic ELF builder --------------------------------------------------
using Bytes = std::vector<std::uint8_t>;

static void put(Bytes& b, std::size_t at, std::uint64_t value, unsigned width) {
    if (b.size() < at + width) b.resize(at + width);
    for (unsigned i = 0; i < width; ++i) b[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

// Layout: 64-byte header, program headers, then the dynamic entries.
static Bytes make_elf(std::uint16_t type, std::vector<ProgramHeader> segments,
                      const std::vector<DynamicEntry>& dynamic = {}) {
    const std::size_t dyn_at = 64 + 56 * (segments.size() + (dynamic.empty() ? 0 : 1));
    if (!dynamic.empty()) {
        ProgramHeader ph;
        ph.type = kPtDynamic;
        ph.flags = 6;
        ph.offset = dyn_at;
        ph.vaddr = 0x3000;
        ph.filesz = ph.memsz = dynamic.size() * 16;
        segments.push_back(ph);
    }
    Bytes b{0x7f, 'E', 'L', 'F', 2, 1, 1};
    put(b, 16, type, 2);
    put(b, 18, 62, 2);  // EM_X86_64
    put(b, 20, 1, 4);
    put(b, 24, 0x1040, 8);
    put(b, 32, 64, 8);  // e_phoff
    put(b, 52, 64, 2);
    put(b, 54, 56, 2);
    put(b, 56, segments.size(), 2);
    put(b, 62, 0, 2);
    for (std::size_t i = 0; i < segments.size(); ++i) {
        const std::size_t at = 64 + i * 56;
        put(b, at, segments[i].type, 4);
        put(b, at + 4, segments[i].flags, 4);
        put(b, at + 8, segments[i].offset, 8);
        put(b, at + 16, segments[i].vaddr, 8);
        put(b, at + 32, segments[i].filesz, 8);
        put(b, at + 40, segments[i].memsz, 8);
        put(b, at + 48, 8, 8);
    }
    for (std::size_t i = 0; i < dynamic.size(); ++i) {
        put(b, dyn_at + i * 16, static_cast<std::uint64_t>(dynamic[i].tag), 8);
        put(b, dyn_at + i * 16 + 8, dynamic[i].value, 8);
    }
    return b;
}

static ProgramHeader segment(std::uint32_t type, std::uint32_t flags) {
    ProgramHeader ph;
    ph.type = type;
    ph.flags = flags;
    return ph;
}

// Adds dynamic entries plus the string table they index, mapped by a PT_LOAD.
static Bytes make_elf_with_strings(std::vector<ProgramHeader> segments,
                                   std::vector<DynamicEntry> dynamic, const std::string& strings) {
    dynamic.push_back({kDtStrtab, 0x5010});
    dynamic.push_back({kDtStrsz, strings.size()});
    dynamic.push_back({kDtNull, 0});
    ProgramHeader load = segment(kPtLoad, 4);
    const std::size_t at = 64 + 56 * (segments.size() + 2) + 16 * dynamic.size();
    load.offset = at - 0x10;  // the table starts 0x10 bytes into the segment
    load.vaddr = 0x5000;
    load.filesz = load.memsz = strings.size() + 0x10;
    segments.push_back(load);
    Bytes b = make_elf(kTypeDyn, segments, dynamic);
    b.insert(b.end(), strings.begin(), strings.end());
    return b;
}

static Bytes with_path(std::int64_t tag, const std::string& path) {
    return make_elf_with_strings({}, {{tag, 1}}, '\0' + path + '\0');
}

// Appends names, symbols, then three section headers: null, symbols, strings.
static Bytes with_symbols(Bytes b, const std::vector<Symbol>& symbols,
                          std::uint32_t type = kShtDynsym) {
    const std::size_t names_at = b.size();
    b.push_back(0);
    std::vector<std::size_t> indexes;
    for (const Symbol& s : symbols) {
        indexes.push_back(b.size() - names_at);
        b.insert(b.end(), s.name.begin(), s.name.end());
        b.push_back(0);
    }
    const std::size_t syms_at = b.size();
    b.resize(syms_at + 24 * (symbols.size() + 1));
    for (std::size_t i = 0; i < symbols.size(); ++i) {
        const std::size_t at = syms_at + 24 * (i + 1);
        put(b, at, indexes[i], 4);
        put(b, at + 4, 0x12, 1);  // global function
        put(b, at + 6, symbols[i].undefined ? 0 : 1, 2);
    }
    const std::size_t table_at = b.size();
    b.resize(table_at + 3 * 64);
    put(b, table_at + 64 + 4, type, 4);
    put(b, table_at + 64 + 24, syms_at, 8);
    put(b, table_at + 64 + 32, table_at - syms_at, 8);
    put(b, table_at + 64 + 40, 2, 4);
    put(b, table_at + 64 + 56, 24, 8);
    put(b, table_at + 128 + 4, kShtStrtab, 4);
    put(b, table_at + 128 + 24, names_at, 8);
    put(b, table_at + 128 + 32, syms_at - names_at, 8);
    put(b, 40, table_at, 8);  // e_shoff
    put(b, 58, 64, 2);
    put(b, 60, 3, 2);
    return b;
}

static Bytes hardened_pie() {
    const std::string strings = std::string("\0libc.so.6\0$ORIGIN/../lib\0", 27);
    return with_symbols(
        make_elf_with_strings(
            {segment(kPtInterp, 4), segment(kPtGnuStack, 6), segment(kPtGnuRelro, 4)},
            {{kDtNeeded, 1},
             {kDtRunpath, 11},
             {kDtFlags, kDfBindNow},
             {kDtFlags1, kDf1Pie | kDf1Now}},
            strings),
        {{"__stack_chk_fail", true}, {"__memcpy_chk", true}});
}

static ElfFile parse(const Bytes& b) { return parse_elf(b.data(), b.size()); }

// Returns the parse error, or "" if parsing succeeded.
static std::string error_of(const Bytes& b) {
    try {
        parse(b);
    } catch (const ParseError& e) {
        return e.what();
    }
    return "";
}

static bool fails_with(const Bytes& b, const std::string& text) {
    return error_of(b).find(text) != std::string::npos;
}

// ---- parser -----------------------------------------------------------------
static void test_parses_fields() {
    ProgramHeader load;
    load.type = 1;
    load.flags = 5;
    load.offset = 0x1122334455667788;  // not read, so it may point anywhere
    load.vaddr = 0x400000;
    load.filesz = 0x10;
    load.memsz = 0x20;
    const ElfFile elf = parse(make_elf(kTypeExec, {load}, {{1, 42}, {-5, 7}, {kDtNull, 0}}));
    CHECK(elf.type == kTypeExec);
    CHECK(elf.machine == 62);
    CHECK(elf.entry == 0x1040);
    CHECK(elf.segments.size() == 2);
    CHECK(elf.segments[0].type == 1);
    CHECK(elf.segments[0].flags == 5);
    CHECK(elf.segments[0].offset == 0x1122334455667788);
    CHECK(elf.segments[0].vaddr == 0x400000);
    CHECK(elf.segments[0].filesz == 0x10);
    CHECK(elf.segments[0].memsz == 0x20);
    CHECK(elf.dynamic.size() == 2);
    CHECK(elf.dynamic[0].tag == 1 && elf.dynamic[0].value == 42);
    CHECK(elf.dynamic[1].tag == -5 && elf.dynamic[1].value == 7);
}

static void test_dynamic_stops_at_null() {
    const ElfFile elf =
        parse(make_elf(kTypeDyn, {}, {{1, 1}, {kDtNull, 0}, {kDtFlags1, kDf1Pie}}));
    CHECK(elf.dynamic.size() == 1);
    CHECK(check_pie(elf) == Pie::SharedLibrary);
}

static void test_rejects_bad_ident() {
    CHECK(fails_with({}, "not an ELF"));
    CHECK(fails_with({'#', '!', '/', 'b', 'i', 'n'}, "not an ELF"));
    Bytes b = hardened_pie();
    b[4] = 1;
    CHECK(fails_with(b, "64-bit"));
    b = hardened_pie();
    b[5] = 2;
    CHECK(fails_with(b, "little-endian"));
    b = hardened_pie();
    b[6] = 0;
    CHECK(fails_with(b, "version"));
}

static void test_rejects_bad_program_header_table() {
    Bytes b = hardened_pie();
    put(b, 54, 55, 2);
    CHECK(fails_with(b, "entry size"));
    b = hardened_pie();
    put(b, 56, 0xffff, 2);
    CHECK(fails_with(b, "extended"));
    b = hardened_pie();
    put(b, 56, 0xfffe, 2);
    CHECK(fails_with(b, "program header table"));
    b = hardened_pie();
    put(b, 32, ~std::uint64_t{0} - 8, 8);  // offset + size would wrap around
    CHECK(fails_with(b, "program header table"));
}

static void test_rejects_bad_dynamic() {
    const std::size_t dyn_ph = 64 + 4 * 56;
    Bytes b = hardened_pie();
    put(b, dyn_ph + 8, ~std::uint64_t{0} - 8, 8);
    CHECK(fails_with(b, "dynamic section extends"));
    b = hardened_pie();
    put(b, dyn_ph + 32, ~std::uint64_t{0}, 8);
    CHECK(fails_with(b, "dynamic section extends"));
    CHECK(fails_with(make_elf(kTypeDyn, {}, {{1, 1}}), "DT_NULL"));
    CHECK(fails_with(make_elf(kTypeDyn, {segment(kPtDynamic, 6)}, {{kDtNull, 0}}), "DT_NULL"));
    // Two well-formed dynamic segments: point the first at the second's data.
    b = make_elf(kTypeDyn, {segment(kPtDynamic, 6)}, {{kDtNull, 0}});
    put(b, 64 + 8, 64 + 2 * 56, 8);
    put(b, 64 + 32, 16, 8);
    CHECK(fails_with(b, "more than one"));
}

static void test_rejects_bad_sections() {
    const Bytes good = with_symbols(make_elf(kTypeDyn, {}), {{"a", true}});
    const std::size_t table = good.size() - 3 * 64;
    const auto patched = [&](std::size_t at, std::uint64_t value, unsigned width) {
        Bytes b = good;
        put(b, at, value, width);
        return b;
    };
    const std::uint64_t huge = ~std::uint64_t{0} - 8;
    CHECK(error_of(good).empty());
    CHECK(fails_with(patched(58, 63, 2), "section header entry size"));
    CHECK(fails_with(patched(40, huge, 8), "section header table"));
    CHECK(fails_with(patched(60, 4, 2), "section header table"));
    CHECK(fails_with(patched(table + 64 + 56, 0, 8), "symbol table entry size"));
    CHECK(fails_with(patched(table + 64 + 24, huge, 8), "symbol table extends"));
    CHECK(fails_with(patched(table + 64 + 40, 3, 4), "no string table"));
    CHECK(fails_with(patched(table + 64 + 40, 1, 4), "no string table"));
    CHECK(fails_with(patched(table + 128 + 32, huge, 8), "symbol string table"));
    CHECK(fails_with(patched(table + 128 + 32, 2, 8), "string extends"));  // cuts the NUL off
    CHECK(fails_with(patched(table - 24, 0xffffffff, 4), "string extends"));
    CHECK(fails_with(patched(table + 4, kShtDynsym, 4), "entry size"));

    // Extended numbering: e_shnum is 0 and section 0 holds the count.
    Bytes b = patched(60, 0, 2);
    put(b, table + 32, 3, 8);
    CHECK(parse(b).symbols.size() == 1);
    put(b, table + 32, (std::uint64_t{1} << 58) + 3, 8);  // count * 64 would wrap around
    CHECK(fails_with(b, "section header table"));

    // Turn the null section into a copy of the symbol table's header.
    b = good;
    for (std::size_t i = 0; i < 64; ++i) b[table + i] = b[table + 64 + i];
    CHECK(fails_with(b, "more than one symbol table"));
}

static void test_reads_symbols() {
    const std::string longest(64, 'x');
    const Bytes b = with_symbols(
        make_elf(kTypeDyn, {}),
        {{"used@@GLIBC_2.4", true}, {"own", false}, {longest, false}, {longest + "x", false}});
    const ElfFile elf = parse(b);
    CHECK(elf.symbols.size() == 3);
    CHECK(elf.symbols[0].name == "used" && elf.symbols[0].undefined);
    CHECK(elf.symbols[1].name == "own" && !elf.symbols[1].undefined);
    CHECK(elf.symbols[2].name == longest);
    // A source file name (STT_FILE) is not a symbol the program uses.
    Bytes file = with_symbols(make_elf(kTypeDyn, {}), {{"__stack_chk_fail", false}});
    put(file, file.size() - 3 * 64 - 24 + 4, 4, 1);
    CHECK(parse(file).symbols.empty());
}

static void test_reads_search_paths() {
    const ElfFile elf = parse(with_path(kDtRunpath, "/opt/app/lib"));
    CHECK(elf.runpath == std::string("/opt/app/lib"));
    CHECK(!elf.rpath);
    CHECK(parse(with_path(kDtRpath, "lib")).rpath == std::string("lib"));

    CHECK(fails_with(make_elf(kTypeDyn, {}, {{kDtRpath, 1}, {kDtNull, 0}}), "no string table"));
    const std::size_t load_ph = 64;
    const std::size_t dyn = 64 + 2 * 56;
    const std::uint64_t huge = ~std::uint64_t{0} - 8;
    const auto patched = [&](std::size_t at, std::uint64_t value) {
        Bytes b = with_path(kDtRpath, "lib");
        put(b, at, value, 8);
        return b;
    };
    CHECK(fails_with(patched(dyn + 8, huge), "string extends"));
    CHECK(fails_with(patched(dyn + 16 + 8, 0x4fff), "not inside"));
    CHECK(fails_with(patched(dyn + 16 + 8, 0x5015), "not inside"));
    CHECK(fails_with(patched(dyn + 32 + 8, 6), "not inside"));
    CHECK(fails_with(patched(dyn + 32 + 8, 4), "string extends"));  // cuts the NUL off
    CHECK(fails_with(patched(load_ph + 8, huge), "loadable segment"));
}

// Each prefix is its own exact-size allocation, so AddressSanitizer would
// catch a read even one byte past the end.
static void test_every_truncation_is_rejected() {
    const Bytes full = hardened_pie();
    CHECK(error_of(full).empty());
    bool all_rejected = true;
    for (std::size_t n = 0; n < full.size(); ++n) {
        const Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        all_rejected = all_rejected && !error_of(cut).empty();
    }
    CHECK(all_rejected);
}

// Any corrupted byte must give a result or a ParseError, never anything else.
static void test_single_byte_corruption() {
    const Bytes full = hardened_pie();
    std::size_t outcomes = 0;
    for (std::size_t i = 0; i < full.size(); ++i) {
        for (int v = 0; v < 256; ++v) {
            Bytes b = full;
            b[i] = static_cast<std::uint8_t>(v);
            try {
                const ElfFile elf = parse(b);
                check_pie(elf);
                check_nx(elf);
                check_relro(elf);
                check_canary(elf);
                check_fortify(elf);
                check_search_path(elf.rpath);
                check_search_path(elf.runpath);
            } catch (const ParseError&) {
            }
            ++outcomes;
        }
    }
    CHECK(outcomes == full.size() * 256);
}

// ---- checks -----------------------------------------------------------------
static void test_pie() {
    CHECK(check_pie(parse(hardened_pie())) == Pie::Yes);
    CHECK(check_pie(parse(make_elf(kTypeExec, {segment(kPtInterp, 4)}))) == Pie::No);
    // Older linkers: no DF_1_PIE, only an interpreter.
    CHECK(check_pie(parse(make_elf(kTypeDyn, {segment(kPtInterp, 4)}))) == Pie::Yes);
    // static-pie: DF_1_PIE, no interpreter.
    CHECK(check_pie(parse(make_elf(kTypeDyn, {}, {{kDtFlags1, kDf1Pie | 1}, {kDtNull, 0}}))) ==
          Pie::Yes);
    // Shared library with other DT_FLAGS_1 bits set (DF_1_NOW).
    CHECK(check_pie(parse(make_elf(kTypeDyn, {}, {{kDtFlags1, 1}, {kDtNull, 0}}))) ==
          Pie::SharedLibrary);
    CHECK(check_pie(parse(make_elf(kTypeRel, {}))) == Pie::NotApplicable);
    CHECK(is_weak(Pie::No));
    CHECK(!is_weak(Pie::Yes) && !is_weak(Pie::SharedLibrary) && !is_weak(Pie::NotApplicable));
}

static void test_nx() {
    CHECK(check_nx(parse(make_elf(kTypeExec, {segment(kPtGnuStack, 6)}))) == Nx::Enabled);
    CHECK(check_nx(parse(make_elf(kTypeExec, {segment(kPtGnuStack, 7)}))) == Nx::Disabled);
    CHECK(check_nx(parse(make_elf(kTypeExec, {segment(1, 5)}))) == Nx::Missing);
    CHECK(check_nx(parse(make_elf(kTypeCore, {}))) == Nx::NotApplicable);
    // Conflicting entries: report the weaker one, in either order.
    CHECK(check_nx(parse(make_elf(
              kTypeDyn, {segment(kPtGnuStack, 7), segment(kPtGnuStack, 6)}))) == Nx::Disabled);
    CHECK(check_nx(parse(make_elf(
              kTypeDyn, {segment(kPtGnuStack, 6), segment(kPtGnuStack, 7)}))) == Nx::Disabled);
    CHECK(is_weak(Nx::Disabled) && is_weak(Nx::Missing));
    CHECK(!is_weak(Nx::Enabled) && !is_weak(Nx::NotApplicable));
}

static void test_relro() {
    const auto relro = [](const std::vector<DynamicEntry>& dynamic) {
        return check_relro(parse(make_elf(kTypeDyn, {segment(kPtGnuRelro, 4)}, dynamic)));
    };
    CHECK(relro({}) == Relro::Partial);
    CHECK(relro({{kDtFlags, 4}, {kDtFlags1, kDf1Pie}, {kDtNull, 0}}) == Relro::Partial);
    CHECK(relro({{kDtBindNow, 0}, {kDtNull, 0}}) == Relro::Full);
    CHECK(relro({{kDtFlags, kDfBindNow | 4}, {kDtNull, 0}}) == Relro::Full);
    CHECK(relro({{kDtFlags1, kDf1Now}, {kDtNull, 0}}) == Relro::Full);
    // Bind-now without the segment leaves the GOT writable.
    CHECK(check_relro(parse(make_elf(kTypeDyn, {}, {{kDtBindNow, 0}, {kDtNull, 0}}))) ==
          Relro::None);
    CHECK(check_relro(parse(make_elf(kTypeRel, {}))) == Relro::NotApplicable);
    CHECK(is_weak(Relro::None) && is_weak(Relro::Partial));
    CHECK(!is_weak(Relro::Full) && !is_weak(Relro::NotApplicable));
}

static void test_canary() {
    const auto canary = [](const std::vector<Symbol>& symbols, std::uint32_t type) {
        return check_canary(parse(with_symbols(make_elf(kTypeExec, {}), symbols, type)));
    };
    CHECK(canary({{"main", false}, {"__stack_chk_fail", true}}, kShtDynsym) == SymbolCheck::Found);
    CHECK(canary({{"__stack_chk_fail@GLIBC_2.4", true}}, kShtSymtab) == SymbolCheck::Found);
    CHECK(canary({{"__stack_chk_fail", false}}, kShtSymtab) == SymbolCheck::Found);  // static
    CHECK(canary({{"my__stack_chk_fail", false}, {"puts", true}}, kShtDynsym) ==
          SymbolCheck::NotFound);
    CHECK(canary({}, kShtDynsym) == SymbolCheck::Unknown);
    CHECK(check_canary(parse(make_elf(kTypeExec, {}))) == SymbolCheck::Unknown);
    CHECK(check_canary(parse(make_elf(kTypeRel, {}))) == SymbolCheck::NotApplicable);
    CHECK(is_weak(SymbolCheck::NotFound) && is_weak(SymbolCheck::Unknown));
    CHECK(!is_weak(SymbolCheck::Found) && !is_weak(SymbolCheck::NothingToProtect) &&
          !is_weak(SymbolCheck::NotApplicable));
}

static void test_fortify() {
    const auto fortify = [](const std::vector<Symbol>& symbols, bool dynamic) {
        const std::vector<DynamicEntry> needed = {{kDtNeeded, 1}, {kDtNull, 0}};
        return check_fortify(parse(with_symbols(
            make_elf(kTypeExec, {}, dynamic ? needed : std::vector<DynamicEntry>{}), symbols)));
    };
    CHECK(fortify({{"memcpy", true}, {"__printf_chk", true}}, true) == SymbolCheck::Found);
    CHECK(fortify({{"memcpy", true}}, true) == SymbolCheck::NotFound);
    CHECK(fortify({{"malloc", true}, {"__stack_chk_fail", true}}, true) ==
          SymbolCheck::NothingToProtect);
    CHECK(fortify({{"my_chk", true}, {"___chk", true}}, true) == SymbolCheck::NothingToProtect);
    // Defining a checked function is not the same as calling one...
    CHECK(fortify({{"__memcpy_chk", false}, {"read", true}}, true) == SymbolCheck::NotFound);
    // ...but in a static binary every function is defined.
    CHECK(fortify({{"__memcpy_chk", false}}, false) == SymbolCheck::Found);
    CHECK(check_fortify(parse(make_elf(kTypeExec, {}))) == SymbolCheck::Unknown);
    CHECK(check_fortify(parse(make_elf(kTypeRel, {}))) == SymbolCheck::NotApplicable);
}

static void test_search_path() {
    CHECK(check_search_path(std::nullopt) == SearchPath::NotSet);
    CHECK(check_search_path("") == SearchPath::NotSet);
    for (const char* ok : {"/usr/lib", "/opt/a:/opt/b", "$ORIGIN", "$ORIGIN/../lib",
                           "${ORIGIN}/lib", "/tmpfiles", "/tmp/../usr/lib", "/"}) {
        CHECK(check_search_path(ok) == SearchPath::Set);
    }
    for (const char* bad :
         {".", "lib", "../lib", ":/usr/lib", "/usr/lib:", "/a::/b", "$ORIGINAL", "$LIB", "/tmp",
          "/tmp/build/lib", "//tmp/x", "/usr/../tmp", "/var/tmp/x", "/dev/shm", "$ORIGIN:/tmp"}) {
        CHECK(check_search_path(bad) == SearchPath::Risky);
    }
    CHECK(is_weak(SearchPath::Risky) && !is_weak(SearchPath::Set) && !is_weak(SearchPath::NotSet));
}

// ---- command line -----------------------------------------------------------
static int run_cli(const std::string& args, std::string& out) {
    const std::string cmd = std::string("\"") + ELFWARD_EXE + "\" " + args + " 2>&1";
    FILE* p = popen(cmd.c_str(), "r");
    if (p == nullptr) return -1;
    char buf[256];
    out.clear();
    while (std::fgets(buf, sizeof buf, p) != nullptr) out += buf;
    const int status = pclose(p);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_cli() {
    std::string tmpl = (fs::temp_directory_path() / "elfward-test-XXXXXX").string();
    if (mkdtemp(tmpl.data()) == nullptr) {
        CHECK(!"mkdtemp failed");
        return;
    }
    const fs::path dir = tmpl;
    const auto write = [&](const char* name, const Bytes& b) {
        std::ofstream(dir / name, std::ios::binary)
            .write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
        return "\"" + (dir / name).string() + "\"";
    };
    const std::string good = write("good", hardened_pie());
    const std::string weak = write("weak", make_elf(kTypeExec, {segment(kPtGnuStack, 7)}));
    const std::string text = write("text", {'h', 'i', '\n'});
    const std::string empty = write("empty", {});

    std::string out;
    CHECK(run_cli("check " + good, out) == 0);
    CHECK(out.find("PIE      yes\n  NX       yes\n  RELRO    full\n"
                   "  Canary   yes\n"
                   "  FORTIFY  yes\n  RPATH    not set\n  RUNPATH  set: $ORIGIN/../lib\n") !=
          std::string::npos);
    CHECK(run_cli("check " + good + " " + weak, out) == 1);
    CHECK(out.find("PIE      no\n  NX       no (executable stack)\n") != std::string::npos);
    // An unreadable file does not stop the remaining files being reported.
    CHECK(run_cli("check " + text + " " + weak, out) == 2);
    CHECK(out.find("executable stack") != std::string::npos);
    // A path from the file must not reach the terminal with escape codes in it.
    CHECK(run_cli("check " + write("escape", with_path(kDtRpath, "\x1b[2J")), out) == 1);
    CHECK(out.find("RPATH    risky: ?[2J\n") != std::string::npos);
    CHECK(run_cli("check " + empty, out) == 2);
    CHECK(run_cli("check \"" + dir.string() + "\"", out) == 2);
    CHECK(out.find("not a regular file") != std::string::npos);
    CHECK(run_cli("check", out) == 2);
    fs::remove_all(dir);
}

#ifdef __linux__
static void test_real_binary() {
    const std::string self = "/proc/self/exe";
    try {
        const ElfFile elf = parse_elf_file(self);
        CHECK(elf.type == kTypeExec || elf.type == kTypeDyn);
        CHECK(!elf.segments.empty());
        CHECK(!elf.symbols.empty());
        CHECK(check_pie(elf) == (elf.type == kTypeDyn ? Pie::Yes : Pie::No));
    } catch (const ParseError& e) {
        std::cerr << "real binary: " << e.what() << "\n";
        // Only a 32-bit or big-endian host may legitimately end up here.
        const std::uint16_t probe = 1;
        const bool little = *reinterpret_cast<const std::uint8_t*>(&probe) == 1;
        CHECK(sizeof(void*) != 8 || !little);
    }
}
#endif

int main() {
    const std::vector<void (*)()> tests = {
        test_parses_fields,
        test_dynamic_stops_at_null,
        test_rejects_bad_ident,
        test_rejects_bad_program_header_table,
        test_rejects_bad_dynamic,
        test_rejects_bad_sections,
        test_reads_symbols,
        test_reads_search_paths,
        test_every_truncation_is_rejected,
        test_single_byte_corruption,
        test_pie,
        test_nx,
        test_relro,
        test_canary,
        test_fortify,
        test_search_path,
        test_cli,
#ifdef __linux__
        test_real_binary,
#endif
    };
    for (const auto& t : tests) t();
    std::cout << tests.size() << " test cases, " << g_checks << " checks, " << g_failures
              << " failures\n";
    return g_failures == 0 ? 0 : 1;
}
