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

static Bytes hardened_pie() {
    return make_elf(kTypeDyn, {segment(kPtInterp, 4), segment(kPtGnuStack, 6)},
                    {{kDtFlags1, kDf1Pie}, {kDtNull, 0}});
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
    const std::size_t dyn_ph = 64 + 2 * 56;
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
    CHECK(out.find("PIE  yes\n  NX   yes\n") != std::string::npos);
    CHECK(run_cli("check " + good + " " + weak, out) == 1);
    CHECK(out.find("PIE  no\n  NX   no (executable stack)\n") != std::string::npos);
    // An unreadable file does not stop the remaining files being reported.
    CHECK(run_cli("check " + text + " " + weak, out) == 2);
    CHECK(out.find("executable stack") != std::string::npos);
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
        test_every_truncation_is_rejected,
        test_single_byte_corruption,
        test_pie,
        test_nx,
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
