#include <exception>
#include <iostream>
#include <optional>
#include <string>

#include "elfward/checks.hpp"
#include "elfward/elf.hpp"

#ifndef ELFWARD_VERSION
#define ELFWARD_VERSION "0.0.0"
#endif

namespace {

void usage(std::ostream& os) {
    os << "elfward " << ELFWARD_VERSION << " - check ELF64 binaries for hardening flags\n\n"
       << "usage:\n"
       << "  elfward check <file ...>   report the protections of each file\n"
       << "  elfward version\n\n"
       << "exit codes: 0 all protections present, 1 something is missing\n"
       << "or could not be confirmed, 2 usage or parse error\n";
}

// The path comes from the file being checked, so control characters are masked
// to keep it from sending escape sequences to the terminal.
std::string describe(const std::optional<std::string>& path) {
    const elfward::SearchPath result = elfward::check_search_path(path);
    if (result == elfward::SearchPath::NotSet) return "not set";
    std::string text = *path;
    for (char& c : text) {
        if (c < 0x20 || c > 0x7e) c = '?';
    }
    return (result == elfward::SearchPath::Risky ? "risky: " : "set: ") + text;
}

int cmd_check(int count, char** paths) {
    bool weak = false;
    bool errors = false;
    for (int i = 0; i < count; ++i) {
        const std::string path = paths[i];
        try {
            const elfward::ElfFile elf = elfward::parse_elf_file(path);
            const elfward::Pie pie = elfward::check_pie(elf);
            const elfward::Nx nx = elfward::check_nx(elf);
            const elfward::Relro relro = elfward::check_relro(elf);
            const elfward::SymbolCheck canary = elfward::check_canary(elf);
            const elfward::SymbolCheck fortify = elfward::check_fortify(elf);
            std::cout << path << "\n"
                      << "  PIE      " << elfward::to_string(pie) << "\n"
                      << "  NX       " << elfward::to_string(nx) << "\n"
                      << "  RELRO    " << elfward::to_string(relro) << "\n"
                      << "  Canary   " << elfward::to_string(canary) << "\n"
                      << "  FORTIFY  " << elfward::to_string(fortify) << "\n"
                      << "  RPATH    " << describe(elf.rpath) << "\n"
                      << "  RUNPATH  " << describe(elf.runpath) << "\n";
            weak = weak || elfward::is_weak(pie) || elfward::is_weak(nx) ||
                   elfward::is_weak(relro) || elfward::is_weak(canary) ||
                   elfward::is_weak(fortify) ||
                   elfward::is_weak(elfward::check_search_path(elf.rpath)) ||
                   elfward::is_weak(elfward::check_search_path(elf.runpath));
        } catch (const std::exception& e) {
            std::cerr << "elfward: " << path << ": " << e.what() << "\n";
            errors = true;
        }
    }
    return errors ? 2 : (weak ? 1 : 0);
}

}  // namespace

int main(int argc, char** argv) {
    const std::string cmd = argc > 1 ? argv[1] : "";
    if (cmd == "check" && argc > 2) return cmd_check(argc - 2, argv + 2);
    if (cmd == "version") {
        std::cout << ELFWARD_VERSION << "\n";
        return 0;
    }
    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        usage(std::cout);
        return 0;
    }
    usage(std::cerr);
    return 2;
}
